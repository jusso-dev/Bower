using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Azure.Core;
using Bower.Abstractions;
using Bower.Core;
using Bower.Jobs;
using Bower.Packs;
using Bower.Source.WindowsEventLog;

namespace Bower.Collector.Jobs;

/// <summary>
/// Registers the collector and reports queue, output and background-job health to the
/// management API. Metadata only: never events, payloads or credentials.
/// </summary>
public sealed partial class ManagementHeartbeatJob(
    IHttpClientFactory httpClientFactory,
    TokenCredential credential,
    IDurableEventStore eventStore,
    BackgroundJobCatalog jobs,
    CollectorSettings settings,
    PolicyBundle bundle,
    ILogger<ManagementHeartbeatJob> logger,
    SourceHealth? sourceHealth = null,
    ManagementCommandProcessor? commands = null,
    DeliveryActivity? deliveryActivity = null,
    TimeSpan? exchangeTimeout = null,
    ManagementEnrolment? enrolment = null,
    PipelineTelemetry? telemetry = null,
    QueueStoragePressure? storagePressure = null,
    WindowsEventLogSource? windowsEventLog = null,
    WecRuntimeStatusTracker? wecRuntime = null,
    CrashRecoveryState? crashRecovery = null,
    PolicyBundleHolder? bundleHolder = null,
    TimeProvider? clock = null)
{
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private PolicyBundle ActiveBundle => bundleHolder?.CurrentBundle ?? bundle;
    public const string Id = "management-heartbeat";
    public const string HttpClientName = "bower-management";

    /// <summary>The job runs every minute; management derives staleness from this interval.</summary>
    public const int IntervalSeconds = 60;

    /// <summary>
    /// Budget for one heartbeat exchange: request, response headers and the bounded body.
    /// <c>HttpClient.Timeout</c> stops at the headers, so the body read needs its own bound.
    /// </summary>
    public static readonly TimeSpan DefaultExchangeTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MinimumExchangeTimeout = TimeSpan.FromMilliseconds(1);
    private static readonly TimeSpan MaximumExchangeTimeout = TimeSpan.FromHours(1);

    internal TimeSpan ExchangeTimeout
    {
        get
        {
            TimeSpan configured = exchangeTimeout ?? DefaultExchangeTimeout;
            return configured < MinimumExchangeTimeout ? MinimumExchangeTimeout
                : configured > MaximumExchangeTimeout ? MaximumExchangeTimeout
                : configured;
        }
    }

    // A missed heartbeat is superseded by the next scheduled run; never retry-stack.
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (enrolment is not null)
            {
                // Token enrolment (no Azure identity): exchange a new token first, and
                // report nothing until a credential is held.
                await enrolment.EnsureEnrolledAsync(cancellationToken);
                if (!enrolment.Enrolled)
                {
                    return;
                }
            }

            await ReportAsync(cancellationToken);
            if (enrolment is not null)
            {
                // Scheduled rotation; the current credential keeps working until the new one is used.
                await enrolment.RotateIfDueAsync(cancellationToken);
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException
            || !cancellationToken.IsCancellationRequested)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Collection and delivery continue when management is unreachable.
            LogHeartbeatFailure(logger, exception.GetType().Name);
        }
    }

    private async Task ReportAsync(CancellationToken cancellationToken)
    {
        AccessToken accessToken;
        using (CancellationTokenSource tokenTimer = new(ExchangeTimeout, time))
        using (CancellationTokenSource tokenAttempt = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, tokenTimer.Token))
        {
            try
            {
                accessToken = await credential.GetTokenAsync(
                    new TokenRequestContext([settings.ManagementScope!]),
                    tokenAttempt.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("Management credential token acquisition exceeded its time budget.");
            }
        }

        HttpClient client = httpClientFactory.CreateClient(HttpClientName);

        QueueSnapshot snapshot = await eventStore.GetSnapshotAsync(cancellationToken);
        DateTimeOffset now = time.GetUtcNow();
        // A busy or full volume omits the storage block instead of failing the heartbeat.
        Bower.Persistence.QueuePageUsage? pages = await QueueStorageStatus.TryReadPagesAsync(eventStore, cancellationToken);
        QueueStorageStatus? storage = await QueueStorageStatus.TryCaptureAsync(
            eventStore, snapshot, storagePressure, telemetry, now, pages, cancellationToken);
        long? oldestDeadLetterAge = null;
        if (snapshot.DeadLettered > 0 && eventStore is Bower.Persistence.SqliteEventStore sqliteStore)
        {
            Bower.Persistence.DeadLetterHealth dlqHealth = await sqliteStore.GetDeadLetterHealthAsync(cancellationToken);
            if (dlqHealth.OldestReceivedAt is { } oldestDlq)
            {
                oldestDeadLetterAge = Math.Max(0, (long)(now - oldestDlq).TotalSeconds);
            }
        }
        string deliveryStatus = DeliveryHealth.Evaluate(settings.OutputType, snapshot,
            settings.MaximumQueueBytes, now, storage?.IntakePaused ?? false, pages?.UsedPercent);
        // Finished command results stay pending until management acknowledges them.
        IReadOnlyList<CommandResultReport> results = commands?.Ledger.PendingResults() ?? [];
        // Expected applications and Windows Event Log/WEC subscriptions report as sources so silent or failing ones show in the console.
        IReadOnlyList<WecSubscriptionRuntimeStatus> wecSnapshots = wecRuntime?.Snapshot() ?? [];
        SourceReport[] sources =
        [
            new SourceReport("local-http", "local-http", "healthy", null, null),
            .. (sourceHealth?.Evaluate() ?? []).Select(item => new SourceReport(
                $"{item.Application}/{item.Environment}",
                "application",
                item.IsActive ? "healthy" : item.State,
                item.SilentSeconds,
                item.LastSeenAt)),
            .. (windowsEventLog?.Snapshot() ?? []).Select(item => new SourceReport(
                $"windows-eventlog:{item.Id}",
                "windows-eventlog",
                item.IsSilent
                    ? "silent"
                    : item.State is "running" or "starting" ? "healthy" : item.State,
                item.SilentSeconds,
                item.LastEventAt)),
            .. wecSnapshots.Select(item => new SourceReport(
                $"wec:{item.SubscriptionId}",
                "windows-wec",
                item.ErrorCode is not null || (item.ErrorClients > 0 && item.ActiveClients == 0)
                    ? "error"
                    : item.ActiveClients == 0 || item.ErrorClients > 0 ? "degraded" : "healthy",
                null,
                item.Sources.Select(source => source.LastHeartbeatAt).Where(time => time is not null).Max()))
        ];
        OutputReport[] outputs =
        [
            new OutputReport(settings.OutputType, settings.OutputType, deliveryStatus, null, null)
        ];
        IReadOnlyList<BackgroundJobStatus> jobReports = jobs.List();
        // The management store keeps the last ledger head per collector as an external
        // witness: a later head with a lower sequence or a different hash is tampering.
        LedgerHead ledger = await eventStore.GetLedgerHeadAsync(cancellationToken);

        PolicyBundle activeBundle = ActiveBundle;
        string configurationHash = settings.ConfigurationHash();
        using HttpRequestMessage registration = CreateRequest(
            "api/collectors/register",
            accessToken.Token,
            JsonContent.Create(
                new CollectorRegistration(
                    settings.CollectorId,
                    System.Environment.MachineName,
                    settings.Environment,
                    settings.Version,
                    configurationHash,
                    activeBundle.Hash,
                    sources,
                    outputs),
                CollectorJsonContext.Default.CollectorRegistration));
        using (CancellationTokenSource registerTimer = new(ExchangeTimeout, time))
        using (CancellationTokenSource registerExchange = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, registerTimer.Token))
        {
            try
            {
                using HttpResponseMessage registered = await client.SendAsync(
                    registration, HttpCompletionOption.ResponseHeadersRead, registerExchange.Token);
                await TryDrainBoundedAsync(registered.Content, registerExchange.Token, cancellationToken);
                if (!registered.IsSuccessStatusCode)
                {
                    LogRegistrationFailure(logger, (int)registered.StatusCode);
                    return;
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("The management registration exchange exceeded its time budget.");
            }
        }

        using HttpRequestMessage heartbeat = CreateRequest(
            $"api/collectors/{Uri.EscapeDataString(settings.CollectorId)}/heartbeat",
            accessToken.Token,
            JsonContent.Create(
                new CollectorHeartbeat(
                    settings.Version,
                    configurationHash,
                    activeBundle.Hash,
                    snapshot.Queued + snapshot.Retrying + snapshot.Uploading,
                    deliveryStatus,
                    sources,
                    outputs,
                    jobReports,
                    snapshot.DeadLettered,
                    new LedgerResponse(ledger.Sequence, ledger.Hash),
                    activeBundle.PrivacyProfileHash ?? "default")
                {
                    HeartbeatIntervalSeconds = IntervalSeconds,
                    OldestUndeliveredAgeSeconds = snapshot.OldestUndelivered is { } oldest
                        ? Math.Max(0, (long)(now - oldest).TotalSeconds)
                        : null,
                    LastSuccessfulDeliveryAt = deliveryActivity?.LastSuccessfulDeliveryAt,
                    LastCanary = commands?.Ledger.LastCanary,
                    CommandCapabilities = commands?.Capabilities ?? [],
                    CommandResults = results,
                    Redactions = telemetry?.RedactionSnapshot(),
                    Storage = storage,
                    WecRuntime = wecSnapshots.Count > 0 ? wecSnapshots : null,
                    OldestDeadLetterAgeSeconds = oldestDeadLetterAge,
                    Recovery = crashRecovery?.Last,
                    Pipeline = telemetry?.Snapshot(),
                    Activity = telemetry?.BusiestSources(25)
                },
                CollectorJsonContext.Default.CollectorHeartbeat));
        // One budget for the whole exchange, body included: a stalled body cannot hold the
        // job (and so every later heartbeat) forever.
        using CancellationTokenSource exchangeTimer = new(ExchangeTimeout, time);
        using CancellationTokenSource exchange = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, exchangeTimer.Token);
        try
        {
            using HttpResponseMessage response = await client.SendAsync(
                heartbeat, HttpCompletionOption.ResponseHeadersRead, exchange.Token);
            if (response.StatusCode == HttpStatusCode.Conflict)
            {
                await TryDrainBoundedAsync(response.Content, exchange.Token, cancellationToken);
                LogCollectorNotActive(logger);
                return;
            }

            if (!response.IsSuccessStatusCode)
            {
                await TryDrainBoundedAsync(response.Content, exchange.Token, cancellationToken);
                response.EnsureSuccessStatusCode();
            }

            if (commands is not null)
            {
                // Commands are verified and handed to the hosted worker; never executed here.
                await commands.HandleResponseAsync(response.Content, results, exchange.Token);
            }
            else
            {
                await TryDrainBoundedAsync(response.Content, exchange.Token, cancellationToken);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("The management heartbeat exchange exceeded its time budget.");
        }
    }

    private static async Task TryDrainBoundedAsync(
        HttpContent content,
        CancellationToken requestToken,
        CancellationToken callerToken)
    {
        try
        {
            await HttpGuardHelpers.DrainBoundedAsync(content, 16 * 1024, requestToken);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException
            || (exception is OperationCanceledException && !callerToken.IsCancellationRequested))
        {
            callerToken.ThrowIfCancellationRequested();
            // Best-effort drain so keep-alive connections can return to the pool without masking status handling.
        }
    }

    // The bearer token is attached per request, never to shared default headers.
    private static HttpRequestMessage CreateRequest(string path, string token, JsonContent body)
    {
        if (!CollectorSettings.IsValidBearerToken(token))
        {
            throw new InvalidOperationException("Management credential returned an invalid bearer token.");
        }

        return new HttpRequestMessage(HttpMethod.Post, path)
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
            Content = body
        };
    }

    [LoggerMessage(
        EventId = 1101,
        Level = LogLevel.Warning,
        Message = "Management heartbeat failed with {ExceptionType}; collection and delivery continue.")]
    private static partial void LogHeartbeatFailure(ILogger logger, string exceptionType);

    [LoggerMessage(
        EventId = 1102,
        Level = LogLevel.Warning,
        Message = "Management registration returned HTTP {StatusCode}.")]
    private static partial void LogRegistrationFailure(ILogger logger, int statusCode);

    [LoggerMessage(
        EventId = 1103,
        Level = LogLevel.Information,
        Message = "Collector is awaiting approval or is not permitted to heartbeat.")]
    private static partial void LogCollectorNotActive(ILogger logger);
}
