using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Core;
using Bower.Packs;
using Bower.Persistence;
using Bower.Redaction;
using Microsoft.Extensions.Logging;

namespace Bower.Functions.Collector;

/// <summary>One HTTP request as the function adapter sees it. The body is read at most once.</summary>
public sealed record IngestRequest(string? Authorization, string? ContentType, long? ContentLength, Stream Body);

/// <summary>A finished HTTP response: status, JSON body and extra headers (for example Retry-After).</summary>
public sealed record CollectorResponse(int StatusCode, string Body, IReadOnlyDictionary<string, string> Headers);

/// <summary>
/// Serverless Bower collector: authenticate (Entra), authorize the producer's event identity,
/// then run the unchanged <see cref="SecurityEventProcessor"/> (redact, validate, policy,
/// privacy alert) into a per-request buffer.
/// <para>
/// In durable Service Bus mode (<see cref="FunctionSettings.DurableQueueEnabled"/>), intake
/// verifies tier size limits and durable event-identity conflicts (409), enqueues redacted,
/// policy-approved events to Service Bus with a retry-stable <c>MessageId</c>, and answers
/// 202 (or 200 on duplicate replay) only after Service Bus confirms the send. In direct mode
/// (no Service Bus configured), intake delivers synchronously to Logs Ingestion before answering.
/// Framework-free so tests drive it without the Functions host.
/// </para>
/// </summary>
public sealed partial class FunctionCollector(
    FunctionSettings settings,
    PolicyBundle bundle,
    IEventRedactor redactor,
    ITelemetryPolicyEvaluator policyEvaluator,
    ProducerAuthorization authorization,
    IProducerAuthenticator authenticator,
    IOutputAdapter output,
    TimeProvider clock,
    ILogger<FunctionCollector> logger,
    IDurableIngestBroker? durableQueue = null,
    IEventIdentityStore? identityStore = null,
    IOperatorAuthenticator? operatorAuthenticator = null,
    EventIdentityConflicts? conflicts = null,
    byte[]? identityHashKey = null)
{
    public const int MaximumPayloadBytes = JsonEventRedactor.MaximumPayloadBytes;
    public const int MaximumReplayRequestBytes = 64 * 1024;
    public static readonly TimeSpan DefaultRetryAfter = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromHours(1);

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    private readonly CollectorIdentity identity = new(
        settings.CollectorId, settings.Version, "azure-function", settings.ConfigurationHash());
    private readonly EventIdentityConflicts identityConflicts = conflicts ?? new EventIdentityConflicts();

    public static CollectorResponse Health() =>
        Json(200, new HealthResponse("healthy"), FunctionJsonContext.Default.HealthResponse);

    public async Task<CollectorResponse> IntakeReadinessAsync(string? authorizationHeader, CancellationToken cancellationToken)
    {
        AuthenticationOutcome auth = await authenticator.AuthenticateAsync(authorizationHeader, cancellationToken);
        return auth.Caller is null ? AuthenticationFailed(auth.Failure)
            : Json(200, new HealthResponse("ready"), FunctionJsonContext.Default.HealthResponse);
    }

    public async Task<CollectorResponse> StatusAsync(string? authorizationHeader, CancellationToken cancellationToken)
    {
        AuthenticationOutcome authentication = await authenticator.AuthenticateAsync(authorizationHeader, cancellationToken);
        if (authentication.Caller is null)
        {
            return AuthenticationFailed(authentication.Failure);
        }

        DurableQueueMetrics? metrics = null;
        if (durableQueue is not null)
        {
            try
            {
                metrics = await durableQueue.GetMetricsAsync(cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                cancellationToken.ThrowIfCancellationRequested();
                LogQueueOperationFailed(logger, "queue-metrics-unavailable");
            }
        }

        StatusDeliveryResponse delivery = new(
            output.Id,
            settings.StreamName,
            FunctionCredentialFactory.Select(settings).Description,
            DurableQueue: durableQueue is not null,
            Ledger: false)
        {
            QueueName = durableQueue?.QueueName,
            ServiceBusTier = durableQueue is null ? null : settings.ServiceBusTier.ToString().ToLowerInvariant(),
            QueueDepth = metrics?.ActiveMessages,
            DeadLetterCount = metrics?.DeadLetterMessages,
            ScheduledCount = metrics?.ScheduledMessages
        };

        string healthState = durableQueue is not null && (metrics is null || metrics.DeadLetterMessages > 0)
            ? "degraded"
            : "healthy";

        StatusResponse status = new(
            healthState,
            "azure-function",
            new StatusPolicyResponse(
                bundle.Hash,
                [.. bundle.Policies.Select(item => new StatusPolicyItem(item.Policy.Metadata.Id, item.Policy.Metadata.Version))],
                [.. bundle.LoadedPacks.Select(pack => new StatusPackItem(pack.Manifest.Id, pack.Manifest.Version, pack.Manifest.PackHash))],
                bundle.PrivacyProfile),
            delivery,
            authorization.ScopeCount)
        {
            EventIdentityConflicts = durableQueue is null ? null : identityConflicts.Snapshot()
        };
        return Json(200, status, FunctionJsonContext.Default.StatusResponse);
    }

    public async Task<CollectorResponse> ListDeadLettersAsync(
        string? authorizationHeader,
        int? maxCount,
        CancellationToken cancellationToken)
    {
        if (operatorAuthenticator is null)
        {
            return Error(403, "Operator dead-letter inspection is not configured.");
        }

        OperatorAuthenticationOutcome auth = await operatorAuthenticator.AuthenticateAsync(
            authorizationHeader, requireWrite: false, cancellationToken);
        if (auth.Caller is null)
        {
            return OperatorAuthenticationFailed(auth.Failure, requireWrite: false);
        }

        if (durableQueue is null)
        {
            return Error(404, "Durable Service Bus queue is not enabled on this Function collector.");
        }

        int bounded = Math.Clamp(maxCount ?? 50, 1, ServiceBusEnvelopeCodec.MaximumDeadLetterPeek);
        try
        {
            DurableDeadLetterSnapshot snapshot = await durableQueue.PeekDeadLettersAsync(bounded, cancellationToken);
            return Json(200, snapshot, FunctionJsonContext.Default.DurableDeadLetterSnapshot);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            LogQueueOperationFailed(logger, "dlq-peek-failed");
            return Retry(503, DefaultRetryAfter, "Dead-letter queue is temporarily unavailable; retry later.");
        }
    }

    public async Task<CollectorResponse> ReplayDeadLettersAsync(
        IngestRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (operatorAuthenticator is null)
        {
            return Error(403, "Operator dead-letter replay is not configured.");
        }

        OperatorAuthenticationOutcome auth = await operatorAuthenticator.AuthenticateAsync(
            request.Authorization, requireWrite: true, cancellationToken);
        if (auth.Caller is null)
        {
            return OperatorAuthenticationFailed(auth.Failure, requireWrite: true);
        }

        if (durableQueue is null)
        {
            return Error(404, "Durable Service Bus queue is not enabled on this Function collector.");
        }

        if (!IsJsonContentType(request.ContentType))
        {
            return Error(415, "Content-Type must be application/json.");
        }

        if (request.ContentLength is < 0)
        {
            return Error(400, "Content-Length header is invalid.");
        }

        if (request.ContentLength is > MaximumReplayRequestBytes + 3)
        {
            return Error(413, "Replay request exceeds the 64 KiB limit.");
        }

        byte[]? body = await ReadBoundedAsync(request.Body, MaximumReplayRequestBytes + 3, cancellationToken);
        if (body is null)
        {
            return Error(413, "Replay request exceeds the 64 KiB limit.");
        }

        ReadOnlySpan<byte> replayPayload = StripUtf8Bom(body);
        if (replayPayload.Length > MaximumReplayRequestBytes)
        {
            return Error(413, "Replay request exceeds the 64 KiB limit.");
        }

        DurableDeadLetterReplayRequest? replayRequest;
        try
        {
            string replayJson = StrictUtf8.GetString(replayPayload);

            using (JsonDocument replayDocument = JsonDocument.Parse(
                replayJson,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 }))
            {
                if (replayDocument.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return Error(400, "Replay request body must be a valid JSON object.");
                }

                HashSet<string> seenKeys = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in replayDocument.RootElement.EnumerateObject())
                {
                    if (!seenKeys.Add(property.Name))
                    {
                        return Error(400, "Replay request body must be a valid JSON object.");
                    }
                }
            }

            replayRequest = JsonSerializer.Deserialize(
                replayJson, FunctionJsonContext.Default.DurableDeadLetterReplayRequest);
        }
        catch (Exception exception) when (exception is JsonException or DecoderFallbackException or ArgumentException or InvalidOperationException)
        {
            return Error(400, "Replay request body must be a valid JSON object.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }

        if (replayRequest is null)
        {
            return Error(400, "Replay request body must be a valid JSON object.");
        }

        if (replayRequest.MaxCount is < 1 or > ServiceBusEnvelopeCodec.MaximumDeadLetterReplay)
        {
            return Error(400, $"maxCount must be between 1 and {ServiceBusEnvelopeCodec.MaximumDeadLetterReplay}.");
        }

        if (replayRequest.SequenceNumbers is { Count: > ServiceBusEnvelopeCodec.MaximumDeadLetterReplay })
        {
            return Error(400, $"At most {ServiceBusEnvelopeCodec.MaximumDeadLetterReplay} sequence numbers may be replayed at once.");
        }

        if (replayRequest.SequenceNumbers is { } numbers && numbers.Any(number => number < 0))
        {
            return Error(400, "Sequence numbers must be non-negative.");
        }

        if (replayRequest.Reason is { Length: > 128 })
        {
            return Error(400, "Reason filter exceeds the 128 character limit.");
        }

        if (replayRequest.Reason is not null
            && (replayRequest.Reason.Any(char.IsControl) || FunctionSettings.HasUnpairedSurrogate(replayRequest.Reason)))
        {
            return Error(400, "Reason filter must not contain control characters.");
        }

        try
        {
            DurableDeadLetterReplayResult result = await durableQueue.ReplayDeadLettersAsync(
                replayRequest, auth.Caller.SubjectId, cancellationToken);
            LogDeadLettersReplayed(logger, auth.Caller.SubjectId, result.Replayed, result.Skipped);
            return Json(200, result, FunctionJsonContext.Default.DurableDeadLetterReplayResult);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            LogQueueOperationFailed(logger, "dlq-replay-failed");
            return Retry(503, DefaultRetryAfter, "Dead-letter replay failed; retry later.");
        }
    }

    public async Task<CollectorResponse> IngestAsync(IngestRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        // Authenticate before reading the body: unauthenticated callers cost no parsing.
        AuthenticationOutcome authentication = await authenticator.AuthenticateAsync(request.Authorization, cancellationToken);
        if (authentication.Caller is null)
        {
            return AuthenticationFailed(authentication.Failure);
        }

        string producer = authentication.Caller.Producer;
        if (!IsJsonContentType(request.ContentType))
        {
            return Error(415, "Content-Type must be application/json.");
        }

        if (request.ContentLength is < 0)
        {
            return Error(400, "Content-Length header is invalid.");
        }

        if (request.ContentLength is > MaximumPayloadBytes)
        {
            return Error(413, "Event exceeds the 1 MiB limit.");
        }

        byte[]? body = await ReadBoundedAsync(request.Body, MaximumPayloadBytes, cancellationToken);
        if (body is null)
        {
            return Error(413, "Event exceeds the 1 MiB limit.");
        }

        ReadOnlySpan<byte> ingestPayload = StripUtf8Bom(body);

        string candidateJson;
        try
        {
            string ingestJson = StrictUtf8.GetString(ingestPayload);

            using JsonDocument document = JsonDocument.Parse(
                ingestJson,
                new JsonDocumentOptions { MaxDepth = 64 });

            // Same exact producer identity tuples as the HTTP collector; missing scope denies,
            // before redaction, policy, privacy alerts or delivery.
            if (!authorization.IsAuthorized(producer, document.RootElement))
            {
                return Error(403, "Producer is not authorized for this event identity.");
            }

            candidateJson = document.RootElement.GetRawText();
        }
        catch (Exception exception) when (exception is JsonException or DecoderFallbackException or ArgumentException or InvalidOperationException)
        {
            return Error(400, "Request body must be one JSON event object.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }

        // Per-request buffer: nothing outlives this call, so nothing is persisted on failure.
        RequestEventBuffer buffer = new();
        SecurityEventProcessor processor = new(redactor, policyEvaluator, buffer, clock);
        ProcessingResult result = await processor.ProcessAsync(
            candidateJson,
            identity with { SourceAdapter = $"azure-function:{producer}" },
            cancellationToken);

        bool delivered = false;
        bool queued = false;
        bool duplicate = result.Duplicate;
        if (buffer.Events.Count > 0)
        {
            if (durableQueue is not null)
            {
                (CollectorResponse? failure, bool mainDuplicate) = await EnqueueDurablyAsync(
                    buffer.Events, result, producer, candidateJson, cancellationToken);
                if (failure is not null)
                {
                    return failure;
                }

                bool mainStaged = buffer.Events.Any(item => string.Equals(item.EventId, result.EventId, StringComparison.Ordinal));
                if (mainStaged)
                {
                    duplicate = mainDuplicate;
                    queued = !mainDuplicate;
                }
            }
            else
            {
                CollectorResponse? retry = await DeliverAsync(buffer.Events, cancellationToken);
                if (retry is not null)
                {
                    return retry;
                }

                delivered = buffer.Events.Any(item => string.Equals(item.EventId, result.EventId, StringComparison.Ordinal));
            }
        }

        IngestResponse response = new(
            result.EventId,
            result.Action.ToString().ToLowerInvariant(),
            queued,
            duplicate,
            result.Reasons,
            result.PolicyDecision is null
                ? null
                : new IngestPolicyResponse(
                    result.PolicyDecision.PolicyId,
                    result.PolicyDecision.PolicyVersion,
                    result.PolicyDecision.PolicyHash,
                    result.PolicyDecision.Score),
            delivered);
        int statusCode = result.RedactionRetryRequired ? 503 : result.Action switch
        {
            DecisionAction.Accept or DecisionAction.RedactAndAccept => duplicate ? 200 : 202,
            DecisionAction.Reject => 422,
            _ => 400
        };
        CollectorResponse completed = Json(statusCode, response, FunctionJsonContext.Default.IngestResponse);
        return result.RedactionRetryRequired
            ? completed with
            {
                Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["Retry-After"] = DefaultRetryAfter.TotalSeconds.ToString("0", CultureInfo.InvariantCulture)
                }
            }
            : completed;
    }

    private async Task<(CollectorResponse? Failure, bool MainDuplicate)> EnqueueDurablyAsync(
        IReadOnlyList<QueuedEvent> events,
        ProcessingResult result,
        string producer,
        string candidateJson,
        CancellationToken cancellationToken)
    {
        // 1. Resolve rotation-safe broker fingerprints when a comparison key is configured and
        //    pre-check encoded message size against the Service Bus tier limit BEFORE touching
        //    identity records or Service Bus, so oversized events get permanent 413, never 503.
        string? rawSourceHostname = identityHashKey is { Length: > 0 } ? TryReadRawSourceHostname(candidateJson) : null;
        List<(QueuedEvent Effective, string ExactFingerprint)> prepared = new(events.Count);
        int maxBytes = durableQueue!.MaximumMessageBytes;
        foreach (QueuedEvent item in events)
        {
            string effectiveFingerprint = ComputeRotationSafeFingerprint(item, rawSourceHostname, identityHashKey);
            QueuedEvent effectiveItem = string.Equals(effectiveFingerprint, item.Fingerprint, StringComparison.Ordinal)
                ? item
                : item with { Fingerprint = effectiveFingerprint };
            (_, byte[] encoded) = ServiceBusEnvelopeCodec.Encode(effectiveItem);
            if (encoded.Length > maxBytes)
            {
                LogEnqueueFailed(logger, "servicebus-message-size-limit-exceeded", events.Count);
                return (OversizedMessageError(), false);
            }

            prepared.Add((effectiveItem, item.Fingerprint));
        }

        // 2. Check durable identity store BEFORE sending to Service Bus: Service Bus duplicate
        //    detection drops same-MessageId duplicates silently and cannot report 409 conflicts,
        //    and its detection window is finite (default 10m). Records track Enqueued state so:
        //    - DuplicateEnqueued skips Service Bus completely (no post-window duplicate delivery).
        //    - DuplicatePendingEnqueue retries Service Bus send (crash recovery without loss).
        bool mainDuplicate = false;
        List<QueuedEvent> toEnqueue = new(prepared.Count);
        DateTimeOffset now = clock.GetUtcNow();
        if (identityStore is not null)
        {
            foreach ((QueuedEvent item, string exactFingerprint) in prepared)
            {
                bool isMain = string.Equals(item.EventId, result.EventId, StringComparison.Ordinal);
                // Generated privacy alerts for out-of-window source events receive collector clock
                // time on each retry; exclude only their collector-generated timeGenerated while
                // keeping producer timeGenerated covered for main-event conflict detection.
                bool excludeTimeGenerated = !isMain;
                EventIdentityCheckOutcome outcome;
                try
                {
                    // Apply keyed rotation-safe hashing to BOTH the main event AND derived privacy alerts
                    // (which copy redacted Request/Source fields from the source event), falling back to
                    // exact hashing when no separate BOWER_IDENTITY_HASH_KEY_FILE is configured. Always
                    // pass exact hashes too so existing exact-mode records keep their comparison mode
                    // if BOWER_IDENTITY_HASH_KEY_FILE is enabled later.
                    string exactContentHash = ReplayContent.ComputeHash(item.Payload, excludeTimeGenerated);
                    string contentHash = identityHashKey is { Length: > 0 }
                        ? ReplayContent.ComputeRotationSafeHash(
                            item.Payload,
                            candidateJson,
                            item.EventId,
                            identityHashKey,
                            excludeTimeGenerated)
                        : exactContentHash;
                    outcome = await identityStore.CheckAndRecordAsync(
                        item.EventId,
                        item.Fingerprint,
                        contentHash,
                        now,
                        cancellationToken,
                        exactFingerprint,
                        exactContentHash);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    LogEnqueueFailed(logger, "identity-store-unavailable", events.Count);
                    return (Retry(503, DefaultRetryAfter, "Identity conflict check is temporarily unavailable; retry later."), false);
                }

                if (outcome == EventIdentityCheckOutcome.Conflict)
                {
                    identityConflicts.Record(producer, !settings.DevelopmentAuthentication);
                    IngestResponse conflict = new(
                        result.EventId,
                        DecisionAction.Quarantine.ToString().ToLowerInvariant(),
                        Queued: false,
                        Duplicate: false,
                        [EventIdentityConflicts.Reason],
                        result.PolicyDecision is null
                            ? null
                            : new IngestPolicyResponse(
                                result.PolicyDecision.PolicyId,
                                result.PolicyDecision.PolicyVersion,
                                result.PolicyDecision.PolicyHash,
                                result.PolicyDecision.Score),
                        Delivered: false)
                    {
                        Remediation = EventIdentityConflicts.Remediation
                    };
                    return (Json(409, conflict, FunctionJsonContext.Default.IngestResponse), false);
                }

                if (outcome == EventIdentityCheckOutcome.DuplicateEnqueued)
                {
                    if (isMain)
                    {
                        mainDuplicate = true;
                    }

                    continue;
                }

                if (isMain && outcome == EventIdentityCheckOutcome.DuplicatePendingEnqueue)
                {
                    // Previously failed before enqueue confirmation; re-send and answer 202 when confirmed.
                    mainDuplicate = false;
                }

                toEnqueue.Add(item);
            }
        }
        else
        {
            toEnqueue.AddRange(prepared.Select(entry => entry.Effective));
        }

        // 3. Enqueue durably to Service Bus with a bounded timeout if any event is not yet
        //    confirmed enqueued. Then mark enqueue completion in the identity store (including any
        //    partially confirmed batches on multi-batch failure so retries send only outstanding items).
        if (toEnqueue.Count > 0)
        {
            DurableEnqueueResult enqueue;
            using CancellationTokenSource timeout = new(settings.EnqueueTimeout, clock);
            using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
            try
            {
                enqueue = await durableQueue.EnqueueAsync(toEnqueue, linked.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                LogEnqueueFailed(logger, "servicebus-enqueue-timeout", toEnqueue.Count);
                return (Retry(503, DefaultRetryAfter, "Durable queue did not confirm enqueue in time; retry later."), false);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                LogEnqueueFailed(logger, "servicebus-enqueue-exception", toEnqueue.Count);
                return (Retry(503, DefaultRetryAfter, "Durable queue is unavailable; retry later."), false);
            }

            if (!enqueue.Succeeded)
            {
                if (identityStore is not null && enqueue.ConfirmedEventIds is { Count: > 0 })
                {
                    HashSet<string> confirmedSet = new(enqueue.ConfirmedEventIds, StringComparer.Ordinal);
                    await MarkConfirmedEnqueuedAsync(
                        [.. toEnqueue.Where(item => confirmedSet.Contains(item.EventId))],
                        cancellationToken);
                }

                string code = enqueue.FailureCode ?? "servicebus-unavailable";
                LogEnqueueFailed(logger, code, toEnqueue.Count);
                return enqueue.FailureKind switch
                {
                    EnqueueFailureKind.MessageTooLarge => (OversizedMessageError(), false),
                    EnqueueFailureKind.Throttled => (Retry(429, enqueue.RetryAfter ?? DefaultRetryAfter, "Durable queue is throttled; retry later."), false),
                    _ => (Retry(503, enqueue.RetryAfter ?? DefaultRetryAfter, "Durable queue did not accept the event; retry later."), false)
                };
            }

            if (identityStore is not null)
            {
                await MarkConfirmedEnqueuedAsync(toEnqueue, cancellationToken);
            }
        }

        return (null, mainDuplicate);
    }

    private async Task MarkConfirmedEnqueuedAsync(
        IReadOnlyList<QueuedEvent> confirmedItems,
        CancellationToken cancellationToken)
    {
        DateTimeOffset enqueuedAt = clock.GetUtcNow();
        foreach (QueuedEvent item in confirmedItems)
        {
            bool marked = false;
            for (int attempt = 0; attempt < 2 && !marked; attempt++)
            {
                try
                {
                    await identityStore!.MarkEnqueuedAsync(item.EventId, enqueuedAt, cancellationToken, item.Fingerprint);
                    marked = true;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (attempt == 0)
                    {
                        await Task.Delay(TimeSpan.FromMilliseconds(100), clock, cancellationToken);
                    }
                }
            }

            if (!marked)
            {
                // Service Bus already confirmed durable enqueue (and deduplicates within its window);
                // ServiceBusDeliveryProcessor also reconciles Enqueued=true when receiving the message.
                LogQueueOperationFailed(logger, "identity-store-mark-enqueued-failed");
            }
        }
    }

    private static string ComputeRotationSafeFingerprint(
        QueuedEvent item,
        string? rawSourceHostname,
        ReadOnlySpan<byte> comparisonKey)
    {
        if (comparisonKey.IsEmpty
            || string.IsNullOrEmpty(rawSourceHostname)
            || !item.Payload.Contains("hmac-sha256:", StringComparison.Ordinal))
        {
            return item.Fingerprint;
        }

        try
        {
            SecurityEventEnvelope? envelope = JsonSerializer.Deserialize(item.Payload, BowerJson.Envelope);
            if (envelope is null)
            {
                return item.Fingerprint;
            }

            return EventIdentity.CreateRotationSafe(envelope, rawSourceHostname, comparisonKey);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return item.Fingerprint;
        }
    }

    private static string? TryReadRawSourceHostname(string sourceJson)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(
                sourceJson,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            foreach (JsonProperty property in document.RootElement.EnumerateObject())
            {
                if (!property.Name.Equals("source", StringComparison.OrdinalIgnoreCase)
                    || property.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (JsonProperty sourceProp in property.Value.EnumerateObject())
                {
                    if (sourceProp.Name.Equals("hostname", StringComparison.OrdinalIgnoreCase)
                        && sourceProp.Value.ValueKind == JsonValueKind.String)
                    {
                        return sourceProp.Value.GetString();
                    }
                }
            }
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            // Malformed input is rejected before reaching durable enqueue.
        }

        return null;
    }

    private CollectorResponse OversizedMessageError()
    {
        int kib = durableQueue!.MaximumMessageBytes / 1024;
        string tier = settings.ServiceBusTier == ServiceBusTier.Premium ? "Premium" : "Standard";
        string guidance = settings.ServiceBusTier == ServiceBusTier.Standard
            ? "reduce event size or deploy Service Bus Premium"
            : "reduce event size";
        return Error(413, $"Event exceeds the Azure Service Bus {tier} tier message size limit ({kib} KiB); {guidance} (servicebus-message-size-limit-exceeded).");
    }

    /// <summary>Null when Logs Ingestion accepted every staged record; otherwise the retry response.</summary>
    private async Task<CollectorResponse?> DeliverAsync(IReadOnlyList<QueuedEvent> events, CancellationToken cancellationToken)
    {
        DeliveryResult delivery;
        using CancellationTokenSource timeout = new(settings.DeliveryTimeout, clock);
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            delivery = await output.DeliverAsync(events, linked.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            LogDeliveryFailed(logger, "delivery-timeout", events.Count);
            return Retry(503, DefaultRetryAfter, "Destination did not accept the event in time; retry later.");
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Never log exception text: credential and transport errors can carry secrets.
            LogDeliveryFailed(logger, "destination-exception", events.Count);
            return Retry(503, DefaultRetryAfter, "Destination is unavailable; retry later.");
        }

        HashSet<string> acknowledged = new(delivery.AcknowledgedEventIds, StringComparer.Ordinal);
        if (events.All(item => acknowledged.Contains(item.EventId)))
        {
            return null;
        }

        IReadOnlyList<DeliveryFailure> failures = delivery.Failures;
        string code = failures.Count == 0 ? "destination-unacknowledged" : failures[0].Code;
        LogDeliveryFailed(logger, code, events.Count - acknowledged.Count);
        if (failures.Count > 0 && failures.All(failure => !failure.IsRetryable))
        {
            // Permanent for this record (preflight, size, isolated 400): retrying cannot help.
            return Error(422, $"Destination rejected the event ({code}).");
        }

        DateTimeOffset now = clock.GetUtcNow();
        TimeSpan wait = failures
            .Where(failure => failure.RetryAfter is not null)
            .Select(failure => failure.RetryAfter!.Value - now)
            .DefaultIfEmpty(DefaultRetryAfter)
            .Max();
        bool throttled = failures.Any(failure => failure.Code.Contains("-http-429", StringComparison.Ordinal));
        return Retry(throttled ? 429 : 503, wait, "Destination did not accept the event; retry later.");
    }

    private CollectorResponse AuthenticationFailed(AuthenticationFailure failure) =>
        MapAuthFailure(failure, "The caller lacks the Bower.Producer application role.");

    private CollectorResponse OperatorAuthenticationFailed(AuthenticationFailure failure, bool requireWrite) =>
        MapAuthFailure(failure, requireWrite
            ? "The caller lacks the Bower.Operator or Bower.Administrator role."
            : "The caller lacks the Bower.Viewer, Bower.Operator or Bower.Administrator role.");

    private CollectorResponse MapAuthFailure(AuthenticationFailure failure, string forbiddenMessage) => failure switch
    {
        AuthenticationFailure.Forbidden => Error(403, forbiddenMessage),
        AuthenticationFailure.Unavailable => UnavailableAuth(),
        _ => new CollectorResponse(
            401,
            JsonSerializer.Serialize(
                new ErrorResponse("A valid Microsoft Entra access token is required."),
                FunctionJsonContext.Default.ErrorResponse),
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["WWW-Authenticate"] = "Bearer" })
    };

    private CollectorResponse UnavailableAuth()
    {
        LogAuthenticationUnavailable(logger);
        return Retry(503, DefaultRetryAfter, "Token validation is temporarily unavailable; retry later.");
    }

    private static CollectorResponse Retry(int statusCode, TimeSpan wait, string message)
    {
        double seconds = Math.Clamp(Math.Ceiling(wait.TotalSeconds), 1, MaximumRetryAfter.TotalSeconds);
        return new CollectorResponse(
            statusCode,
            JsonSerializer.Serialize(new ErrorResponse(message), FunctionJsonContext.Default.ErrorResponse),
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Retry-After"] = seconds.ToString("0", CultureInfo.InvariantCulture)
            });
    }

    private static CollectorResponse Error(int statusCode, string message) =>
        Json(statusCode, new ErrorResponse(message), FunctionJsonContext.Default.ErrorResponse);

    private static CollectorResponse Json<T>(int statusCode, T value, JsonTypeInfo<T> type) =>
        new(statusCode, JsonSerializer.Serialize(value, type), NoHeaders);

    private static bool IsJsonContentType(string? value) =>
        value is not null
        && !FunctionSettings.HasUnpairedSurrogate(value)
        && MediaTypeHeaderValue.TryParse(value, out MediaTypeHeaderValue? media)
        && string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase)
        && (media.CharSet is null || string.Equals(media.CharSet.Trim('"'), "utf-8", StringComparison.OrdinalIgnoreCase));

    /// <summary>Reads at most <paramref name="limit"/> bytes; null when the body is larger.</summary>
    private static ReadOnlySpan<byte> StripUtf8Bom(byte[] bytes) =>
        bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes.AsSpan(3)
            : bytes.AsSpan();

    private static Task<byte[]?> ReadBoundedAsync(Stream body, int limit, CancellationToken cancellationToken) =>
        HttpGuardHelpers.ReadBoundedAsync(body, limit, cancellationToken, bufferSize: 81920);

    [LoggerMessage(EventId = 2000, Level = LogLevel.Warning,
        Message = "Delivery not acknowledged ({FailureCode}, {Count} record(s)); caller told to retry or rejected. Nothing retained.")]
    private static partial void LogDeliveryFailed(ILogger logger, string failureCode, int count);

    [LoggerMessage(EventId = 2001, Level = LogLevel.Warning,
        Message = "Entra signing metadata unavailable; ingest answered 503.")]
    private static partial void LogAuthenticationUnavailable(ILogger logger);

    [LoggerMessage(EventId = 2002, Level = LogLevel.Warning,
        Message = "Durable enqueue failed ({FailureCode}, {Count} record(s)); caller told to retry or rejected.")]
    private static partial void LogEnqueueFailed(ILogger logger, string failureCode, int count);

    [LoggerMessage(EventId = 2003, Level = LogLevel.Warning,
        Message = "Durable queue operation failed ({FailureCode}).")]
    private static partial void LogQueueOperationFailed(ILogger logger, string failureCode);

    [LoggerMessage(EventId = 2004, Level = LogLevel.Information,
        Message = "Operator {OperatorId} replayed {Replayed} dead-letter message(s) ({Skipped} skipped).")]
    private static partial void LogDeadLettersReplayed(ILogger logger, string operatorId, int replayed, int skipped);
}
