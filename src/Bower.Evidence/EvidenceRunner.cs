using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Bower.Contracts;
using Bower.Integrity;

namespace Bower.Evidence;

public sealed record EvidenceOptions
{
    public required Uri CollectorUrl { get; init; }

    public string? IngestToken { get; init; }

    /// <summary>Log Analytics workspace (customer) id. Null runs in simulated mode.</summary>
    public string? WorkspaceId { get; init; }

    /// <summary>Workspace ARM resource id, for retention and region readout.</summary>
    public string? WorkspaceResourceId { get; init; }

    public string Table { get; init; } = "BowerSecurity_CL";

    public string ApplicationName { get; init; } = "BowerEvidence";

    public string Environment { get; init; } = "production";

    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(15);

    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// <see cref="ProbeProfiles.Generic"/> (default) or an opt-in <c>parser:PACK:INDEX</c>
    /// profile with a trusted fixture (<see cref="ParserProbeFixtures"/>).
    /// </summary>
    public string ProbeProfile { get; init; } = ProbeProfiles.Generic;
}

public interface ICanarySender
{
    Task<(int Status, JsonObject? Body)> SendAsync(Uri collector, string? token, string json, CancellationToken cancellationToken);
}

public sealed class HttpCanarySender(HttpClient http, TimeProvider? clock = null) : ICanarySender, IParserProbeSender
{
    private const int MaximumResponseBytes = 1024 * 1024;
    private readonly TimeProvider clock = clock ?? TimeProvider.System;
    private static readonly JsonDocumentOptions CollectorResponseJsonOptions = new()
    {
        AllowDuplicateProperties = false,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 64
    };

    public Task<(int Status, JsonObject? Body)> SendAsync(Uri collector, string? token, string json, CancellationToken cancellationToken) =>
        SendAsync(HttpMethod.Post, ResolveRelative(collector, "v1/events"), token, json, cancellationToken);

    public Task<(int Status, JsonObject? Body)> GetStatusAsync(Uri collector, string? token, CancellationToken cancellationToken) =>
        SendAsync(HttpMethod.Get, ResolveRelative(collector, "v1/status"), token, null, cancellationToken);

    public Task<(int Status, JsonObject? Body)> SendRecordAsync(
        Uri collector, string? token, string packId, int parserIndex, string json, CancellationToken cancellationToken) =>
        SendAsync(
            HttpMethod.Post,
            ResolveRelative(collector, $"v1/packs/{Uri.EscapeDataString(packId)}/parsers/{parserIndex.ToString(CultureInfo.InvariantCulture)}/events"),
            token,
            json,
            cancellationToken);

    private static Uri ResolveRelative(Uri collector, string relativePath)
    {
        ArgumentNullException.ThrowIfNull(collector);
        if (!collector.IsAbsoluteUri)
        {
            throw new ArgumentException("Collector URL must be an absolute URI.", nameof(collector));
        }

        string text = collector.AbsoluteUri;
        Uri baseUri = text.EndsWith('/') ? collector : new Uri(text + "/");
        return new Uri(baseUri, relativePath);
    }

    private async Task<(int Status, JsonObject? Body)> SendAsync(
        HttpMethod method, Uri uri, string? token, string? json, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        using HttpRequestMessage request = new(method, uri);
        if (json is not null)
        {
            request.Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
        }

        if (!string.IsNullOrEmpty(token))
        {
            if (token.Length > 4096 || BoundedResponseReader.ContainsInvalidTokenCharacter(token))
            {
                throw new ArgumentException("Ingest token must be at most 4096 printable ASCII characters without whitespace.", nameof(token));
            }

            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        TimeSpan timeout = BoundedResponseReader.ResolveTimeout(http);
        using CancellationTokenSource timeoutCts = new(timeout, clock);
        using CancellationTokenSource attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        try
        {
            using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attemptCts.Token);
            JsonObject? body = null;
            try
            {
                string? raw = await BoundedResponseReader.ReadStringAsync(response.Content, MaximumResponseBytes, attemptCts.Token);
                if (!string.IsNullOrWhiteSpace(raw))
                {
                    body = ParseStrictJsonObject(raw);
                }
            }
            catch (Exception exception) when (exception is JsonException or NotSupportedException or InvalidOperationException or ArgumentException)
            {
            }
            catch (Exception exception) when (!response.IsSuccessStatusCode
                && exception is IOException or HttpRequestException or OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Preserve non-2xx HTTP status (e.g. 401/403/503) if the error body stalls or resets.
            }

            return ((int)response.StatusCode, body);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw BoundedResponseReader.CreateTimeoutException(timeout, exception);
        }
    }

    private static JsonObject? ParseStrictJsonObject(string raw)
    {
        byte[] utf8 = BoundedResponseReader.StrictUtf8.GetBytes(raw);
        Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = CollectorResponseJsonOptions.MaxDepth });
        while (reader.Read())
        {
            if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName
                && BoundedResponseReader.ContainsUnpairedSurrogate(reader.GetString()))
            {
                return null;
            }
        }

        return JsonNode.Parse(utf8, documentOptions: CollectorResponseJsonOptions) as JsonObject;
    }
}

/// <summary>
/// Proves delivery end to end: emits a synthetic canary through the real collector
/// (redaction, policy, queue, output), then finds it in Sentinel with a KQL query
/// under a separate read-only identity. Never claims delivery without that query.
/// </summary>
public sealed partial class EvidenceRunner(
    ICanarySender sender,
    ILogAnalyticsQuery? query,
    IArmReader? arm,
    TimeProvider? clock = null,
    IParserProbeSender? parserSender = null)
{
    // Microsoft.OperationalInsights api-version; keep equal to Bower.Dcr.AzureApiVersions.LogAnalytics.
    private const string TableApiVersion = "2025-07-01";
    public const int MaximumEvidenceBundleBytes = 4 * 1024 * 1024;
    private static readonly TimeSpan MaximumPollInterval = TimeSpan.FromMilliseconds(uint.MaxValue - 1);
    private static readonly JsonDocumentOptions StrictEvidenceJsonOptions = new()
    {
        AllowDuplicateProperties = false,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 64
    };
    private readonly TimeProvider clock = clock ?? TimeProvider.System;

    public async Task<EvidenceBundle> RunAsync(EvidenceOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.CollectorUrl is null
            || BoundedResponseReader.ContainsControlCharacter(options.CollectorUrl.OriginalString)
            || BoundedResponseReader.ContainsUnpairedSurrogate(options.CollectorUrl.OriginalString)
            || !options.CollectorUrl.IsAbsoluteUri
            || options.CollectorUrl.Scheme is not ("http" or "https")
            || string.IsNullOrWhiteSpace(options.CollectorUrl.Host)
            || !string.IsNullOrEmpty(options.CollectorUrl.UserInfo)
            || !string.IsNullOrEmpty(options.CollectorUrl.Query)
            || !string.IsNullOrEmpty(options.CollectorUrl.Fragment))
        {
            throw new ArgumentException(
                "CollectorUrl must be an absolute http:// or https:// URL without credentials, query parameters or a fragment.",
                nameof(options));
        }

        if (options.Timeout < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Timeout cannot be negative.");
        }

        if (options.PollInterval < TimeSpan.Zero || options.PollInterval > MaximumPollInterval)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "PollInterval must be non-negative and within timer limits.");
        }

        if (!TableName().IsMatch(options.Table))
        {
            throw new ArgumentException("Table must be a Log Analytics table name such as BowerSecurity_CL.");
        }

        if (string.IsNullOrWhiteSpace(options.ApplicationName)
            || string.IsNullOrWhiteSpace(options.Environment)
            || BoundedResponseReader.ContainsControlCharacter(options.ApplicationName)
            || BoundedResponseReader.ContainsUnpairedSurrogate(options.ApplicationName)
            || BoundedResponseReader.ContainsControlCharacter(options.Environment)
            || BoundedResponseReader.ContainsUnpairedSurrogate(options.Environment)
            || (options.WorkspaceId is not null
                && (options.WorkspaceId.Length == 0
                    || BoundedResponseReader.ContainsControlOrWhitespaceCharacter(options.WorkspaceId)
                    || BoundedResponseReader.ContainsUnpairedSurrogate(options.WorkspaceId)))
            || (!string.IsNullOrEmpty(options.IngestToken)
                && (options.IngestToken.Length > 4096 || BoundedResponseReader.ContainsInvalidTokenCharacter(options.IngestToken))))
        {
            throw new ArgumentException("Evidence options contain invalid whitespace, non-ASCII, surrogate or control characters.", nameof(options));
        }

        if (!string.Equals(options.ProbeProfile ?? ProbeProfiles.Generic, ProbeProfiles.Generic, StringComparison.Ordinal))
        {
            return await RunParserProbeAsync(options, ProbeProfiles.ResolveParser(options.ProbeProfile!), cancellationToken);
        }

        bool simulated = options.WorkspaceId is null || query is null;
        DateTimeOffset sentAt = clock.GetUtcNow();
        string eventId = $"bower-canary-{Guid.CreateVersion7():N}";
        SecurityEventEnvelope canary = new()
        {
            SchemaVersion = SecurityEventEnvelope.CurrentSchemaVersion,
            EventId = eventId,
            EventOriginalId = eventId,
            TimeGenerated = sentAt,
            EventCategory = SecurityEventCategories.CollectorHealth,
            EventType = SecurityEventTypes.CollectorCanary,
            EventAction = "evidence.canary",
            EventResult = EventResult.Success,
            EventSeverity = EventSeverity.Informational,
            EventOutcomeReason = "Synthetic delivery-proof canary",
            Application = new ApplicationContext { Name = options.ApplicationName, Environment = options.Environment },
            Actor = new ActorContext { Username = "bower.evidence", Type = ActorType.System },
            Request = new RequestContext { CorrelationId = eventId },
            Labels = new Dictionary<string, string>(StringComparer.Ordinal) { ["evidenceType"] = "canary" }
        };

        // A collector that reports a non-Sentinel output (s3) gets no canary: its delivery
        // can never be evidenced in Sentinel, so the bundle says so instead of waiting.
        string? nonSentinelOutput = await ReadNonSentinelOutputAsync(options, cancellationToken);
        (int status, JsonObject? body) = nonSentinelOutput is not null ? (0, null) : await sender.SendAsync(
            options.CollectorUrl,
            options.IngestToken,
            JsonSerializer.Serialize(canary, BowerJson.Envelope),
            cancellationToken);
        JsonObject? canaryPolicy = body?["policy"] as JsonObject;
        CanaryRecord canaryRecord = new(
            eventId,
            sentAt,
            options.CollectorUrl.Host,
            status,
            ProbeOutcomes.Text(body?["decision"]),
            ProbeOutcomes.Text(canaryPolicy?["policyId"]));
        bool collectorAccepted = status is 200 or 202;

        List<string> limitations =
        [
            "Proves delivery for this canary at this time; it does not prove every event was delivered.",
            "Bundles hold metadata only: no event payloads or credentials."
        ];

        ArrivalRecord arrival = new(false, options.WorkspaceId, options.Table, null, 0, null, null, null, null, null);
        if (simulated)
        {
            limitations.Add("SIMULATED: no Sentinel query was run, so this bundle is not delivery evidence.");
        }

        if (nonSentinelOutput is not null)
        {
            limitations.Add(ProbeOutcomes.NonSentinelLimitation(nonSentinelOutput));
            arrival = arrival with { QueryError = ProbeOutcomes.CollectorOutputNotSentinel };
        }
        else if (!simulated && !collectorAccepted)
        {
            arrival = arrival with { QueryError = "collector-rejected-canary" };
        }
        else if (!simulated)
        {
            arrival = await PollAsync(options, eventId, sentAt, cancellationToken);
        }

        RetentionRecord? retention = await ReadRetentionAsync(options, cancellationToken);
        long? errors = simulated ? null : await ReadIngestionErrorsAsync(options, cancellationToken);
        string mode = simulated ? EvidenceModes.Simulated : arrival.Found ? EvidenceModes.Verified : EvidenceModes.Failed;
        return new EvidenceBundle(
            EvidenceBundle.CurrentSchema,
            mode,
            clock.GetUtcNow(),
            "bower",
            canaryRecord,
            arrival,
            retention,
            errors,
            ControlMapping.Map(mode, arrival, retention),
            limitations);
    }

    /// <summary>
    /// The non-Sentinel output the collector's <c>/v1/status</c> reports, or null when it
    /// reports none, the sender cannot read status, or status is unreadable (the generic
    /// probe then proceeds as before and only a Sentinel query can verify it).
    /// </summary>
    private async Task<string?> ReadNonSentinelOutputAsync(EvidenceOptions options, CancellationToken cancellationToken)
    {
        if ((parserSender ?? sender as IParserProbeSender) is not { } statusReader)
        {
            return null;
        }

        try
        {
            (int code, JsonObject? status) = await statusReader.GetStatusAsync(options.CollectorUrl, options.IngestToken, cancellationToken);
            return code == 200 ? ProbeOutcomes.NonSentinelOutput(status) : null;
        }
        catch (HttpRequestException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // HttpClient.Timeout elapsed (TaskCanceledException): status is unreadable, so the
            // probe proceeds. A cancelled run still stops.
            return null;
        }
    }

    /// <summary>
    /// Opt-in parser probe: reads the collector's loaded pack and policy configuration, posts
    /// the trusted fixture through the signed parser's HTTP intake (normal authentication,
    /// privacy, policy, queue and delivery), then queries the destination for exactly that
    /// event identity. Collector acceptance alone never verifies.
    /// </summary>
    private async Task<EvidenceBundle> RunParserProbeAsync(
        EvidenceOptions options, ParserProbeFixture fixture, CancellationToken cancellationToken)
    {
        IParserProbeSender probe = parserSender ?? sender as IParserProbeSender
            ?? throw new InvalidOperationException("The collector sender does not support parser probes.");
        bool simulated = options.WorkspaceId is null || query is null;
        DateTimeOffset sentAt = clock.GetUtcNow();
        string eventId = $"bower-probe-{Guid.CreateVersion7():N}";

        string? outcome = null;
        string? collectorPolicyHash = null;
        string? packVersion = null;
        string? packHash = null;
        string? parserStatus = null;
        string? nonSentinelOutput = null;
        (int statusCode, JsonObject? status) = await probe.GetStatusAsync(options.CollectorUrl, options.IngestToken, cancellationToken);
        if (statusCode is 401 or 403)
        {
            outcome = ProbeOutcomes.CollectorPermissionDenied;
        }
        else if (statusCode != 200 || status?["policy"] is not JsonObject policy)
        {
            outcome = ProbeOutcomes.CollectorStatusUnreadable;
        }
        else
        {
            collectorPolicyHash = ProbeOutcomes.Text(policy["hash"]);
            JsonObject? pack = (policy["packs"] as JsonArray)?.OfType<JsonObject>()
                .FirstOrDefault(item => ProbeOutcomes.Text(item["id"]) == fixture.PackId);
            packVersion = ProbeOutcomes.Text(pack?["version"]);
            packHash = ProbeOutcomes.Text(pack?["packHash"]);
            parserStatus = pack?["parserStatuses"] is JsonArray statuses && fixture.ParserIndex < statuses.Count
                ? ProbeOutcomes.Text(statuses[fixture.ParserIndex])
                : "absent";
            if (ProbeOutcomes.NonSentinelOutput(status) is { } output)
            {
                outcome = ProbeOutcomes.CollectorOutputNotSentinel;
                nonSentinelOutput = output;
            }
            else if (parserStatus != "active-local-json")
            {
                outcome = ProbeOutcomes.ParserInactive;
            }
        }

        int collectorStatus = 0;
        JsonObject? body = null;
        if (outcome is null)
        {
            (collectorStatus, body) = await probe.SendRecordAsync(
                options.CollectorUrl, options.IngestToken, fixture.PackId, fixture.ParserIndex,
                fixture.Render(eventId, sentAt), cancellationToken);
            outcome = ProbeOutcomes.Classify(collectorStatus, body, eventId);
        }

        JsonObject? eventPolicy = body?["policy"] as JsonObject;
        CanaryRecord canaryRecord = new(
            eventId,
            sentAt,
            options.CollectorUrl.Host,
            collectorStatus,
            ProbeOutcomes.Text(body?["decision"]),
            ProbeOutcomes.Text(eventPolicy?["policyId"]));

        List<string> limitations =
        [
            $"Proves delivery for this probe through {fixture.Path} at this time; it does not prove the untested paths listed in the probe record or that every event was delivered.",
            "Bundles hold metadata only: no event payloads or credentials."
        ];
        if (nonSentinelOutput is not null)
        {
            limitations.Add(ProbeOutcomes.NonSentinelLimitation(nonSentinelOutput));
        }

        ArrivalRecord arrival = new(false, options.WorkspaceId, options.Table, null, 0, null, null, null, null, null);
        DateTimeOffset? queriedAt = null;
        if (simulated)
        {
            limitations.Add("SIMULATED: no Sentinel query was run, so this bundle is not delivery evidence.");
            outcome ??= ProbeOutcomes.AcceptedNotVerified;
        }

        if (outcome is null)
        {
            (arrival, outcome, queriedAt) = await PollProbeAsync(
                options, eventId, fixture.ExpectedEventType, ProbeOutcomes.Text(eventPolicy?["policyHash"]), sentAt, cancellationToken);
        }
        else
        {
            arrival = arrival with { QueryError = outcome };
        }

        RetentionRecord? retention = await ReadRetentionAsync(options, cancellationToken);
        long? errors = simulated ? null : await ReadIngestionErrorsAsync(options, cancellationToken);
        string mode = simulated ? EvidenceModes.Simulated : outcome == ProbeOutcomes.Verified ? EvidenceModes.Verified : EvidenceModes.Failed;
        ProbeRecord record = new(
            fixture.Profile,
            $"POST {fixture.Path} -> parser -> privacy -> policy -> queue -> output -> {options.Table}",
            fixture.Id,
            fixture.PackId,
            fixture.ParserIndex,
            packVersion,
            packHash,
            parserStatus,
            collectorPolicyHash,
            eventId,
            fixture.ExpectedEventType,
            ProbeOutcomes.Text(eventPolicy?["policyId"]),
            ProbeOutcomes.Text(eventPolicy?["policyVersion"]),
            ProbeOutcomes.Text(eventPolicy?["policyHash"]),
            options.WorkspaceId,
            options.Table,
            queriedAt,
            outcome,
            ProbeOutcomes.UntestedPaths);
        return new EvidenceBundle(
            EvidenceBundle.CurrentSchema,
            mode,
            clock.GetUtcNow(),
            "bower",
            canaryRecord,
            arrival,
            retention,
            errors,
            ControlMapping.Map(mode, arrival, retention),
            limitations,
            record);
    }

    private async Task<(ArrivalRecord Arrival, string Outcome, DateTimeOffset? QueriedAt)> PollProbeAsync(
        EvidenceOptions options, string eventId, string expectedEventType, string? expectedPolicyHash, DateTimeOffset sentAt,
        CancellationToken cancellationToken)
    {
        string kql =
            $"{options.Table}\n| where TimeGenerated > ago(1d)\n| where EventId == \"{eventId}\"\n" +
            "| project TimeGenerated, IngestionTime = ingestion_time(), EventId, EventType, PolicyHash\n| take 1";
        ArrivalRecord missing = new(false, options.WorkspaceId, options.Table, kql, 0, null, null, null, null, null);
        DateTimeOffset deadline = AddClamped(clock.GetUtcNow(), options.Timeout);
        int attempts = 0;
        bool answered = false;
        while (true)
        {
            attempts++;
            DateTimeOffset queriedAt = clock.GetUtcNow();
            QueryRows result;
            try
            {
                result = await query!.QueryAsync(options.WorkspaceId!, kql, TimeSpan.FromDays(1), cancellationToken);
            }
            catch (Exception exception) when (exception is OperationCanceledException or TimeoutException && !cancellationToken.IsCancellationRequested)
            {
                result = new QueryRows([], ProbeOutcomes.QueryTimeoutCode);
            }
            catch (HttpRequestException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                result = new QueryRows([], ProbeOutcomes.QueryTransportCode);
            }

            string? error = result.Error;
            if (error is not null && ProbeOutcomes.IsPermissionError(error))
            {
                return (missing with { Attempts = attempts, QueryError = error }, ProbeOutcomes.DestinationPermissionDenied, queriedAt);
            }

            if (error is null && result.Rows.Count > 0 && result.Rows[0] is { } row)
            {
                // Only the exact probe identity, with the event type the parser should map, verifies.
                if (ProbeOutcomes.Text(row.GetValueOrDefault("EventId")) != eventId
                    || ProbeOutcomes.Text(row.GetValueOrDefault("EventType")) != expectedEventType)
                {
                    return (missing with { Attempts = attempts, QueryError = ProbeOutcomes.DestinationWrongEvent },
                        ProbeOutcomes.DestinationWrongEvent, queriedAt);
                }

                // The row must carry the policy hash the collector reported for this probe;
                // otherwise the evidence would not identify the configuration it tested.
                string? rowPolicyHash = ProbeOutcomes.Text(row.GetValueOrDefault("PolicyHash"));
                if (rowPolicyHash != expectedPolicyHash)
                {
                    return (missing with { Attempts = attempts, RowPolicyHash = rowPolicyHash, QueryError = ProbeOutcomes.ConfigurationMismatch },
                        ProbeOutcomes.ConfigurationMismatch, queriedAt);
                }

                DateTimeOffset? generated = ReadTime(row, "TimeGenerated");
                DateTimeOffset? ingested = ReadTime(row, "IngestionTime");
                return (new ArrivalRecord(
                    true, options.WorkspaceId, options.Table, kql, attempts, generated, ingested,
                    ingested is null ? null : Math.Round((ingested.Value - sentAt).TotalSeconds, 1),
                    rowPolicyHash,
                    null), ProbeOutcomes.Verified, queriedAt);
            }

            answered |= error is null;
            if (options.Timeout == TimeSpan.Zero || deadline - clock.GetUtcNow() < options.PollInterval)
            {
                // Any answered query means the destination was reachable and the row absent;
                // timeout or failure only when no query was ever answered. A partial or
                // invalid last answer may have hidden the probe row, so it fails closed and
                // never reports the row missing, even after an earlier clean answer.
                string outcome = error is ProbeOutcomes.QueryIncompleteCode or ProbeOutcomes.QueryInvalidResponseCode
                    ? ProbeOutcomes.DestinationQueryFailed
                    : answered || error is null ? ProbeOutcomes.DestinationRowMissing
                    : ProbeOutcomes.IsTimeoutError(error) ? ProbeOutcomes.DestinationTimeout : ProbeOutcomes.DestinationQueryFailed;
                return (missing with { Attempts = attempts, QueryError = outcome == ProbeOutcomes.DestinationRowMissing ? outcome : error },
                    outcome, queriedAt);
            }

            await Task.Delay(options.PollInterval, clock, cancellationToken);
        }
    }

    public static SignedEvidence Sign(EvidenceBundle bundle, string? privateKeyPem)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        JsonObject node = (JsonObject)JsonSerializer.SerializeToNode(bundle, EvidenceJsonContext.Default.EvidenceBundle)!;
        DetachedSignature? signature = privateKeyPem is null ? null : DetachedSigner.Sign(CanonicalJson.Bytes(node), privateKeyPem);
        return new SignedEvidence(node, signature);
    }

    /// <summary>
    /// Reads a signed bundle file. Anything that is not a JSON object with an object
    /// <c>bundle</c> and an optional signature fails with "Evidence bundle is unreadable."
    /// </summary>
    public static SignedEvidence Parse(string json)
    {
        if (json is not null && json.StartsWith('\uFEFF'))
        {
            json = json[1..];
        }

        if (string.IsNullOrWhiteSpace(json) || System.Text.Encoding.UTF8.GetByteCount(json) > MaximumEvidenceBundleBytes)
        {
            throw new InvalidDataException("Evidence bundle is unreadable.");
        }

        try
        {
            byte[] utf8 = BoundedResponseReader.StrictUtf8.GetBytes(json);
            Utf8JsonReader reader = new(utf8, new JsonReaderOptions { MaxDepth = StrictEvidenceJsonOptions.MaxDepth });
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName
                    && BoundedResponseReader.ContainsUnpairedSurrogate(reader.GetString()))
                {
                    throw new InvalidDataException("Evidence bundle is unreadable.");
                }
            }

            using (JsonDocument document = JsonDocument.Parse(utf8, StrictEvidenceJsonOptions))
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object)
                {
                    throw new InvalidDataException("Evidence bundle is unreadable.");
                }
            }

            SignedEvidence? evidence = JsonSerializer.Deserialize(utf8, EvidenceJsonContext.Default.SignedEvidence);
            if (evidence?.Bundle is not null)
            {
                return evidence;
            }
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or NotSupportedException or ArgumentException)
        {
        }

        throw new InvalidDataException("Evidence bundle is unreadable.");
    }

    /// <summary>The bundle's <c>mode</c>, or "unknown" when it is absent or not a string.</summary>
    public static string ModeOf(SignedEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        return evidence.Bundle["mode"] is JsonValue value && value.TryGetValue(out string? mode) ? mode : "unknown";
    }

    public static bool Verify(SignedEvidence evidence, IEnumerable<string> trustedPublicKeyPems)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        ArgumentNullException.ThrowIfNull(trustedPublicKeyPems);
        if (evidence.Bundle is null || evidence.Signature is null)
        {
            return false;
        }

        try
        {
            return DetachedSigner.Verify(CanonicalJson.Bytes(evidence.Bundle), evidence.Signature, trustedPublicKeyPems);
        }
        catch (Exception exception) when (exception is InvalidDataException or ArgumentException)
        {
            return false;
        }
    }

    private async Task<ArrivalRecord> PollAsync(EvidenceOptions options, string eventId, DateTimeOffset sentAt, CancellationToken cancellationToken)
    {
        string kql =
            $"{options.Table}\n| where TimeGenerated > ago(1d)\n| where EventId == \"{eventId}\"\n" +
            "| project TimeGenerated, IngestionTime = ingestion_time(), EventId, PolicyHash\n| take 1";
        DateTimeOffset deadline = AddClamped(clock.GetUtcNow(), options.Timeout);
        int attempts = 0;
        string? lastError = null;
        while (true)
        {
            attempts++;
            QueryRows result;
            try
            {
                result = await query!.QueryAsync(options.WorkspaceId!, kql, TimeSpan.FromDays(1), cancellationToken);
            }
            catch (Exception exception) when (exception is OperationCanceledException or TimeoutException && !cancellationToken.IsCancellationRequested)
            {
                result = new QueryRows([], ProbeOutcomes.QueryTimeoutCode);
            }
            catch (HttpRequestException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                result = new QueryRows([], ProbeOutcomes.QueryTransportCode);
            }

            lastError = result.Error;
            if (lastError is not null && ProbeOutcomes.IsPermissionError(lastError))
            {
                return new ArrivalRecord(false, options.WorkspaceId, options.Table, kql, attempts, null, null, null, null, lastError);
            }

            if (result.Error is null && result.Rows.Count > 0 && result.Rows[0] is { } row)
            {
                // When the destination returns EventId, fail closed if it does not match this canary.
                if (row.TryGetValue("EventId", out JsonNode? rowEventIdNode)
                    && !string.Equals(ProbeOutcomes.Text(rowEventIdNode), eventId, StringComparison.Ordinal))
                {
                    return new ArrivalRecord(false, options.WorkspaceId, options.Table, kql, attempts, null, null, null, null, ProbeOutcomes.DestinationWrongEvent);
                }

                DateTimeOffset? generated = ReadTime(row, "TimeGenerated");
                DateTimeOffset? ingested = ReadTime(row, "IngestionTime");
                return new ArrivalRecord(
                    true, options.WorkspaceId, options.Table, kql, attempts, generated, ingested,
                    ingested is null ? null : Math.Round((ingested.Value - sentAt).TotalSeconds, 1),
                    // A non-string hash identifies no configuration: absent, never a crash.
                    ProbeOutcomes.Text(row.GetValueOrDefault("PolicyHash")),
                    null);
            }

            if (options.Timeout == TimeSpan.Zero || deadline - clock.GetUtcNow() < options.PollInterval)
            {
                return new ArrivalRecord(false, options.WorkspaceId, options.Table, kql, attempts, null, null, null, null, lastError ?? "not-found-before-timeout");
            }

            await Task.Delay(options.PollInterval, clock, cancellationToken);
        }
    }

    private async Task<RetentionRecord?> ReadRetentionAsync(EvidenceOptions options, CancellationToken cancellationToken)
    {
        if (arm is null || string.IsNullOrWhiteSpace(options.WorkspaceResourceId))
        {
            return null;
        }

        JsonObject? workspace;
        JsonObject? table;
        try
        {
            workspace = await arm.GetAsync(options.WorkspaceResourceId, TableApiVersion, cancellationToken);
            table = await arm.GetAsync($"{options.WorkspaceResourceId}/tables/{options.Table}", TableApiVersion, cancellationToken);
        }
        catch (HttpRequestException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }

        JsonObject? properties = table?["properties"] as JsonObject;
        return new RetentionRecord(
            ProbeOutcomes.Text(properties?["plan"]),
            ReadInt(properties, "retentionInDays"),
            ReadInt(properties, "totalRetentionInDays"),
            ProbeOutcomes.Text(workspace?["location"]));
    }

    private async Task<long?> ReadIngestionErrorsAsync(EvidenceOptions options, CancellationToken cancellationToken)
    {
        // DCRLogErrors only exists when DCR error logging is enabled; absence is not an error.
        QueryRows result;
        try
        {
            result = await query!.QueryAsync(
                options.WorkspaceId!,
                "DCRLogErrors | where TimeGenerated > ago(1h) | summarize Errors = count()",
                TimeSpan.FromHours(1),
                cancellationToken);
        }
        catch (HttpRequestException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        return result.Error is null
            && result.Rows.Count > 0
            && result.Rows[0] is { } row
            && row.TryGetValue("Errors", out JsonNode? value)
            && value is JsonValue number
            && number.TryGetValue(out long count)
                ? count
                : null;
    }

    private static DateTimeOffset AddClamped(DateTimeOffset start, TimeSpan offset) =>
        DateTimeOffset.MaxValue - start <= offset ? DateTimeOffset.MaxValue : start + offset;

    private static DateTimeOffset? ReadTime(IReadOnlyDictionary<string, JsonNode?> row, string column) =>
        row.TryGetValue(column, out JsonNode? value)
        && value is JsonValue text
        && text.TryGetValue(out string? raw)
        && DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset parsed)
            ? parsed
            : null;

    private static int? ReadInt(JsonObject? properties, string name) =>
        properties?[name] is JsonValue value && value.TryGetValue(out int result) ? result : null;

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]{0,62}\z", RegexOptions.CultureInvariant)]
    private static partial Regex TableName();
}
