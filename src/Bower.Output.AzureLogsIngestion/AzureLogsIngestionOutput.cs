using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Identity;
using Azure.Monitor.Ingestion;
using Bower.Abstractions;
using Bower.Dcr;

namespace Bower.Output.AzureLogsIngestion;

public sealed class AzureLogsIngestionOutput : IOutputAdapter, IOutputConcurrencyStatus, IDisposable
{
    private const int TargetBatchBytes = 1_000_000;
    private const int LargeSingletonPayloadBytes = 256 * 1024;
    private static readonly string[] RetryAfterHeaders = ["retry-after-ms", "x-ms-retry-after-ms", "Retry-After"];
    private readonly AzureLogsIngestionOptions options;
    private readonly LogsIngestionClient client;
    private readonly HttpClient? ownedHttpClient;
    private readonly TimeProvider clock;
    private readonly AdaptiveConcurrencyController concurrency;
    private int disposed;

    public AzureLogsIngestionOutput(
        AzureLogsIngestionOptions options,
        TokenCredential credential,
        LogsIngestionClientOptions? clientOptions = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(credential);
        options.Validate();
        this.options = options;
        clock = timeProvider ?? TimeProvider.System;
        // One controller per output (one DCR stream), or one per delivery with
        // ConcurrencyScope.Delivery. MaximumConcurrency is its ceiling.
        concurrency = new AdaptiveConcurrencyController(options.MaximumConcurrency);
        if (clientOptions is null)
        {
            // Bound HTTP connection pool lifetime so long-running collectors recycle sockets cleanly
            // and follow DNS/VIP changes without accumulating stale handles. Disable redirects and
            // cookies so bearer tokens and telemetry batches can never follow a redirect or store cookies.
            ownedHttpClient = new HttpClient(CreateHttpHandler(options.Endpoint), disposeHandler: true);
            clientOptions = new LogsIngestionClientOptions
            {
                Transport = new HttpClientTransport(ownedHttpClient)
            };
        }
        // Long server delays belong in the durable queue, never an in-memory SDK sleep.
        clientOptions.RetryPolicy = new DurableRetryPolicy(clientOptions.Retry, clock);
        clientOptions.AddPolicy(new ConcurrencyObserverPolicy(clock), HttpPipelinePosition.PerRetry);
        client = new LogsIngestionClient(options.Endpoint, credential, clientOptions);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0)
        {
            ownedHttpClient?.Dispose();
        }
    }

    internal static SocketsHttpHandler CreateHttpHandler(Uri? endpoint = null)
    {
        SocketsHttpHandler handler = new()
        {
            UseProxy = endpoint is null
                || (string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                    && !endpoint.IsLoopback),
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return handler;
    }

    public string Id => options.Id;

    public OutputConcurrencySnapshot? GetConcurrencySnapshot() => options.ConcurrencyScope == ConcurrencyScope.Output
        ? concurrency.Snapshot(Id, clock.GetUtcNow())
        : null;

    public async Task<DeliveryResult> DeliverAsync(
        IReadOnlyList<QueuedEvent> events,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        if (events.Count == 0)
        {
            return new DeliveryResult([], [], null);
        }

        List<PreparedRecord> records = new(events.Count);
        List<DeliveryFailure> failures = [];
        RecordEncoder encoder = new();
        foreach (QueuedEvent item in events)
        {
            if (!encoder.TryEncode(item.Payload, out byte[]? entry, out string? eventId))
            {
                // A payload that cannot be parsed (including a repeated top-level property,
                // which JsonObject cannot hold) will never succeed: dead-letter it alone
                // instead of failing the whole batch.
                failures.Add(new DeliveryFailure(item.EventId, "payload-invalid-json", false, null));
            }
            else if (!string.Equals(eventId, item.EventId, StringComparison.Ordinal))
            {
                failures.Add(new DeliveryFailure(item.EventId, "payload-event-id-mismatch", false, null));
            }
            else if (IngestionPreflight.Check(entry, options.Schema) is { Count: > 0 } issues)
            {
                // Azure would truncate, coerce or drop this row silently; dead-letter it
                // with the reason instead.
                failures.Add(new DeliveryFailure(item.EventId, $"preflight-{issues[0].Code}", false, null));
            }
            else if (entry.Length + 2 > MaximumBatchBytes)
            {
                failures.Add(new DeliveryFailure(item.EventId, "payload-too-large", false, null));
            }
            else
            {
                records.Add(new PreparedRecord(item.EventId, entry));
            }
        }

        if (records.Count == 0)
        {
            return new DeliveryResult([], failures, null);
        }

        // Own every request and its IDs. Never use SDK UploadFailed attribution: the
        // enumerable upload overload may attach another concurrent batch's records.
        // Pack multi-record requests to TargetBatchBytes (1,000,000 B) so gzip framing
        // on incompressible payloads stays inside Azure's 1 MiB request ceiling.
        List<List<PreparedRecord>> batches = [];
        List<PreparedRecord> current = [];
        int bytes = 2;
        foreach (PreparedRecord record in records)
        {
            if (current.Count > 0 && bytes + record.Utf8Json.Length + 1 > TargetBatchBytes)
            {
                batches.Add(current);
                current = [];
                bytes = 2;
            }

            bytes += record.Utf8Json.Length + (current.Count == 0 ? 0 : 1);
            current.Add(record);
        }

        if (current.Count > 0) batches.Add(current);
        ConcurrentBag<string> acknowledged = [];
        ConcurrentBag<DeliveryFailure> uploadFailures = [];
        ConcurrentBag<string> isolatedBadRequests = [];
        ConcurrentBag<string> isolatedPayloadTooLarge = [];
        // Keep configuration-wide 400 amplification bounded to 8 splits (at most 17 requests)
        // when nothing has succeeded; once a sibling batch succeeds, allow deeper bisection
        // so default 500-event batches can isolate poison records completely.
        int unconfirmedSplitsRemaining = 8;
        int confirmedSplitsRemaining = 16;
        int sizeSplitsRemaining = 32;
        // The observer policy reports every attempt of this delivery's uploads here.
        DeliveryScope scope = new(options.ConcurrencyScope == ConcurrencyScope.Output
            ? concurrency
            : new AdaptiveConcurrencyController(options.MaximumConcurrency));
        DeliveryScope.Current.Value = scope;
        List<Task> uploads = new(batches.Count);
        try
        {
            try
            {
                try
                {
                    for (int index = 0; index < batches.Count; index++)
                    {
                        // Back-pressure: wait for a slot under the adaptive limit, in batch order.
                        await scope.Controller.AcquireAsync(cancellationToken);
                        if (scope.HasCredentialFailed)
                        {
                            scope.Controller.Release();
                            foreach (PreparedRecord record in batches.Skip(index).SelectMany(batch => batch))
                            {
                                uploadFailures.Add(new DeliveryFailure(record.EventId, CredentialFailedCode, true, null));
                            }

                            break;
                        }

                        if (scope.PausedUntil(clock.GetUtcNow()) is { } until)
                        {
                            scope.Controller.Release();
                            // Never sent: keep the records retryable behind the destination circuit.
                            foreach (PreparedRecord record in batches.Skip(index).SelectMany(batch => batch))
                            {
                                uploadFailures.Add(new DeliveryFailure(record.EventId, "destination-azure-paused", true, until));
                            }

                            break;
                        }

                        uploads.Add(UploadSlotAsync(batches[index], cancellationToken));
                    }
                }
                finally
                {
                    // Observe every started upload, even when cancellation stopped the loop.
                    await Task.WhenAll(uploads).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                }

                await Task.WhenAll(uploads);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested && !acknowledged.IsEmpty)
            {
                // Every upload has stopped. Preserve successful owned batches when a later
                // request or slot wait was cancelled; do not replay known acknowledgements.
                HashSet<string> settled = new(acknowledged.Concat(uploadFailures.Select(item => item.EventId)), StringComparer.Ordinal);
                foreach (PreparedRecord record in records.Where(item => !settled.Contains(item.EventId)))
                {
                    uploadFailures.Add(new DeliveryFailure(record.EventId, "destination-azure-cancelled", true, null));
                }
            }
        }
        finally
        {
            DeliveryScope.Current.Value = null;
        }

        HashSet<string> accepted = new(acknowledged, StringComparer.Ordinal);
        HashSet<string> isolated = new(isolatedBadRequests, StringComparer.Ordinal);
        HashSet<string> isolatedTooLarge = new(isolatedPayloadTooLarge, StringComparer.Ordinal);
        Dictionary<string, int> recordSizes = new(records.Count, StringComparer.Ordinal);
        foreach (PreparedRecord record in records)
        {
            int length = record.Utf8Json.Length;
            if (!recordSizes.TryGetValue(record.EventId, out int existing) || length > existing)
            {
                recordSizes[record.EventId] = length;
            }
        }
        failures.AddRange(uploadFailures.Select(failure =>
        {
            if (accepted.Count > 0 && isolated.Contains(failure.EventId))
            {
                return failure with { Code = "azure-http-400-isolated", IsRetryable = false, RetryAfter = null };
            }

            if (isolatedTooLarge.Contains(failure.EventId)
                && (accepted.Count > 0 || recordSizes.GetValueOrDefault(failure.EventId) >= LargeSingletonPayloadBytes))
            {
                return failure with { Code = "azure-http-413-isolated", IsRetryable = false, RetryAfter = null };
            }

            return failure;
        }));
        return new DeliveryResult(
            records.Where(record => accepted.Contains(record.EventId)).Select(record => record.EventId).ToArray(),
            failures,
            accepted.Count == 0 ? null : "azure-logs-ingestion:accepted:owned-batches");

        bool TryTakeBadRequestSplit() => acknowledged.IsEmpty
            ? Interlocked.Decrement(ref unconfirmedSplitsRemaining) >= 0
            : Interlocked.Decrement(ref confirmedSplitsRemaining) >= 0;

        async Task UploadSlotAsync(List<PreparedRecord> batch, CancellationToken token)
        {
            try
            {
                await UploadBatchAsync(batch, token);
            }
            finally
            {
                scope.Controller.Release();
            }
        }

        async Task UploadBatchAsync(List<PreparedRecord> batch, CancellationToken token)
        {
            if (scope.HasCredentialFailed)
            {
                foreach (PreparedRecord record in batch)
                {
                    uploadFailures.Add(new DeliveryFailure(record.EventId, CredentialFailedCode, true, null));
                }

                return;
            }

            if (scope.PausedUntil(clock.GetUtcNow()) is { } activePause)
            {
                foreach (PreparedRecord record in batch)
                {
                    uploadFailures.Add(new DeliveryFailure(record.EventId, "destination-azure-paused", true, activePause));
                }

                return;
            }

            using MemoryStream body = new();
            body.WriteByte((byte)'[');
            for (int index = 0; index < batch.Count; index++)
            {
                if (index > 0) body.WriteByte((byte)',');
                body.Write(batch[index].Utf8Json.Span);
            }
            body.WriteByte((byte)']');
            using RequestContent content = RequestContent.Create(body.ToArray());
            int status;
            DateTimeOffset? retryAfter = null;
            bool retryCapped = false;
            bool credentialFailed = false;
            try
            {
                // Protocol overload sends exactly one owned request (AOT safe). NoThrow
                // preserves terminal response headers without exposing service bodies.
                using Response response = await client.UploadAsync(options.DcrImmutableId,
                    options.StreamName, content, context: new RequestContext
                    {
                        CancellationToken = token,
                        ErrorOptions = ErrorOptions.NoThrow
                    });
                status = response.Status;
                DateTimeOffset now = clock.GetUtcNow();
                retryAfter = ReadRetryAfter(response, now);
                DateTimeOffset maximumRetryAfter = AddBounded(now, MaximumDurableRetryDelay);
                retryCapped = retryAfter > maximumRetryAfter;
                if (retryCapped) retryAfter = maximumRetryAfter;
            }
            catch (Exception exception) when (exception is not OperationCanceledException || !token.IsCancellationRequested)
            {
                token.ThrowIfCancellationRequested();
                // Credential/transport exceptions may contain secrets. Never retain text, only
                // whether the credential was rejected (expired, revoked or disabled
                // credential, wrong tenant): operators must tell that from a network outage.
                status = 0;
                credentialFailed = IsCredentialFailure(exception);
                if (credentialFailed)
                {
                    scope.MarkCredentialFailed();
                }
            }

            if (status is >= 200 and < 300)
            {
                foreach (PreparedRecord record in batch) acknowledged.Add(record.EventId);
                return;
            }

            bool noActiveRetryAfter = retryAfter is null || retryAfter <= clock.GetUtcNow();
            // An ambiguous 400 is not proof of record poison, and a 413 can come from
            // gzip expansion or gateway body limits. Bounded bisection lets valid
            // siblings progress without tripping the queue-wide circuit breaker.
            if (batch.Count > 1 && noActiveRetryAfter
                && ((status == 400 && TryTakeBadRequestSplit())
                    || (status == 413 && Interlocked.Decrement(ref sizeSplitsRemaining) >= 0)))
            {
                int middle = batch.Count / 2;
                await UploadBatchAsync(batch.GetRange(0, middle), token);
                await UploadBatchAsync(batch.GetRange(middle, batch.Count - middle), token);
                return;
            }

            if (status == 400 && batch.Count == 1 && noActiveRetryAfter)
            {
                isolatedBadRequests.Add(batch[0].EventId);
            }
            else if (status == 413 && batch.Count == 1 && noActiveRetryAfter)
            {
                isolatedPayloadTooLarge.Add(batch[0].EventId);
            }

            foreach (PreparedRecord record in batch)
            {
                uploadFailures.Add(new DeliveryFailure(record.EventId,
                    credentialFailed ? CredentialFailedCode
                        : status == 0 ? "destination-azure-unavailable"
                        : $"destination-azure-http-{status}{(retryCapped ? ":retry-after-capped" : "")}",
                    true, retryAfter));
            }
        }
    }

    public const int MaximumBatchBytes = 1024 * 1024;

    /// <summary>
    /// Whether a token failure is the credential's fault rather than the network's (same
    /// rule). Walks inner and aggregate exceptions, because Azure.Core
    /// retries wrap attempts in an <see cref="AggregateException"/>:
    /// a rejection by the identity service (an MSAL 4xx other than 408/429, such as
    /// <c>invalid_client</c> or <c>unauthorized_client</c>) anywhere in the tree is a
    /// credential failure, even after a retried transport error; otherwise a transport
    /// cause (DNS, proxy, firewall, TLS, timeout) or a 5xx/408/429 from the identity
    /// service is a network outage; otherwise an Azure.Identity credential exception
    /// (missing or unusable configuration) is a credential failure.
    /// </summary>
    internal static bool IsCredentialFailure(Exception exception)
    {
        List<Exception> tree = [];
        Collect(exception, tree, depth: 0);
        if (tree.Any(item => item is Microsoft.Identity.Client.MsalServiceException { StatusCode: >= 400 and < 500 and not 408 and not 429 }))
        {
            return true;
        }

        if (tree.Any(item => item is HttpRequestException or System.Net.Sockets.SocketException or IOException
            or TimeoutException or OperationCanceledException or RequestFailedException { Status: 0 or >= 500 or 408 or 429 }
            or Microsoft.Identity.Client.MsalServiceException))
        {
            return false;
        }

        return tree.Any(item => item is AuthenticationFailedException or CredentialUnavailableException);

        static void Collect(Exception item, List<Exception> tree, int depth)
        {
            if (depth > 16)
            {
                return;
            }

            tree.Add(item);
            if (item is AggregateException aggregate)
            {
                foreach (Exception inner in aggregate.InnerExceptions)
                {
                    Collect(inner, tree, depth + 1);
                }
            }
            else if (item.InnerException is { } inner)
            {
                Collect(inner, tree, depth + 1);
            }
        }
    }

    /// <summary>
    /// The configured credential could not obtain a token. Retryable behind the durable
    /// destination circuit like any outage: queued records wait for the credential fix.
    /// </summary>
    public const string CredentialFailedCode = "destination-azure-credential-failed";
    public static readonly TimeSpan MaximumDurableRetryDelay = TimeSpan.FromHours(1);

    private sealed class DurableRetryPolicy(RetryOptions retry, TimeProvider clock) : RetryPolicy(retry.MaxRetries,
        retry.Mode == RetryMode.Fixed
            ? DelayStrategy.CreateFixedDelayStrategy(retry.Delay)
            : DelayStrategy.CreateExponentialDelayStrategy(retry.Delay, retry.MaxDelay))
    {
        private bool HasLongDelay(HttpMessage message)
        {
            if (!message.HasResponse)
            {
                return false;
            }

            DateTimeOffset now = clock.GetUtcNow();
            return ReadRetryAfter(message.Response, now) > AddBounded(now, TimeSpan.FromSeconds(60));
        }

        protected override bool ShouldRetry(HttpMessage message, Exception? exception) =>
            !HasLongDelay(message) && base.ShouldRetry(message, exception);

        protected override ValueTask<bool> ShouldRetryAsync(HttpMessage message, Exception? exception) =>
            HasLongDelay(message) ? ValueTask.FromResult(false) : base.ShouldRetryAsync(message, exception);
    }

    internal static DateTimeOffset AddBounded(DateTimeOffset timestamp, TimeSpan delta)
    {
        if (delta <= TimeSpan.Zero)
        {
            return timestamp;
        }

        DateTimeOffset utc = timestamp.ToUniversalTime();
        TimeSpan remainingUtc = DateTimeOffset.MaxValue - utc;
        if (delta >= remainingUtc)
        {
            return DateTimeOffset.MaxValue;
        }

        TimeSpan remainingLocal = DateTime.MaxValue - timestamp.DateTime;
        return delta <= remainingLocal ? timestamp.Add(delta) : utc.Add(delta);
    }

    internal static DateTimeOffset? ReadRetryAfter(Response response, DateTimeOffset now)
    {
        foreach (string name in RetryAfterHeaders)
        {
            if (!response.Headers.TryGetValue(name, out string? value)) continue;
            if (double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double number)
                && double.IsFinite(number) && number >= 0)
            {
                double seconds = name == "Retry-After" ? number : number / 1000;
                double maxSeconds = Math.Max(0, (DateTimeOffset.MaxValue - now.ToUniversalTime()).TotalSeconds - 1);
                return AddBounded(now, TimeSpan.FromSeconds(Math.Min(seconds, maxSeconds)));
            }
            if (name == "Retry-After" && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset date))
            {
                return date > now ? date : null;
            }
        }
        return null;
    }
}

public sealed record AzureLogsIngestionOptions
{
    public required string Id { get; init; }

    public required Uri Endpoint { get; init; }

    public required string DcrImmutableId { get; init; }

    public required string StreamName { get; init; }

    public int MaximumConcurrency { get; init; } = 4;

    /// <summary>What one adaptive controller bounds; see <see cref="AzureLogsIngestion.ConcurrencyScope"/>.</summary>
    public ConcurrencyScope ConcurrencyScope { get; init; } = ConcurrencyScope.Output;

    /// <summary>Stream schema used for preflight checks before upload.</summary>
    public SentinelSchema Schema { get; init; } = SentinelSchema.Default;

    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(Id);
        ArgumentNullException.ThrowIfNull(Endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(DcrImmutableId);
        ArgumentException.ThrowIfNullOrWhiteSpace(StreamName);
        if (Id.Any(char.IsControl)
            || DcrImmutableId.Any(ch => char.IsControl(ch) || char.IsWhiteSpace(ch))
            || StreamName.Any(ch => char.IsControl(ch) || char.IsWhiteSpace(ch))
            || HasUnpairedSurrogate(Id)
            || HasUnpairedSurrogate(DcrImmutableId)
            || HasUnpairedSurrogate(StreamName))
        {
            throw new ArgumentException("Azure ingestion identifiers must not contain invalid whitespace, control or unpaired surrogate characters.");
        }
        if (Endpoint.OriginalString.Any(char.IsControl) || HasUnpairedSurrogate(Endpoint.OriginalString))
        {
            throw new ArgumentException("Azure ingestion endpoint must not contain control or unpaired surrogate characters.");
        }

        if (!Endpoint.IsAbsoluteUri
            || !string.Equals(Endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || string.IsNullOrEmpty(Endpoint.Host))
        {
            throw new ArgumentException("Azure ingestion endpoint must use HTTPS with a non-empty host.");
        }

        if (!string.IsNullOrEmpty(Endpoint.UserInfo)
            || !string.IsNullOrEmpty(Endpoint.Query)
            || !string.IsNullOrEmpty(Endpoint.Fragment))
        {
            throw new ArgumentException("Azure ingestion endpoint must not include credentials, query strings or fragments.");
        }

        if (MaximumConcurrency is < 1 or > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(MaximumConcurrency));
        }

        if (!Enum.IsDefined(ConcurrencyScope))
        {
            throw new ArgumentOutOfRangeException(nameof(ConcurrencyScope));
        }

        ArgumentNullException.ThrowIfNull(Schema);
    }

    private static bool HasUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(current))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>What one adaptive concurrency controller bounds.</summary>
public enum ConcurrencyScope
{
    /// <summary>Every delivery of the output (one DCR stream): the collector's single delivery loop.</summary>
    Output,

    /// <summary>
    /// Each delivery on its own, as the fixed setting did: hosts that deliver many
    /// caller requests concurrently through one output (Azure Functions).
    /// </summary>
    Delivery
}

/// <summary>One upload entry: the record exactly as it is sent, and its event id.</summary>
internal sealed class PreparedRecord(string eventId, byte[] utf8Json)
{
    public string EventId { get; } = eventId;

    public ReadOnlyMemory<byte> Utf8Json { get; } = utf8Json;
}

/// <summary>
/// Re-serializes queued payloads into upload entries without building a DOM: one
/// <see cref="Utf8JsonReader"/> pass copied token by token to a <see cref="Utf8JsonWriter"/>
/// with default options. The bytes are what the SDK's JsonObject serializer wrote for
/// <c>JsonNode.Parse(payload)</c>: strings re-escaped with the default encoder, number
/// text, property order and nested repeated names kept, whitespace dropped. Not
/// thread-safe; one instance per delivery.
/// </summary>
internal sealed class RecordEncoder
{
    // JsonNode.Parse(string) rejects invalid UTF-16 instead of replacing it.
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private readonly ArrayBufferWriter<byte> output = new();
    private readonly HashSet<string> names = new(StringComparer.Ordinal);
    private byte[] scratch = [];

    /// <summary>
    /// Encodes one payload. False when it is not a single JSON object within the default
    /// 64-level depth, repeats a top-level property name, or holds invalid text.
    /// </summary>
    public bool TryEncode(
        string payload,
        [NotNullWhen(true)] out byte[]? entry,
        out string? eventId)
    {
        entry = null;
        eventId = null;
        byte[]? utf8 = null;
        try
        {
            utf8 = ArrayPool<byte>.Shared.Rent(StrictUtf8.GetByteCount(payload));
            int length = StrictUtf8.GetBytes(payload, utf8);
            output.ResetWrittenCount();
            names.Clear();
            using (Utf8JsonWriter writer = new(output))
            {
                if (!Copy(utf8.AsSpan(0, length), writer, out eventId))
                {
                    eventId = null;
                    return false;
                }
            }

            entry = output.WrittenSpan.ToArray();
            return true;
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or ArgumentException)
        {
            // Malformed JSON, invalid escapes or surrogates, or invalid UTF-16.
            eventId = null;
            return false;
        }
        finally
        {
            if (utf8 is not null)
            {
                ArrayPool<byte>.Shared.Return(utf8, clearArray: true);
            }
        }
    }

    private bool Copy(ReadOnlySpan<byte> utf8, Utf8JsonWriter writer, out string? eventId)
    {
        eventId = null;
        // Same limits as JsonNode.Parse: 64-level depth, no comments or trailing commas,
        // nothing after the object.
        Utf8JsonReader reader = new(utf8);
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            return false;
        }

        writer.WriteStartObject();
        bool readingEventId = false;
        while (reader.Read())
        {
            bool eventIdNext = false;
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    writer.WriteStartObject();
                    break;
                case JsonTokenType.EndObject:
                    writer.WriteEndObject();
                    break;
                case JsonTokenType.StartArray:
                    writer.WriteStartArray();
                    break;
                case JsonTokenType.EndArray:
                    writer.WriteEndArray();
                    break;
                case JsonTokenType.PropertyName when reader.CurrentDepth == 1:
                    // JsonObject throws on a repeated top-level name; nested repeats are
                    // copied through, as JsonNode.WriteTo copies nested elements.
                    string name = reader.GetString()!;
                    if (!names.Add(name))
                    {
                        return false;
                    }

                    eventIdNext = string.Equals(name, "eventId", StringComparison.Ordinal);
                    writer.WritePropertyName(name);
                    break;
                case JsonTokenType.PropertyName:
                    writer.WritePropertyName(Unescaped(ref reader));
                    break;
                case JsonTokenType.String:
                    if (readingEventId)
                    {
                        eventId = reader.GetString();
                    }

                    writer.WriteStringValue(Unescaped(ref reader));
                    break;
                case JsonTokenType.Number:
                    // Number text is kept verbatim (JsonElement.WriteTo semantics).
                    writer.WriteRawValue(reader.ValueSpan, skipInputValidation: true);
                    break;
                case JsonTokenType.True:
                    writer.WriteBooleanValue(true);
                    break;
                case JsonTokenType.False:
                    writer.WriteBooleanValue(false);
                    break;
                case JsonTokenType.Null:
                    writer.WriteNullValue();
                    break;
                default:
                    return false;
            }

            readingEventId = eventIdNext;
        }

        writer.Flush();
        return true;
    }

    /// <summary>Unescaped UTF-8 of the current string or property name.</summary>
    private ReadOnlySpan<byte> Unescaped(ref Utf8JsonReader reader)
    {
        if (!reader.ValueIsEscaped)
        {
            return reader.ValueSpan;
        }

        // Unescaping never makes the text longer.
        if (scratch.Length < reader.ValueSpan.Length)
        {
            scratch = new byte[Math.Max(reader.ValueSpan.Length, scratch.Length * 2)];
        }

        int written = reader.CopyString(scratch);
        return scratch.AsSpan(0, written);
    }
}
