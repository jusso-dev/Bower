using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;

namespace Bower.Forwarding;

/// <summary>
/// Output for a downstream collector behind a relay (BOWER_OUTPUT=relay). Posts leased
/// events, already redacted and decided, to the relay exactly as the queue stores them.
/// The at-least-once rule of <see cref="CollectorClient"/> applies across the hop: an event
/// is acknowledged only when the relay reports it committed (accepted) or already held
/// (duplicate). Everything else stays in this collector's queue. The HttpClient carries the
/// mutual TLS client certificate and BOWER_RELAY_URL as its base address.
/// </summary>
public sealed class RelayOutput : IOutputAdapter, IDisposable
{
    public const string OutputId = "relay";

    /// <summary>Maximum non-destination 400/413 batch splits per delivery.</summary>
    public const int SplitBudget = 16;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly TimeSpan MaximumRequestDuration = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan MaximumRetryAfter = TimeSpan.FromHours(1);
    private readonly HttpClient client;
    private readonly string collectorId;
    private readonly TimeProvider time;
    private int disposed;

    public RelayOutput(HttpClient client, string collectorId, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (client.BaseAddress is null)
        {
            throw new ArgumentException("Relay HttpClient must have a BaseAddress.", nameof(client));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(collectorId);
        if (collectorId.Any(char.IsControl))
        {
            throw new ArgumentException("Collector id must not contain control characters.", nameof(collectorId));
        }

        try
        {
            _ = StrictUtf8.GetByteCount(collectorId);
        }
        catch (EncoderFallbackException exception)
        {
            throw new ArgumentException("Collector id must not contain unpaired UTF-16 surrogates.", nameof(collectorId), exception);
        }

        this.client = client;
        this.collectorId = collectorId;
        time = clock ?? TimeProvider.System;
    }

    public string Id => OutputId;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0)
        {
            client.Dispose();
        }
    }

    public async Task<DeliveryResult> DeliverAsync(
        IReadOnlyList<QueuedEvent> events,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(events);
        List<DeliveryFailure> failures = [];
        List<List<(QueuedEvent Event, byte[] Payload)>> batches = [];
        List<(QueuedEvent Event, byte[] Payload)> current = [];
        int bytes = 0;
        foreach (QueuedEvent item in events)
        {
            ArgumentNullException.ThrowIfNull(item, nameof(events));
            if (string.IsNullOrEmpty(item.Payload))
            {
                failures.Add(new DeliveryFailure(item.EventId, "payload-invalid-json", false, null));
                continue;
            }

            byte[] payload;
            try
            {
                payload = StrictUtf8.GetBytes(item.Payload);
                // Reject unpaired UTF-16 surrogates in event metadata before Utf8JsonWriter runs.
                _ = StrictUtf8.GetByteCount(item.EventId);
                _ = StrictUtf8.GetByteCount(item.Fingerprint);
            }
            catch (EncoderFallbackException)
            {
                failures.Add(new DeliveryFailure(item.EventId, "payload-invalid-json", false, null));
                continue;
            }

            if (payload.Length > RelayProtocol.MaximumPayloadBytes)
            {
                failures.Add(new DeliveryFailure(item.EventId, "payload-too-large", false, null));
                continue;
            }

            if (!IsJsonObject(payload))
            {
                // Never succeeds anywhere: dead-letter it alone, as the Azure output does.
                failures.Add(new DeliveryFailure(item.EventId, "payload-invalid-json", false, null));
                continue;
            }

            if (current.Count > 0
                && (current.Count == RelayProtocol.MaximumBatchEvents
                    || bytes + payload.Length > RelayProtocol.TargetBatchPayloadBytes))
            {
                batches.Add(current);
                current = [];
                bytes = 0;
            }

            current.Add((item, payload));
            bytes += payload.Length;
        }

        if (current.Count > 0)
        {
            batches.Add(current);
        }

        List<string> acknowledged = [];
        string? acknowledgement = null;
        int splitsRemaining = SplitBudget;
        for (int index = 0; index < batches.Count; index++)
        {
            List<(QueuedEvent Event, byte[] Payload)> batch = batches[index];
            BatchOutcome outcome;
            try
            {
                outcome = await SendAsync(batch, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested && acknowledged.Count > 0)
            {
                // Preserve earlier committed batches; never replay known relay acceptances.
                foreach ((QueuedEvent item, _) in batches.Skip(index).SelectMany(item => item))
                {
                    failures.Add(new DeliveryFailure(item.EventId, "destination-relay-cancelled", true, null));
                }

                break;
            }

            // A batch-level 400 or 413 can be triggered by one bad/oversized entry; bisect
            // with a bounded split budget so valid siblings in the same batch still make progress.
            if (batch.Count > 1
                && splitsRemaining > 0
                && outcome.Acknowledged.Count == 0
                && outcome.DestinationFailure is null
                && outcome.Failures.Count == batch.Count
                && outcome.Failures[0].Code is "relay-http-400" or "relay-http-413")
            {
                splitsRemaining--;
                int middle = batch.Count / 2;
                batches.Insert(index + 1, batch.GetRange(0, middle));
                batches.Insert(index + 2, batch.GetRange(middle, batch.Count - middle));
                continue;
            }

            acknowledged.AddRange(outcome.Acknowledged);
            failures.AddRange(outcome.Failures);
            acknowledgement = outcome.Acknowledgement ?? acknowledgement;
            if (outcome.DestinationFailure is { } stop)
            {
                // The relay is unavailable: keep the rest queued behind the destination
                // circuit instead of sending them into the same failure.
                foreach ((QueuedEvent item, _) in batches.Skip(index + 1).SelectMany(item => item))
                {
                    failures.Add(stop with { EventId = item.EventId });
                }

                break;
            }
        }

        return new DeliveryResult(acknowledged, failures, acknowledgement);
    }

    private async Task<BatchOutcome> SendAsync(
        List<(QueuedEvent Event, byte[] Payload)> batch,
        CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Post, RelayProtocol.BatchPath)
        {
            Content = new ByteArrayContent(Serialize(batch))
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        HttpStatusCode status;
        DateTimeOffset? retryAfter;
        byte[]? body = null;
        // ResponseHeadersRead ends HttpClient.Timeout at the headers. Keep a deadline
        // (driven by time) through the bounded body read so a stalled relay cannot hold delivery forever.
        TimeSpan requestTimeout = client.Timeout != Timeout.InfiniteTimeSpan && client.Timeout < MaximumRequestDuration
            ? client.Timeout
            : MaximumRequestDuration;
        using CancellationTokenSource timeout = new(requestTimeout, time);
        using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            using HttpResponseMessage response = await client.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            status = response.StatusCode;
            retryAfter = ReadRetryAfter(response.Headers.RetryAfter);
            if (status == HttpStatusCode.OK)
            {
                body = await ReadBoundedAsync(response.Content, deadline.Token);
            }
            else
            {
                try
                {
                    await HttpGuardHelpers.DrainBoundedAsync(response.Content, 16 * 1024, deadline.Token);
                }
                catch (Exception exception) when (
                    exception is HttpRequestException or IOException
                        || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    // Preserve the relay's HTTP status code and Retry-After header when an error body stalls.
                }
            }
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException
                || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Transport and TLS failures. Exception text is never kept.
            return Fail(batch, new DeliveryFailure(string.Empty, "destination-relay-unavailable", true, null));
        }

        if (status != HttpStatusCode.OK)
        {
            int code = (int)status;
            bool destination = code is 401 or 403 or 404 or 408 or 429 or >= 500;
            // A relay-wide refusal holds the stream (no poison budget spent). Any other 4xx
            // means this request was refused: retry with the attempt budget.
            return Fail(batch, new DeliveryFailure(
                string.Empty,
                destination ? $"destination-relay-http-{code}" : $"relay-http-{code}",
                true,
                retryAfter));
        }

        RelayBatchResponse? parsed = Parse(body);
        if (parsed is null)
        {
            return Fail(batch, new DeliveryFailure(string.Empty, "destination-relay-response-invalid", true, null));
        }

        Dictionary<string, RelayEventResult> results = new(StringComparer.Ordinal);
        HashSet<string> sent = batch.Select(item => item.Event.EventId).ToHashSet(StringComparer.Ordinal);
        foreach (RelayEventResult result in parsed.Results)
        {
            if (!sent.Contains(result.EventId) || !results.TryAdd(result.EventId, result)
                || result.Status is not (RelayEventStatuses.Accepted or RelayEventStatuses.Duplicate or RelayEventStatuses.Rejected))
            {
                return Fail(batch, new DeliveryFailure(string.Empty, "destination-relay-response-invalid", true, null));
            }
        }

        List<string> acknowledged = [];
        List<DeliveryFailure> failures = [];
        foreach ((QueuedEvent item, _) in batch)
        {
            if (!results.TryGetValue(item.EventId, out RelayEventResult? result))
            {
                failures.Add(new DeliveryFailure(item.EventId, "destination-relay-result-missing", true, null));
            }
            else if (result.Status is RelayEventStatuses.Accepted or RelayEventStatuses.Duplicate)
            {
                acknowledged.Add(item.EventId);
            }
            else
            {
                // An explicit rejection is permanent, so it is dead-lettered here,
                // where the operator who owns the source can see it.
                string code = result.Status == RelayEventStatuses.Rejected && RelayProtocol.IsValidCode(result.Code)
                    ? result.Code!
                    : "unknown";
                failures.Add(new DeliveryFailure(item.EventId, $"relay-rejected:{code}", false, null));
            }
        }

        return new BatchOutcome(
            acknowledged,
            failures,
            acknowledged.Count == 0
                ? null
                : string.Create(CultureInfo.InvariantCulture, $"relay:{parsed.RelayId}:ledger:{parsed.Ledger.Sequence}"),
            failures.FirstOrDefault(failure => failure.IsDestinationFailure));
    }

    private static BatchOutcome Fail(
        List<(QueuedEvent Event, byte[] Payload)> batch,
        DeliveryFailure failure)
    {
        DeliveryFailure[] failures = [.. batch.Select(item => failure with { EventId = item.Event.EventId })];
        return new BatchOutcome([], failures, null, failure.IsDestinationFailure ? failure : null);
    }

    private byte[] Serialize(List<(QueuedEvent Event, byte[] Payload)> batch)
    {
        ArrayBufferWriter<byte> buffer = new();
        using (Utf8JsonWriter writer = new(buffer, new JsonWriterOptions { SkipValidation = false }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", RelayProtocol.SchemaVersion);
            writer.WriteString("collectorId", collectorId);
            writer.WriteStartArray("events");
            foreach ((QueuedEvent item, byte[] payload) in batch)
            {
                writer.WriteStartObject();
                writer.WriteString("eventId", item.EventId);
                writer.WriteString("fingerprint", item.Fingerprint);
                // The stored bytes, unchanged: the relay's ledger then hashes the same payload.
                writer.WritePropertyName("payload");
                writer.WriteRawValue(payload, skipInputValidation: true);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    private static bool IsJsonObject(byte[] payload)
    {
        try
        {
            Utf8JsonReader reader = new(payload, new JsonReaderOptions { MaxDepth = 32 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            // Decode every string and property name so escaped lone UTF-16 surrogates fail
            // closed locally instead of poisoning a multi-event relay batch.
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName)
                {
                    _ = reader.GetString();
                }
            }

            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
            return document.RootElement.ValueKind == JsonValueKind.Object;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static RelayBatchResponse? Parse(byte[]? body)
    {
        if (body is null)
        {
            return null;
        }

        try
        {
            ReadOnlyMemory<byte> payload = body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF
                ? body.AsMemory(3)
                : body;
            if (payload.Length > RelayProtocol.MaximumResponseBytes)
            {
                return null;
            }

            using (JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 }))
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }
            }

            RelayBatchResponse? response = JsonSerializer.Deserialize(payload.Span, RelayJsonContext.Default.RelayBatchResponse);
            return response is { SchemaVersion: RelayProtocol.SchemaVersion, Results: not null, Ledger: not null }
                && RelayProtocol.IsValidIdentifier(response.RelayId)
                && response.Ledger.Sequence >= 0
                && !string.IsNullOrWhiteSpace(response.Ledger.Hash)
                && response.Ledger.Hash.Length <= 256
                && !HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(response.Ledger.Hash)
                && response.Results.All(result => result is { EventId: not null, Status: not null })
                    ? response
                    : null;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static Task<byte[]?> ReadBoundedAsync(HttpContent content, CancellationToken cancellationToken) =>
        HttpGuardHelpers.ReadBoundedAsync(content, RelayProtocol.MaximumResponseBytes + 3, cancellationToken);

    private DateTimeOffset? ReadRetryAfter(RetryConditionHeaderValue? header) =>
        HttpGuardHelpers.ReadRetryAfter(header, time.GetUtcNow(), MaximumRetryAfter);

    private sealed record BatchOutcome(
        IReadOnlyList<string> Acknowledged,
        IReadOnlyList<DeliveryFailure> Failures,
        string? Acknowledgement,
        DeliveryFailure? DestinationFailure);
}
