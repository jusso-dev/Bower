using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;

namespace Bower.Forwarding;

public enum SendOutcome
{
    /// <summary>Collector queued it (202) or already had it (200).</summary>
    Accepted,

    /// <summary>Collector decided not to keep it (policy reject or quarantine). Do not retry.</summary>
    Rejected,

    /// <summary>Backpressure or transient failure. Retry later without acknowledging the source.</summary>
    RetryLater,

    /// <summary>Ingest rate limit (429). Retry the same event shortly.</summary>
    Throttled,

    /// <summary>The ingest token was refused. Retry later; needs operator action.</summary>
    Unauthorized,

    /// <summary>Response could not prove a disposition for this event. Retry without settling.</summary>
    InvalidReceipt
}

/// <summary>
/// Posts single candidate events to a Bower collector and classifies the response.
/// Shared by agents (Docker sidecar, cloud sources) so every forwarder applies the
/// same at-least-once rule: acknowledge upstream only on Accepted or Rejected.
/// </summary>
public sealed class CollectorClient
{
    public const int MaximumIngestTokenLength = 16_384;
    private static readonly TimeSpan FallbackRequestTimeout = TimeSpan.FromSeconds(100);
    private static readonly TimeSpan MaximumRequestTimeout = TimeSpan.FromDays(1);
    private readonly HttpClient client;
    private readonly string? ingestToken;
    private readonly TimeProvider time;

    public CollectorClient(HttpClient client, string? ingestToken, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (ingestToken is not null
            && (ingestToken.Length > MaximumIngestTokenLength
                || ingestToken.Any(static ch => ch < 0x21 || ch > 0x7E)))
        {
            throw new ArgumentException(
                $"Ingest token must be at most {MaximumIngestTokenLength} printable ASCII characters without whitespace.",
                nameof(ingestToken));
        }

        this.client = client;
        this.ingestToken = ingestToken;
        time = clock ?? TimeProvider.System;
    }

    public Task<SendOutcome> SendAsync(string json, CancellationToken cancellationToken) =>
        SendAsync(json, null, cancellationToken);

    /// <summary>
    /// Posts one event with an optional <see cref="OriginHeader"/> value. The collector honours it
    /// only when this client's producer is listed in BOWER_ORIGIN_PRODUCERS.
    /// </summary>
    public async Task<SendOutcome> SendAsync(string json, string? origin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (origin is not null
            && (origin.Length > OriginHeader.MaximumHeaderLength
                || origin.Any(static ch => ch is < ' ' or > '~')))
        {
            throw new ArgumentException(
                $"Origin header must be at most {OriginHeader.MaximumHeaderLength} printable ASCII characters.",
                nameof(origin));
        }

        using HttpRequestMessage request = new(HttpMethod.Post, "v1/events")
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        string correlation = Guid.NewGuid().ToString("N");
        request.Headers.Add(IngestReceipt.Header, correlation);
        if (!string.IsNullOrEmpty(origin))
        {
            request.Headers.TryAddWithoutValidation(OriginHeader.Name, origin);
        }

        if (!string.IsNullOrEmpty(ingestToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ingestToken);
        }

        try
        {
            using CancellationTokenSource timer = new(ResolveRequestTimeout(), time);
            using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, timer.Token);
            using HttpResponseMessage response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                deadline.Token);
            HttpStatusCode status = response.StatusCode;
            SendOutcome outcome = Classify(status);
            if (outcome != SendOutcome.InvalidReceipt)
            {
                await DrainBestEffortAsync(response.Content, deadline.Token, cancellationToken);
                return outcome;
            }

            bool refusal = status is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity or HttpStatusCode.RequestEntityTooLarge;
            if (refusal &&
                (response.Headers.TryGetValues(IngestReceipt.Header, out var echoed) && echoed.SequenceEqual([correlation])
                || status == HttpStatusCode.RequestEntityTooLarge && request.Content.Headers.ContentLength > RedactedEventIdentity.MaximumDocumentBytes))
            {
                await DrainBestEffortAsync(response.Content, deadline.Token, cancellationToken);
                return SendOutcome.Rejected;
            }

            using JsonDocument? receipt = await ReadJsonAsync(response.Content, deadline.Token);
            return EvaluateReceipt(receipt, json, status, refusal);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException)
        {
            return SendOutcome.InvalidReceipt;
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException
                || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return SendOutcome.RetryLater;
        }
    }

    /// <summary>
    /// Cheap readiness probe. Queue sources call it before receiving so a collector outage
    /// does not burn upstream delivery attempts and push healthy messages to a dead-letter queue.
    /// </summary>
    public async Task<bool> IsReachableAsync(CancellationToken cancellationToken)
    {
        try
        {
            using HttpRequestMessage probe = new(HttpMethod.Get, "health/intake");
            if (!string.IsNullOrEmpty(ingestToken)) probe.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ingestToken);
            using CancellationTokenSource timer = new(ResolveRequestTimeout(), time);
            using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, timer.Token);
            using HttpResponseMessage response = await client.SendAsync(probe, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                await HttpGuardHelpers.DrainBoundedAsync(response.Content, 16 * 1024, deadline.Token);
                return false;
            }
            using JsonDocument? body = await ReadJsonAsync(response.Content, deadline.Token);
            return body is not null && IsReadyStatus(body.RootElement);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException or JsonException or ArgumentException
                || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            cancellationToken.ThrowIfCancellationRequested();
            return false;
        }
    }

    private static async Task DrainBestEffortAsync(HttpContent content, CancellationToken deadlineToken, CancellationToken callerToken)
    {
        try
        {
            await HttpGuardHelpers.DrainBoundedAsync(content, 16 * 1024, deadlineToken);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException
                || (exception is OperationCanceledException && !callerToken.IsCancellationRequested))
        {
            callerToken.ThrowIfCancellationRequested();
            // Keep the classified HTTP status even if draining the error body stalls or fails.
        }
    }

    private static async Task<JsonDocument?> ReadJsonAsync(HttpContent content, CancellationToken token)
    {
        if (!string.Equals(content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase))
        {
            await HttpGuardHelpers.DrainBoundedAsync(content, 16 * 1024, token);
            return null;
        }

        const int maxReceiptBytes = 64 * 1024;
        byte[]? body = await Bower.Abstractions.HttpGuardHelpers.ReadBoundedAsync(content, maxReceiptBytes + 3, token);
        if (body is null)
        {
            return null;
        }

        ReadOnlyMemory<byte> payload = body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF
            ? body.AsMemory(3)
            : body;
        if (payload.Length > maxReceiptBytes)
        {
            return null;
        }
        try
        {
            return JsonDocument.Parse(payload, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 });
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private TimeSpan ResolveRequestTimeout()
    {
        TimeSpan configured = client.Timeout != Timeout.InfiniteTimeSpan && client.Timeout > TimeSpan.Zero
            ? client.Timeout
            : FallbackRequestTimeout;
        return configured > MaximumRequestTimeout ? MaximumRequestTimeout : configured;
    }

    private static SendOutcome EvaluateReceipt(JsonDocument? receipt, string json, HttpStatusCode status, bool refusal)
    {
        try
        {
            string sentJson = json.StartsWith('\uFEFF') ? json[1..] : json;
            using JsonDocument sent = JsonDocument.Parse(sentJson, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 64 });
            if (receipt is null || Text(sent.RootElement, "eventId") is not { Length: > 0 } id
                || Text(receipt.RootElement, "eventId") != id) return SendOutcome.InvalidReceipt;
            if (refusal)
            {
                return (status, Text(receipt.RootElement, "decision")) is
                    (HttpStatusCode.BadRequest, "quarantine") or (HttpStatusCode.UnprocessableEntity, "reject")
                    ? SendOutcome.Rejected : SendOutcome.InvalidReceipt;
            }

            return ValidReceipt(receipt.RootElement, status) ? SendOutcome.Accepted : SendOutcome.InvalidReceipt;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return SendOutcome.InvalidReceipt;
        }
    }

    private static bool IsReadyStatus(JsonElement root)
    {
        try
        {
            return Text(root, "status") == "ready";
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static string? Text(JsonElement root, string key) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(key, out JsonElement field)
            && field.ValueKind == JsonValueKind.String ? field.GetString() : null;

    private static bool ValidReceipt(JsonElement receipt, HttpStatusCode status)
    {
        if (Text(receipt, "decision") is not ("accept" or "redactandaccept")) return false;

        string? disposition = null;
        foreach (JsonProperty field in receipt.EnumerateObject())
        {
            if (field.Name is not ("queued" or "duplicate" or "suppressed" or "delivered")) continue;
            if (field.Value.ValueKind == JsonValueKind.False) continue;
            if (field.Value.ValueKind != JsonValueKind.True || disposition is not null) return false;
            disposition = field.Name;
        }
        return disposition is not null && (disposition == "duplicate") == (status == HttpStatusCode.OK);
    }

    /// <summary>Classifies a bare HTTP status. A final disposition requires the receipt checked by SendAsync.</summary>
    public static SendOutcome Classify(HttpStatusCode status) =>
        status switch
        {
            HttpStatusCode.OK or HttpStatusCode.Accepted or HttpStatusCode.BadRequest
                or HttpStatusCode.UnprocessableEntity or HttpStatusCode.RequestEntityTooLarge => SendOutcome.InvalidReceipt,
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => SendOutcome.Unauthorized,
            HttpStatusCode.TooManyRequests => SendOutcome.Throttled,
            _ => SendOutcome.RetryLater
        };
}
