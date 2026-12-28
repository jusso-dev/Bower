using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Bower.Abstractions;

namespace Bower.Agent.Cloud.Gcp;

/// <summary>Supplies short-lived OAuth access tokens for Pub/Sub.</summary>
public interface IGoogleAccessTokenSource
{
    Task<string> GetAccessTokenAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Pub/Sub pull subscriber over the REST API. Messages are acknowledged only after the
/// collector settled them; released messages get a short ack deadline so Pub/Sub
/// redelivers them and applies the subscription's dead-letter policy.
/// </summary>
public sealed class PubSubMessageSource(
    HttpClient http,
    IGoogleAccessTokenSource tokens,
    string subscription,
    TimeProvider? clock = null)
    : ICloudMessageSource
{
    public const int MaximumBearerTokenLength = 16_384;
    private const int MaximumAckDeadlineSeconds = 600;
    private const int DefaultMaximumResponseBytes = 16 * 1024 * 1024;
    private static readonly TimeSpan MaximumRequestTimeout = TimeSpan.FromDays(1);
    private readonly TimeProvider clock = clock ?? TimeProvider.System;

    internal int MaximumResponseBytes { get; init; } = DefaultMaximumResponseBytes;

    public string Name => "gcp-pubsub";

    public async Task<IReadOnlyList<CloudMessage>> ReceiveAsync(int maximum, CancellationToken cancellationToken)
    {
        PullResponse? response = await PostAsync(
            "pull",
            new PullRequest(Math.Clamp(maximum, 1, 1000)),
            PubSubJsonContext.Default.PullRequest,
            PubSubJsonContext.Default.PullResponse,
            cancellationToken);
        return (response?.ReceivedMessages ?? [])
            .Where(item => item.AckId is not null)
            .Select(item => new CloudMessage(
                item.Message?.MessageId ?? "unknown",
                item.AckId!,
                Decode(item.Message?.Data),
                item.DeliveryAttempt ?? 0))
            .ToList();
    }

    public Task AcknowledgeAsync(CloudMessage message, CancellationToken cancellationToken) =>
        PostAsync(
            "acknowledge",
            new AcknowledgeRequest([message.Handle]),
            PubSubJsonContext.Default.AcknowledgeRequest,
            PubSubJsonContext.Default.JsonElement,
            cancellationToken);

    public Task ReleaseAsync(CloudMessage message, TimeSpan delay, CancellationToken cancellationToken) =>
        ModifyAsync(message, delay, cancellationToken);

    public Task ExtendAsync(CloudMessage message, TimeSpan lease, CancellationToken cancellationToken) =>
        ModifyAsync(message, lease, cancellationToken);

    private async Task ModifyAsync(CloudMessage message, TimeSpan deadline, CancellationToken cancellationToken) =>
        await PostAsync(
            "modifyAckDeadline",
            new ModifyAckDeadlineRequest(
                [message.Handle],
                (int)Math.Clamp(deadline.TotalSeconds, 0, MaximumAckDeadlineSeconds)),
            PubSubJsonContext.Default.ModifyAckDeadlineRequest,
            PubSubJsonContext.Default.JsonElement,
            cancellationToken);

    private async Task<TResponse?> PostAsync<TRequest, TResponse>(
        string verb,
        TRequest body,
        JsonTypeInfo<TRequest> requestType,
        JsonTypeInfo<TResponse> responseType,
        CancellationToken cancellationToken)
    {
        TimeSpan timeout = http.Timeout == Timeout.InfiniteTimeSpan ? TimeSpan.FromSeconds(100) : http.Timeout;
        if (timeout > MaximumRequestTimeout)
        {
            timeout = MaximumRequestTimeout;
        }

        using CancellationTokenSource? timeoutCts = timeout > TimeSpan.Zero
            ? new CancellationTokenSource(timeout, clock)
            : null;
        using CancellationTokenSource requestTimeout = timeoutCts is not null
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token)
            : CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        string token = await tokens.GetAccessTokenAsync(requestTimeout.Token);
        if (string.IsNullOrWhiteSpace(token)
            || token.Length > MaximumBearerTokenLength
            || token.Any(static c => c < 0x21 || c > 0x7E))
        {
            throw new InvalidOperationException("Google access token source returned an invalid bearer token.");
        }

        using HttpRequestMessage request = new(HttpMethod.Post, $"v1/{subscription}:{verb}")
        {
            Content = JsonContent.Create(body, requestType)
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using HttpResponseMessage response = await http.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, requestTimeout.Token);
        if (!response.IsSuccessStatusCode)
        {
            try
            {
                await HttpGuardHelpers.DrainBoundedAsync(response.Content, 16 * 1024, requestTimeout.Token);
            }
            catch (Exception exception) when (exception is IOException or HttpRequestException or OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Preserve the HTTP status code when the error body fails or stalls.
            }

            // Status only: error bodies can echo resource names but never need logging.
            throw new HttpRequestException($"Pub/Sub {verb} returned {(int)response.StatusCode}.", null, response.StatusCode);
        }

        int maximumRawBytes = MaximumResponseBytes <= int.MaxValue - 3 ? MaximumResponseBytes + 3 : int.MaxValue;
        byte[]? payload = await HttpGuardHelpers.ReadBoundedAsync(response.Content, maximumRawBytes, requestTimeout.Token)
            ?? throw new InvalidDataException($"Pub/Sub {verb} response exceeded the {MaximumResponseBytes} byte limit.");
        ReadOnlySpan<byte> span = payload.Length >= 3 && payload[0] == 0xEF && payload[1] == 0xBB && payload[2] == 0xBF
            ? payload.AsSpan(3)
            : payload;
        if (span.Length > MaximumResponseBytes)
        {
            throw new InvalidDataException($"Pub/Sub {verb} response exceeded the {MaximumResponseBytes} byte limit.");
        }
        try
        {
            return JsonSerializer.Deserialize(span, responseType);
        }
        catch (Exception exception) when (exception is InvalidOperationException or ArgumentException)
        {
            throw new JsonException($"Pub/Sub {verb} response contained invalid JSON or UTF-16 escape sequences.", exception);
        }
    }

    private static byte[] Decode(string? data)
    {
        if (string.IsNullOrEmpty(data))
        {
            return [];
        }

        try
        {
            return Convert.FromBase64String(data);
        }
        catch (FormatException)
        {
            // An undecodable body is malformed; the translator rejects empty data.
            return [];
        }
    }

    // Request bodies: Web defaults (camelCase), as JsonContent.Create used before.
    internal sealed record PullRequest(int MaxMessages);

    internal sealed record AcknowledgeRequest(IReadOnlyList<string> AckIds);

    internal sealed record ModifyAckDeadlineRequest(IReadOnlyList<string> AckIds, int AckDeadlineSeconds);

    internal sealed record PullResponse(
        [property: JsonPropertyName("receivedMessages")] IReadOnlyList<ReceivedMessage>? ReceivedMessages);

    internal sealed record ReceivedMessage(
        [property: JsonPropertyName("ackId")] string? AckId,
        [property: JsonPropertyName("message")] PubSubMessage? Message,
        [property: JsonPropertyName("deliveryAttempt")] int? DeliveryAttempt);

    internal sealed record PubSubMessage(
        [property: JsonPropertyName("data")] string? Data,
        [property: JsonPropertyName("messageId")] string? MessageId);
}

/// <summary>Source-generated Pub/Sub REST bodies with strict numbers and duplicate-key rejection.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    NumberHandling = JsonNumberHandling.Strict,
    AllowDuplicateProperties = false)]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(PubSubMessageSource.PullRequest))]
[JsonSerializable(typeof(PubSubMessageSource.AcknowledgeRequest))]
[JsonSerializable(typeof(PubSubMessageSource.ModifyAckDeadlineRequest))]
[JsonSerializable(typeof(PubSubMessageSource.PullResponse))]
internal sealed partial class PubSubJsonContext : JsonSerializerContext;
