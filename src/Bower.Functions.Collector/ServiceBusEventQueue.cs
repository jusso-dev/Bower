using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Messaging.ServiceBus;
using Azure.Messaging.ServiceBus.Administration;
using Bower.Abstractions;

namespace Bower.Functions.Collector;

/// <summary>
/// Redacted, policy-approved event envelope carried on Service Bus. Never holds unredacted
/// producer input or secrets.
/// </summary>
public sealed record ServiceBusQueuedEnvelope(
    string EventId,
    string Fingerprint,
    string Payload,
    DateTimeOffset EnqueuedAtUtc,
    string? EventType);

public enum EnqueueFailureKind
{
    None,
    Transient,
    Throttled,
    MessageTooLarge
}

public sealed record DurableEnqueueResult(
    bool Succeeded,
    EnqueueFailureKind FailureKind = EnqueueFailureKind.None,
    string? FailureCode = null,
    TimeSpan? RetryAfter = null)
{
    public static readonly DurableEnqueueResult Success = new(true);

    public static DurableEnqueueResult Fail(EnqueueFailureKind kind, string code, TimeSpan? retryAfter = null) =>
        new(false, kind, code, retryAfter);
}

public sealed record DurableQueueMetrics(
    long ActiveMessages,
    long DeadLetterMessages,
    long ScheduledMessages);

public sealed record DeadLetterReasonCount(string Reason, int Count);

/// <summary>
/// Metadata-only dead-letter summary returned to the management API and console.
/// Never carries event payloads, actor fields or secrets.
/// </summary>
public sealed record DeadLetterMessageMetadata(
    long SequenceNumber,
    string MessageId,
    string? EventId,
    string? EventType,
    string Reason,
    DateTimeOffset EnqueuedAtUtc,
    int DeliveryCount,
    long SizeBytes);

public sealed record DurableDeadLetterSnapshot(
    string QueueName,
    long ActiveMessages,
    long DeadLetterMessages,
    long ScheduledMessages,
    IReadOnlyList<DeadLetterReasonCount> ReasonCounts,
    IReadOnlyList<DeadLetterMessageMetadata> Items);

public sealed record DurableDeadLetterReplayRequest(
    IReadOnlyList<long>? SequenceNumbers = null,
    string? Reason = null,
    int MaxCount = 50);

public sealed record DurableDeadLetterReplayResult(
    int Replayed,
    int Skipped,
    IReadOnlyList<long> ReplayedSequenceNumbers);

public interface IDurableIngestBroker
{
    string QueueName { get; }

    int MaximumMessageBytes { get; }

    Task<DurableEnqueueResult> EnqueueAsync(
        IReadOnlyList<QueuedEvent> events,
        CancellationToken cancellationToken);

    Task<DurableQueueMetrics?> GetMetricsAsync(CancellationToken cancellationToken);

    Task<DurableDeadLetterSnapshot> PeekDeadLettersAsync(int maxCount, CancellationToken cancellationToken);

    Task<DurableDeadLetterReplayResult> ReplayDeadLettersAsync(
        DurableDeadLetterReplayRequest request,
        string operatorId,
        CancellationToken cancellationToken);
}

/// <summary>
/// Pure framing helpers shared by intake, delivery and tests.
/// </summary>
public static class ServiceBusEnvelopeCodec
{
    /// <summary>
    /// Standard Service Bus limits messages to 256 KiB including AMQP headers; reserve 16 KiB
    /// for broker and application properties so oversized events return permanent 413 before send.
    /// </summary>
    public const int StandardMaxBodyBytes = 240 * 1024;

    /// <summary>
    /// Premium Service Bus allows 1 MiB frames; reserve 64 KiB for AMQP framing headroom.
    /// </summary>
    public const int PremiumMaxBodyBytes = 960 * 1024;

    public const int MaximumServiceBusMessageIdLength = 128;
    public const int MaximumDeadLetterPeek = 200;
    public const int MaximumDeadLetterReplay = 200;

    public static int MaximumBodyBytes(ServiceBusTier tier) => tier switch
    {
        ServiceBusTier.Standard => StandardMaxBodyBytes,
        ServiceBusTier.Premium => PremiumMaxBodyBytes,
        _ => StandardMaxBodyBytes
    };

    /// <summary>
    /// Retry-stable Service Bus <c>MessageId</c> derived strictly from Bower's identity
    /// fingerprint (<see cref="Bower.Persistence.EventIdentity"/>), never from redacted payload
    /// content. Remains identical across privacy HMAC key rotations and fits inside Service Bus's
    /// 128-character limit.
    /// </summary>
    public static string BuildMessageId(QueuedEvent item)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentException.ThrowIfNullOrWhiteSpace(item.Fingerprint);
        if (item.Fingerprint.Length <= MaximumServiceBusMessageIdLength)
        {
            return item.Fingerprint;
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(item.Fingerprint));
        return "sha256:sb:" + Convert.ToHexStringLower(hash);
    }

    /// <summary>
    /// Fresh deterministic <c>MessageId</c> for an operator-audited dead-letter replay so
    /// Service Bus duplicate detection does not drop an intentional replay within the window.
    /// </summary>
    public static string BuildReplayMessageId(string originalMessageId, long sequenceNumber)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Create(CultureInfo.InvariantCulture, $"replay\u001f{originalMessageId}\u001f{sequenceNumber}")));
        return "replay:" + Convert.ToHexStringLower(hash);
    }

    public static (ServiceBusQueuedEnvelope Envelope, byte[] Bytes) Encode(QueuedEvent item)
    {
        ArgumentNullException.ThrowIfNull(item);
        string? eventType = ExtractEventType(item.Payload);
        ServiceBusQueuedEnvelope envelope = new(
            item.EventId,
            item.Fingerprint,
            item.Payload,
            item.ReceivedAt,
            eventType);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(envelope, FunctionJsonContext.Default.ServiceBusQueuedEnvelope);
        return (envelope, bytes);
    }

    public static bool TryDecode(BinaryData body, int maxBytes, out ServiceBusQueuedEnvelope? envelope)
    {
        envelope = null;
        ReadOnlyMemory<byte> memory = body.ToMemory();
        if (memory.Length == 0 || memory.Length > maxBytes)
        {
            return false;
        }

        try
        {
            ServiceBusQueuedEnvelope? parsed = JsonSerializer.Deserialize(
                memory.Span, FunctionJsonContext.Default.ServiceBusQueuedEnvelope);
            if (parsed is null
                || string.IsNullOrWhiteSpace(parsed.EventId)
                || string.IsNullOrWhiteSpace(parsed.Fingerprint)
                || string.IsNullOrWhiteSpace(parsed.Payload))
            {
                return false;
            }

            envelope = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    internal static string? ExtractEventType(string payload)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 16 });
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("eventType", out JsonElement property)
                && property.ValueKind == JsonValueKind.String)
            {
                string? value = property.GetString();
                return value is { Length: > 0 and <= 128 } ? value : null;
            }
        }
        catch (JsonException)
        {
            // Ignore; eventType is optional diagnostic metadata only.
        }

        return null;
    }
}

/// <summary>
/// Azure Service Bus durable queue client authenticated exclusively with managed identity
/// (<see cref="TokenCredential"/>). Never accepts connection strings or SAS keys.
/// </summary>
public sealed class AzureServiceBusIngestBroker : IDurableIngestBroker, IAsyncDisposable
{
    public const string PropertyEventId = "bower.eventId";
    public const string PropertyEventType = "bower.eventType";
    public const string PropertyFingerprint = "bower.fingerprint";
    public const string PropertyEnqueuedAtUtc = "bower.enqueuedAtUtc";
    public const string PropertyReplayedBy = "bower.replayedBy";
    public const string PropertyReplayedAtUtc = "bower.replayedAtUtc";
    public const string PropertyOriginalSequenceNumber = "bower.originalSequenceNumber";

    private readonly ServiceBusClient client;
    private readonly ServiceBusSender sender;
    private readonly ServiceBusAdministrationClient adminClient;
    private readonly TimeProvider clock;

    public AzureServiceBusIngestBroker(
        string fullyQualifiedNamespace,
        string queueName,
        ServiceBusTier tier,
        TokenCredential credential,
        TimeProvider? clock = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fullyQualifiedNamespace);
        ArgumentException.ThrowIfNullOrWhiteSpace(queueName);
        ArgumentNullException.ThrowIfNull(credential);

        QueueName = queueName;
        MaximumMessageBytes = ServiceBusEnvelopeCodec.MaximumBodyBytes(tier);
        this.clock = clock ?? TimeProvider.System;
        client = new ServiceBusClient(fullyQualifiedNamespace, credential, new ServiceBusClientOptions
        {
            RetryOptions = new ServiceBusRetryOptions
            {
                Mode = ServiceBusRetryMode.Exponential,
                MaxRetries = 2,
                Delay = TimeSpan.FromMilliseconds(300),
                MaxDelay = TimeSpan.FromSeconds(3),
                TryTimeout = TimeSpan.FromSeconds(10)
            }
        });
        sender = client.CreateSender(queueName);
        adminClient = new ServiceBusAdministrationClient(fullyQualifiedNamespace, credential);
    }

    public string QueueName { get; }

    public int MaximumMessageBytes { get; }

    public async Task<DurableEnqueueResult> EnqueueAsync(
        IReadOnlyList<QueuedEvent> events,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(events);
        if (events.Count == 0)
        {
            return DurableEnqueueResult.Success;
        }

        List<ServiceBusMessage> messages = new(events.Count);
        foreach (QueuedEvent item in events)
        {
            (ServiceBusQueuedEnvelope envelope, byte[] bytes) = ServiceBusEnvelopeCodec.Encode(item);
            if (bytes.Length > MaximumMessageBytes)
            {
                return DurableEnqueueResult.Fail(EnqueueFailureKind.MessageTooLarge, "servicebus-message-size-limit-exceeded");
            }

            ServiceBusMessage message = new(bytes)
            {
                MessageId = ServiceBusEnvelopeCodec.BuildMessageId(item),
                ContentType = "application/json"
            };
            message.ApplicationProperties[PropertyEventId] = envelope.EventId;
            message.ApplicationProperties[PropertyFingerprint] = envelope.Fingerprint;
            message.ApplicationProperties[PropertyEnqueuedAtUtc] = envelope.EnqueuedAtUtc.ToString("O");
            if (envelope.EventType is not null)
            {
                message.ApplicationProperties[PropertyEventType] = envelope.EventType;
            }

            messages.Add(message);
        }

        try
        {
            using ServiceBusMessageBatch batch = await sender.CreateMessageBatchAsync(cancellationToken);
            foreach (ServiceBusMessage message in messages)
            {
                if (!batch.TryAddMessage(message))
                {
                    return DurableEnqueueResult.Fail(EnqueueFailureKind.MessageTooLarge, "servicebus-message-size-limit-exceeded");
                }
            }

            await sender.SendMessagesAsync(batch, cancellationToken);
            return DurableEnqueueResult.Success;
        }
        catch (ServiceBusException exception) when (exception.Reason == ServiceBusFailureReason.MessageSizeExceeded)
        {
            return DurableEnqueueResult.Fail(EnqueueFailureKind.MessageTooLarge, "servicebus-message-size-limit-exceeded");
        }
        catch (ServiceBusException exception) when (exception.Reason is ServiceBusFailureReason.ServiceBusy
            or ServiceBusFailureReason.QuotaExceeded)
        {
            return DurableEnqueueResult.Fail(EnqueueFailureKind.Throttled, "servicebus-throttled", TimeSpan.FromSeconds(10));
        }
        catch (ServiceBusException)
        {
            return DurableEnqueueResult.Fail(EnqueueFailureKind.Transient, "servicebus-unavailable", TimeSpan.FromSeconds(10));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return DurableEnqueueResult.Fail(EnqueueFailureKind.Transient, "servicebus-unavailable", TimeSpan.FromSeconds(10));
        }
    }

    public async Task<DurableQueueMetrics?> GetMetricsAsync(CancellationToken cancellationToken)
    {
        try
        {
            QueueRuntimeProperties properties = (await adminClient.GetQueueRuntimePropertiesAsync(QueueName, cancellationToken)).Value;
            return new DurableQueueMetrics(
                properties.ActiveMessageCount,
                properties.DeadLetterMessageCount,
                properties.ScheduledMessageCount);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return null;
        }
    }

    public async Task<DurableDeadLetterSnapshot> PeekDeadLettersAsync(int maxCount, CancellationToken cancellationToken)
    {
        int bounded = Math.Clamp(maxCount, 1, ServiceBusEnvelopeCodec.MaximumDeadLetterPeek);
        DurableQueueMetrics metrics = await GetMetricsAsync(cancellationToken) ?? new DurableQueueMetrics(0, 0, 0);

        await using ServiceBusReceiver receiver = client.CreateReceiver(QueueName, new ServiceBusReceiverOptions
        {
            SubQueue = SubQueue.DeadLetter,
            ReceiveMode = ServiceBusReceiveMode.PeekLock
        });

        IReadOnlyList<ServiceBusReceivedMessage> peeked = await receiver.PeekMessagesAsync(bounded, cancellationToken: cancellationToken);
        List<DeadLetterMessageMetadata> items = new(peeked.Count);
        Dictionary<string, int> reasons = new(StringComparer.Ordinal);
        foreach (ServiceBusReceivedMessage message in peeked)
        {
            string reason = string.IsNullOrWhiteSpace(message.DeadLetterReason) ? "unknown" : message.DeadLetterReason;
            reasons[reason] = reasons.TryGetValue(reason, out int current) ? current + 1 : 1;

            string? eventId = ReadSafeProperty(message, PropertyEventId, 128);
            string? eventType = ReadSafeProperty(message, PropertyEventType, 128);
            items.Add(new DeadLetterMessageMetadata(
                message.SequenceNumber,
                message.MessageId ?? string.Empty,
                eventId,
                eventType,
                reason,
                message.EnqueuedTime,
                message.DeliveryCount,
                message.Body.ToMemory().Length));
        }

        DeadLetterReasonCount[] reasonCounts =
        [
            .. reasons
                .OrderByDescending(pair => pair.Value)
                .ThenBy(pair => pair.Key, StringComparer.Ordinal)
                .Select(pair => new DeadLetterReasonCount(pair.Key, pair.Value))
        ];

        return new DurableDeadLetterSnapshot(
            QueueName,
            metrics.ActiveMessages,
            metrics.DeadLetterMessages,
            metrics.ScheduledMessages,
            reasonCounts,
            items);
    }

    public async Task<DurableDeadLetterReplayResult> ReplayDeadLettersAsync(
        DurableDeadLetterReplayRequest request,
        string operatorId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(operatorId);

        int boundedMax = Math.Clamp(request.MaxCount, 1, ServiceBusEnvelopeCodec.MaximumDeadLetterReplay);
        HashSet<long>? targetSequences = request.SequenceNumbers is { Count: > 0 }
            ? new HashSet<long>(request.SequenceNumbers)
            : null;
        string? reasonFilter = string.IsNullOrWhiteSpace(request.Reason) ? null : request.Reason.Trim();

        await using ServiceBusReceiver receiver = client.CreateReceiver(QueueName, new ServiceBusReceiverOptions
        {
            SubQueue = SubQueue.DeadLetter,
            ReceiveMode = ServiceBusReceiveMode.PeekLock
        });

        List<long> replayedSequences = [];
        int skipped = 0;
        int scanned = 0;
        int scanCap = Math.Min(boundedMax * 4, ServiceBusEnvelopeCodec.MaximumDeadLetterReplay * 4);
        DateTimeOffset replayedAt = clock.GetUtcNow();

        while (replayedSequences.Count < boundedMax && scanned < scanCap)
        {
            int fetch = Math.Min(32, scanCap - scanned);
            IReadOnlyList<ServiceBusReceivedMessage> batch = await receiver.ReceiveMessagesAsync(
                fetch, TimeSpan.FromSeconds(2), cancellationToken);
            if (batch.Count == 0)
            {
                break;
            }

            foreach (ServiceBusReceivedMessage message in batch)
            {
                scanned++;
                bool matchesSequence = targetSequences is null || targetSequences.Contains(message.SequenceNumber);
                string messageReason = string.IsNullOrWhiteSpace(message.DeadLetterReason) ? "unknown" : message.DeadLetterReason;
                bool matchesReason = reasonFilter is null || string.Equals(messageReason, reasonFilter, StringComparison.Ordinal);

                if (!matchesSequence || !matchesReason || replayedSequences.Count >= boundedMax)
                {
                    skipped++;
                    await receiver.AbandonMessageAsync(message, cancellationToken: cancellationToken);
                    continue;
                }

                ServiceBusMessage resubmitted = new(message.Body)
                {
                    MessageId = ServiceBusEnvelopeCodec.BuildReplayMessageId(message.MessageId ?? string.Empty, message.SequenceNumber),
                    ContentType = string.IsNullOrWhiteSpace(message.ContentType) ? "application/json" : message.ContentType
                };
                foreach (KeyValuePair<string, object> property in message.ApplicationProperties)
                {
                    resubmitted.ApplicationProperties[property.Key] = property.Value;
                }

                resubmitted.ApplicationProperties[PropertyReplayedBy] = operatorId;
                resubmitted.ApplicationProperties[PropertyReplayedAtUtc] = replayedAt.ToString("O");
                resubmitted.ApplicationProperties[PropertyOriginalSequenceNumber] = message.SequenceNumber;

                // At-least-once replay: complete the dead-letter message ONLY after the active queue acknowledges send.
                await sender.SendMessageAsync(resubmitted, cancellationToken);
                await receiver.CompleteMessageAsync(message, cancellationToken);
                replayedSequences.Add(message.SequenceNumber);
            }
        }

        return new DurableDeadLetterReplayResult(replayedSequences.Count, skipped, replayedSequences);
    }

    private static string? ReadSafeProperty(ServiceBusReceivedMessage message, string key, int maxLength)
    {
        if (message.ApplicationProperties.TryGetValue(key, out object? raw) && raw is string text
            && text.Length > 0 && text.Length <= maxLength)
        {
            return text;
        }

        return null;
    }

    public async ValueTask DisposeAsync()
    {
        await sender.DisposeAsync();
        await client.DisposeAsync();
    }
}
