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
    TimeSpan? RetryAfter = null,
    IReadOnlyList<string>? ConfirmedEventIds = null)
{
    public static readonly DurableEnqueueResult Success = new(true);

    public static DurableEnqueueResult Fail(
        EnqueueFailureKind kind,
        string code,
        TimeSpan? retryAfter = null,
        IReadOnlyList<string>? confirmedEventIds = null) =>
        new(false, kind, code, retryAfter, confirmedEventIds);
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

    Task ScheduleRetryAsync(
        QueuedEvent item,
        string sourceMessageId,
        DateTimeOffset scheduledEnqueueTimeUtc,
        int deferredRetryAttempt,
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

    /// <summary>
    /// Deterministic <c>MessageId</c> for a scheduled deferred retry so Service Bus duplicate
    /// detection does not drop a retry scheduled during a long <c>Retry-After</c> destination pause,
    /// while still deduplicating if completing the original message fails and it is redelivered.
    /// </summary>
    public static string BuildDeferredRetryMessageId(
        string originalMessageId,
        int deferredRetryAttempt)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Create(
                CultureInfo.InvariantCulture,
                $"defer\u001f{originalMessageId}\u001f{deferredRetryAttempt}")));
        return "defer:" + Convert.ToHexStringLower(hash);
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

    public static bool TryDecode(BinaryData? body, int maxBytes, out ServiceBusQueuedEnvelope? envelope)
    {
        envelope = null;
        if (body is null)
        {
            return false;
        }

        ReadOnlyMemory<byte> memory = body.ToMemory();
        int wireLimit = maxBytes <= int.MaxValue - 3 ? maxBytes + 3 : int.MaxValue;
        if (memory.Length == 0 || memory.Length > wireLimit)
        {
            return false;
        }

        try
        {
            ReadOnlyMemory<byte> payload = memory.Length >= 3
                && memory.Span[0] == 0xEF && memory.Span[1] == 0xBB && memory.Span[2] == 0xBF
                ? memory[3..]
                : memory;
            if (payload.Length == 0 || payload.Length > maxBytes)
            {
                return false;
            }

            using (JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 }))
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                HashSet<string> seenKeys = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in document.RootElement.EnumerateObject())
                {
                    if (!seenKeys.Add(property.Name))
                    {
                        return false;
                    }
                }
            }

            ServiceBusQueuedEnvelope? parsed = JsonSerializer.Deserialize(
                payload.Span, FunctionJsonContext.Default.ServiceBusQueuedEnvelope);
            if (parsed is null
                || string.IsNullOrWhiteSpace(parsed.EventId)
                || string.IsNullOrWhiteSpace(parsed.Fingerprint)
                || string.IsNullOrWhiteSpace(parsed.Payload)
                || FunctionSettings.HasUnpairedSurrogate(parsed.EventId)
                || FunctionSettings.HasUnpairedSurrogate(parsed.Fingerprint)
                || FunctionSettings.HasUnpairedSurrogate(parsed.Payload)
                || (parsed.EventType is not null && FunctionSettings.HasUnpairedSurrogate(parsed.EventType)))
            {
                return false;
            }

            envelope = parsed;
            return true;
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    internal static string? ExtractEventType(string payload)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(
                payload,
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 });
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("eventType", out JsonElement property)
                && property.ValueKind == JsonValueKind.String)
            {
                string? value = property.GetString();
                return value is { Length: > 0 and <= 128 } ? value : null;
            }
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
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
    public const string PropertyDeferredRetryAttempt = "bower.deferredRetryAttempt";

    private readonly ServiceBusClient client;
    private readonly ServiceBusSender sender;
    private readonly ServiceBusAdministrationClient adminClient;
    private readonly TimeProvider clock;
    private readonly Lock disposeGate = new();
    private Task? disposeTask;
    private int disposed;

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
        if (!Enum.IsDefined(tier))
        {
            throw new ArgumentOutOfRangeException(nameof(tier), "Service Bus tier must be Standard or Premium.");
        }

        if (fullyQualifiedNamespace.Length is < 4 or > 256
            || fullyQualifiedNamespace.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
            || FunctionSettings.HasUnpairedSurrogate(fullyQualifiedNamespace)
            || fullyQualifiedNamespace.Contains("Endpoint=", StringComparison.OrdinalIgnoreCase)
            || fullyQualifiedNamespace.Contains("SharedAccessKey", StringComparison.OrdinalIgnoreCase)
            || fullyQualifiedNamespace.Contains(';', StringComparison.Ordinal)
            || fullyQualifiedNamespace.Contains("://", StringComparison.Ordinal)
            || fullyQualifiedNamespace.Contains('/', StringComparison.Ordinal)
            || fullyQualifiedNamespace.Contains('@', StringComparison.Ordinal)
            || !fullyQualifiedNamespace.Contains('.', StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "Service Bus namespace must be a fully qualified namespace (no scheme, connection string or SAS key).",
                nameof(fullyQualifiedNamespace));
        }

        if (queueName.Length > 260
            || !queueName.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')
            || queueName.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "Service Bus queue name must contain only ASCII letters, digits, hyphens, underscores or dots (1-260 characters).",
                nameof(queueName));
        }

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
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(events);
        if (events.Count == 0)
        {
            return DurableEnqueueResult.Success;
        }

        List<(ServiceBusMessage Message, string EventId)> messages = new(events.Count);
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

            messages.Add((message, item.EventId));
        }

        List<(ServiceBusMessageBatch Batch, List<string> EventIds)> batches = [];
        List<string> confirmedEventIds = [];
        try
        {
            ServiceBusMessageBatch current = await sender.CreateMessageBatchAsync(cancellationToken);
            List<string> currentIds = [];
            batches.Add((current, currentIds));
            foreach ((ServiceBusMessage message, string eventId) in messages)
            {
                if (current.TryAddMessage(message))
                {
                    currentIds.Add(eventId);
                    continue;
                }

                if (current.Count == 0)
                {
                    return DurableEnqueueResult.Fail(EnqueueFailureKind.MessageTooLarge, "servicebus-message-size-limit-exceeded");
                }

                current = await sender.CreateMessageBatchAsync(cancellationToken);
                currentIds = [];
                batches.Add((current, currentIds));
                if (!current.TryAddMessage(message))
                {
                    return DurableEnqueueResult.Fail(EnqueueFailureKind.MessageTooLarge, "servicebus-message-size-limit-exceeded");
                }

                currentIds.Add(eventId);
            }

            foreach ((ServiceBusMessageBatch batch, List<string> eventIds) in batches)
            {
                if (batch.Count > 0)
                {
                    await sender.SendMessagesAsync(batch, cancellationToken);
                    confirmedEventIds.AddRange(eventIds);
                }
            }

            return DurableEnqueueResult.Success;
        }
        catch (ServiceBusException exception) when (exception.Reason == ServiceBusFailureReason.MessageSizeExceeded)
        {
            return DurableEnqueueResult.Fail(
                EnqueueFailureKind.MessageTooLarge, "servicebus-message-size-limit-exceeded",
                confirmedEventIds: confirmedEventIds);
        }
        catch (ServiceBusException exception) when (exception.Reason is ServiceBusFailureReason.ServiceBusy
            or ServiceBusFailureReason.QuotaExceeded)
        {
            return DurableEnqueueResult.Fail(
                EnqueueFailureKind.Throttled, "servicebus-throttled", TimeSpan.FromSeconds(10),
                confirmedEventIds: confirmedEventIds);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return DurableEnqueueResult.Fail(
                EnqueueFailureKind.Transient, "servicebus-unavailable", TimeSpan.FromSeconds(10),
                confirmedEventIds: confirmedEventIds);
        }
        finally
        {
            foreach ((ServiceBusMessageBatch batch, _) in batches)
            {
                batch.Dispose();
            }
        }
    }

    public async Task ScheduleRetryAsync(
        QueuedEvent item,
        string sourceMessageId,
        DateTimeOffset scheduledEnqueueTimeUtc,
        int deferredRetryAttempt,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(item);
        (ServiceBusQueuedEnvelope envelope, byte[] bytes) = ServiceBusEnvelopeCodec.Encode(item);
        string baseMessageId = string.IsNullOrWhiteSpace(sourceMessageId)
            ? ServiceBusEnvelopeCodec.BuildMessageId(item)
            : sourceMessageId;
        ServiceBusMessage message = new(bytes)
        {
            MessageId = ServiceBusEnvelopeCodec.BuildDeferredRetryMessageId(
                baseMessageId, deferredRetryAttempt),
            ContentType = "application/json"
        };
        message.ApplicationProperties[PropertyEventId] = envelope.EventId;
        message.ApplicationProperties[PropertyFingerprint] = envelope.Fingerprint;
        message.ApplicationProperties[PropertyEnqueuedAtUtc] = envelope.EnqueuedAtUtc.ToString("O");
        message.ApplicationProperties[PropertyDeferredRetryAttempt] = deferredRetryAttempt;
        if (envelope.EventType is not null)
        {
            message.ApplicationProperties[PropertyEventType] = envelope.EventType;
        }

        _ = await sender.ScheduleMessageAsync(message, scheduledEnqueueTimeUtc, cancellationToken);
    }

    public async Task<DurableQueueMetrics?> GetMetricsAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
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
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
    }

    public async Task<DurableDeadLetterSnapshot> PeekDeadLettersAsync(int maxCount, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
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
            string reason = SanitizeMetadataText(message.DeadLetterReason, 256, "unknown");
            reasons[reason] = reasons.TryGetValue(reason, out int current) ? current + 1 : 1;

            string? eventId = ReadSafeProperty(message, PropertyEventId, 128);
            string? eventType = ReadSafeProperty(message, PropertyEventType, 128);
            string messageId = SanitizeMetadataText(message.MessageId, ServiceBusEnvelopeCodec.MaximumServiceBusMessageIdLength, string.Empty);
            items.Add(new DeadLetterMessageMetadata(
                message.SequenceNumber,
                messageId,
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
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(operatorId);

        await using ServiceBusReceiver receiver = client.CreateReceiver(QueueName, new ServiceBusReceiverOptions
        {
            SubQueue = SubQueue.DeadLetter,
            ReceiveMode = ServiceBusReceiveMode.PeekLock
        });

        DateTimeOffset replayedAt = clock.GetUtcNow();
        return await DeadLetterReplayRunner.ReplayAsync(
            request,
            receiveBatchAsync: (maxMessages, ct) => receiver.ReceiveMessagesAsync(maxMessages, TimeSpan.FromSeconds(2), ct),
            getSequenceNumber: message => message.SequenceNumber,
            getDeadLetterReason: message => message.DeadLetterReason,
            resubmitAsync: async (message, ct) =>
            {
                ServiceBusMessage resubmitted = new(message.Body)
                {
                    MessageId = ServiceBusEnvelopeCodec.BuildReplayMessageId(message.MessageId ?? string.Empty, message.SequenceNumber),
                    ContentType = string.IsNullOrWhiteSpace(message.ContentType) ? "application/json" : message.ContentType
                };
                CopyReplayProperties(message.ApplicationProperties, resubmitted.ApplicationProperties, operatorId, replayedAt, message.SequenceNumber);
                await sender.SendMessageAsync(resubmitted, ct);
            },
            completeAsync: (message, ct) => receiver.CompleteMessageAsync(message, ct),
            abandonAsync: (message, ct) => receiver.AbandonMessageAsync(message, cancellationToken: ct),
            cancellationToken);
    }

    /// <summary>
    /// Copies application properties for an operator dead-letter replay, deliberately excluding
    /// <see cref="PropertyDeferredRetryAttempt"/> so replayed messages start a fresh deferred-retry budget.
    /// </summary>
    public static void CopyReplayProperties(
        IReadOnlyDictionary<string, object> source,
        IDictionary<string, object> target,
        string operatorId,
        DateTimeOffset replayedAt,
        long sequenceNumber)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(target);
        foreach (KeyValuePair<string, object> property in source)
        {
            if (string.Equals(property.Key, PropertyDeferredRetryAttempt, StringComparison.Ordinal))
            {
                continue;
            }

            target[property.Key] = property.Value;
        }

        target[PropertyReplayedBy] = operatorId;
        target[PropertyReplayedAtUtc] = replayedAt.ToString("O");
        target[PropertyOriginalSequenceNumber] = sequenceNumber;
    }

    internal static string SanitizeMetadataText(string? value, int maxLength, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        string trimmed = value.Trim();
        StringBuilder cleaned = new(Math.Min(trimmed.Length, maxLength));
        bool lastWasSpace = false;
        for (int index = 0; index < trimmed.Length; index++)
        {
            if (cleaned.Length >= maxLength)
            {
                break;
            }

            char character = trimmed[index];
            if (char.IsHighSurrogate(character))
            {
                if (index + 1 < trimmed.Length && char.IsLowSurrogate(trimmed[index + 1]))
                {
                    if (cleaned.Length + 2 > maxLength)
                    {
                        break;
                    }

                    cleaned.Append(character);
                    cleaned.Append(trimmed[index + 1]);
                    index++;
                    lastWasSpace = false;
                    continue;
                }

                if (!lastWasSpace && cleaned.Length > 0)
                {
                    cleaned.Append(' ');
                    lastWasSpace = true;
                }

                continue;
            }

            if (char.IsLowSurrogate(character) || char.IsControl(character))
            {
                if (!lastWasSpace && cleaned.Length > 0)
                {
                    cleaned.Append(' ');
                    lastWasSpace = true;
                }

                continue;
            }

            cleaned.Append(character);
            lastWasSpace = character == ' ';
        }

        string result = cleaned.ToString().Trim();
        return result.Length == 0 ? fallback : result;
    }

    private static string? ReadSafeProperty(ServiceBusReceivedMessage message, string key, int maxLength)
    {
        if (message.ApplicationProperties.TryGetValue(key, out object? raw) && raw is string text
            && text.Length > 0 && text.Length <= maxLength
            && !text.Any(char.IsControl)
            && !FunctionSettings.HasUnpairedSurrogate(text))
        {
            return text;
        }

        return null;
    }

    public ValueTask DisposeAsync()
    {
        Task pending;
        lock (disposeGate)
        {
            if (disposeTask is null)
            {
                Volatile.Write(ref disposed, 1);
                disposeTask = DisposeCoreAsync();
            }

            pending = disposeTask;
        }

        return new ValueTask(pending);
    }

    private async Task DisposeCoreAsync()
    {
        try
        {
            await sender.DisposeAsync();
        }
        finally
        {
            await client.DisposeAsync();
        }
    }
}

/// <summary>
/// Framework-free dead-letter replay scanner shared by <see cref="AzureServiceBusIngestBroker"/>
/// and unit tests. Tracks every received message until completed and abandons every remaining
/// uncompleted message in <c>finally</c> (including any failing message and remaining batch items
/// on error), advancing cleanly past unmatched prefixes without leaving dangling PeekLock leases.
/// Uses a scan ceiling independent of <see cref="DurableDeadLetterReplayRequest.MaxCount"/> so
/// targeted single-message replays can reach every message surfaced by <c>PeekDeadLettersAsync</c>.
/// </summary>
public static class DeadLetterReplayRunner
{
    public const int ReceiveBatchSize = 32;
    public const int MinimumScanCap = ServiceBusEnvelopeCodec.MaximumDeadLetterPeek;
    public const int MaximumScanCap = ServiceBusEnvelopeCodec.MaximumDeadLetterReplay * 4;

    public static async Task<DurableDeadLetterReplayResult> ReplayAsync<TMessage>(
        DurableDeadLetterReplayRequest request,
        Func<int, CancellationToken, Task<IReadOnlyList<TMessage>>> receiveBatchAsync,
        Func<TMessage, long> getSequenceNumber,
        Func<TMessage, string?> getDeadLetterReason,
        Func<TMessage, CancellationToken, Task> resubmitAsync,
        Func<TMessage, CancellationToken, Task> completeAsync,
        Func<TMessage, CancellationToken, Task> abandonAsync,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(receiveBatchAsync);
        ArgumentNullException.ThrowIfNull(getSequenceNumber);
        ArgumentNullException.ThrowIfNull(getDeadLetterReason);
        ArgumentNullException.ThrowIfNull(resubmitAsync);
        ArgumentNullException.ThrowIfNull(completeAsync);
        ArgumentNullException.ThrowIfNull(abandonAsync);

        int boundedMax = Math.Clamp(request.MaxCount, 1, ServiceBusEnvelopeCodec.MaximumDeadLetterReplay);
        HashSet<long>? targetSequences = request.SequenceNumbers is { Count: > 0 }
            ? new HashSet<long>(request.SequenceNumbers)
            : null;
        string? reasonFilter = string.IsNullOrWhiteSpace(request.Reason) ? null : request.Reason.Trim();

        List<long> replayedSequences = [];
        List<(TMessage Message, long SequenceNumber)> received = [];
        HashSet<long> completedSequences = [];
        int skipped = 0;
        int scanned = 0;
        int scanCap = Math.Clamp(boundedMax * 4, MinimumScanCap, MaximumScanCap);

        try
        {
            while (replayedSequences.Count < boundedMax && scanned < scanCap)
            {
                if (targetSequences is not null && replayedSequences.Count >= targetSequences.Count)
                {
                    break;
                }

                int fetch = Math.Min(ReceiveBatchSize, scanCap - scanned);
                IReadOnlyList<TMessage> batch = await receiveBatchAsync(fetch, cancellationToken);
                if (batch.Count == 0)
                {
                    break;
                }

                // Track every received message BEFORE processing so any mid-batch exception releases
                // the failing message and every remaining message in this batch in finally.
                foreach (TMessage message in batch)
                {
                    received.Add((message, getSequenceNumber(message)));
                }

                foreach (TMessage message in batch)
                {
                    scanned++;
                    long sequenceNumber = getSequenceNumber(message);
                    bool matchesSequence = targetSequences is null || targetSequences.Contains(sequenceNumber);
                    string? rawReason = getDeadLetterReason(message);
                    string messageReason = string.IsNullOrWhiteSpace(rawReason) ? "unknown" : rawReason.Trim();
                    bool matchesReason = reasonFilter is null || string.Equals(messageReason, reasonFilter, StringComparison.Ordinal);

                    if (!matchesSequence || !matchesReason || replayedSequences.Count >= boundedMax)
                    {
                        skipped++;
                        continue;
                    }

                    // At-least-once replay: complete the dead-letter message ONLY after active-queue send succeeds.
                    await resubmitAsync(message, cancellationToken);
                    await completeAsync(message, cancellationToken);
                    completedSequences.Add(sequenceNumber);
                    replayedSequences.Add(sequenceNumber);
                }
            }
        }
        finally
        {
            foreach ((TMessage message, long sequenceNumber) in received)
            {
                if (completedSequences.Contains(sequenceNumber))
                {
                    continue;
                }

                try
                {
                    await abandonAsync(message, CancellationToken.None);
                }
                catch
                {
                    // Best-effort release of remaining uncompleted PeekLock leases.
                }
            }
        }

        return new DurableDeadLetterReplayResult(replayedSequences.Count, skipped, replayedSequences);
    }
}
