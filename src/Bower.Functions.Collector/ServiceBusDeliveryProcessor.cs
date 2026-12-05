using Bower.Abstractions;
using Microsoft.Extensions.Logging;

namespace Bower.Functions.Collector;

/// <summary>
/// Framework-free representation of one Service Bus message delivered to the worker trigger.
/// </summary>
public sealed record DeliveryQueueMessage(
    long SequenceNumber,
    string MessageId,
    int DeliveryCount,
    BinaryData Body,
    Func<CancellationToken, Task> CompleteAsync,
    Func<CancellationToken, Task> AbandonAsync,
    Func<string, string, CancellationToken, Task> DeadLetterAsync);

/// <summary>Outcome counts for one Service Bus delivery batch.</summary>
public sealed record DeliveryBatchSummary(int Completed, int Abandoned, int DeadLettered);

/// <summary>
/// Framework-free Service Bus delivery processor. Deserializes redacted envelopes, delivers
/// them through the shared <see cref="IOutputAdapter"/> (<c>AzureLogsIngestionOutput</c>,
/// preserving adaptive concurrency and <c>Retry-After</c>), completes acknowledged messages,
/// dead-letters malformed or permanent 4xx rejections immediately with the Bower reason code,
/// and backs off retryable failures before abandoning (or dead-lettering once
/// <see cref="FunctionSettings.ServiceBusMaxDeliveryCount"/> is reached).
/// </summary>
public sealed partial class ServiceBusDeliveryProcessor(
    FunctionSettings settings,
    IOutputAdapter output,
    TimeProvider clock,
    ILogger<ServiceBusDeliveryProcessor> logger,
    Func<TimeSpan, CancellationToken, Task>? delayAsync = null)
{
    public const string InvalidJsonReason = "payload-invalid-json";
    public const string DeliveryTimeoutReason = "delivery-timeout";
    public const string DestinationExceptionReason = "destination-exception";
    public const string UnacknowledgedReason = "destination-unacknowledged";

    public static readonly TimeSpan MinimumBackoff = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan MaximumInFunctionBackoff = TimeSpan.FromSeconds(30);

    private readonly Func<TimeSpan, CancellationToken, Task> delay =
        delayAsync ?? ((wait, token) => Task.Delay(wait, clock, token));

    public async Task<DeliveryBatchSummary> ProcessBatchAsync(
        IReadOnlyList<DeliveryQueueMessage> messages,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(messages);
        if (messages.Count == 0)
        {
            return new DeliveryBatchSummary(0, 0, 0);
        }

        int completed = 0;
        int abandoned = 0;
        int deadLettered = 0;
        int maxBodyBytes = ServiceBusEnvelopeCodec.MaximumBodyBytes(settings.ServiceBusTier);

        List<(DeliveryQueueMessage Message, QueuedEvent Event)> valid = new(messages.Count);
        foreach (DeliveryQueueMessage message in messages)
        {
            if (!ServiceBusEnvelopeCodec.TryDecode(message.Body, maxBodyBytes, out ServiceBusQueuedEnvelope? envelope)
                || envelope is null)
            {
                LogDeadLettered(logger, InvalidJsonReason, message.DeliveryCount);
                await message.DeadLetterAsync(InvalidJsonReason, "Malformed or oversized queued event envelope.", cancellationToken);
                deadLettered++;
                continue;
            }

            valid.Add((message, new QueuedEvent(envelope.EventId, envelope.Fingerprint, envelope.Payload, envelope.EnqueuedAtUtc)));
        }

        if (valid.Count == 0)
        {
            return new DeliveryBatchSummary(completed, abandoned, deadLettered);
        }

        DeliveryResult delivery;
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(settings.DeliveryTimeout);
        try
        {
            delivery = await output.DeliverAsync([.. valid.Select(item => item.Event)], timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            LogBatchFailed(logger, DeliveryTimeoutReason, valid.Count);
            delivery = new DeliveryResult(
                [],
                [.. valid.Select(item => new DeliveryFailure(item.Event.EventId, DeliveryTimeoutReason, IsRetryable: true, RetryAfter: null))],
                null);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // Never log exception text: credential and transport errors can carry secrets.
            LogBatchFailed(logger, DestinationExceptionReason, valid.Count);
            delivery = new DeliveryResult(
                [],
                [.. valid.Select(item => new DeliveryFailure(item.Event.EventId, DestinationExceptionReason, IsRetryable: true, RetryAfter: null))],
                null);
        }

        HashSet<string> acknowledged = new(delivery.AcknowledgedEventIds, StringComparer.Ordinal);
        Dictionary<string, DeliveryFailure> failuresByEvent = new(StringComparer.Ordinal);
        foreach (DeliveryFailure failure in delivery.Failures)
        {
            failuresByEvent.TryAdd(failure.EventId, failure);
        }

        List<(DeliveryQueueMessage Message, DeliveryFailure Failure)> retryable = [];
        foreach ((DeliveryQueueMessage message, QueuedEvent queued) in valid)
        {
            if (acknowledged.Contains(queued.EventId))
            {
                await message.CompleteAsync(cancellationToken);
                completed++;
                continue;
            }

            DeliveryFailure failure = failuresByEvent.TryGetValue(queued.EventId, out DeliveryFailure? found)
                ? found
                : new DeliveryFailure(queued.EventId, UnacknowledgedReason, IsRetryable: true, RetryAfter: null);

            if (!failure.IsRetryable)
            {
                LogDeadLettered(logger, failure.Code, message.DeliveryCount);
                await message.DeadLetterAsync(failure.Code, "Destination permanently rejected the event.", cancellationToken);
                deadLettered++;
                continue;
            }

            if (message.DeliveryCount >= settings.ServiceBusMaxDeliveryCount)
            {
                string exhaustedCode = $"delivery-attempts-exhausted:{failure.Code}";
                LogDeadLettered(logger, exhaustedCode, message.DeliveryCount);
                await message.DeadLetterAsync(exhaustedCode, "Retryable destination failures exhausted max delivery count.", cancellationToken);
                deadLettered++;
                continue;
            }

            retryable.Add((message, failure));
        }

        if (retryable.Count > 0)
        {
            DateTimeOffset now = clock.GetUtcNow();
            TimeSpan backoff = ComputeBatchBackoff(retryable, now);
            LogAbandoned(logger, retryable[0].Failure.Code, retryable.Count, (int)Math.Ceiling(backoff.TotalSeconds));
            if (backoff > TimeSpan.Zero)
            {
                await delay(backoff, cancellationToken);
            }

            foreach ((DeliveryQueueMessage message, _) in retryable)
            {
                await message.AbandonAsync(cancellationToken);
                abandoned++;
            }
        }

        return new DeliveryBatchSummary(completed, abandoned, deadLettered);
    }

    public static TimeSpan ComputeBatchBackoff(
        IReadOnlyList<(DeliveryQueueMessage Message, DeliveryFailure Failure)> retryable,
        DateTimeOffset now)
    {
        TimeSpan wait = TimeSpan.Zero;
        foreach ((DeliveryQueueMessage message, DeliveryFailure failure) in retryable)
        {
            TimeSpan candidate;
            if (failure.RetryAfter is { } retryAfter)
            {
                candidate = retryAfter - now;
            }
            else
            {
                int exponent = Math.Clamp(message.DeliveryCount, 1, 5);
                candidate = TimeSpan.FromSeconds(Math.Pow(2, exponent));
            }

            if (candidate > wait)
            {
                wait = candidate;
            }
        }

        if (wait < MinimumBackoff)
        {
            return MinimumBackoff;
        }

        return wait > MaximumInFunctionBackoff ? MaximumInFunctionBackoff : wait;
    }

    [LoggerMessage(EventId = 2100, Level = LogLevel.Warning,
        Message = "Service Bus delivery batch failed ({FailureCode}, {Count} message(s)).")]
    private static partial void LogBatchFailed(ILogger logger, string failureCode, int count);

    [LoggerMessage(EventId = 2101, Level = LogLevel.Warning,
        Message = "Service Bus message dead-lettered ({Reason}, delivery attempt {DeliveryCount}).")]
    private static partial void LogDeadLettered(ILogger logger, string reason, int deliveryCount);

    [LoggerMessage(EventId = 2102, Level = LogLevel.Warning,
        Message = "Service Bus delivery retrying ({FailureCode}, {Count} message(s), backoff {BackoffSeconds}s).")]
    private static partial void LogAbandoned(ILogger logger, string failureCode, int count, int backoffSeconds);
}
