using System.Collections.Concurrent;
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
    Func<string, string, CancellationToken, Task> DeadLetterAsync,
    Func<CancellationToken, Task>? RenewLockAsync = null,
    int DeferredRetryCount = 0);

/// <summary>Outcome counts for one Service Bus delivery batch.</summary>
public sealed record DeliveryBatchSummary(int Completed, int Abandoned, int DeadLettered, int Deferred = 0);

/// <summary>
/// Framework-free Service Bus delivery processor. Deserializes redacted envelopes, delivers
/// them through the shared <see cref="IOutputAdapter"/> (<c>AzureLogsIngestionOutput</c>,
/// preserving adaptive concurrency and <c>Retry-After</c>), renews message locks while delivery
/// or backoff is in flight, completes acknowledged messages, dead-letters malformed or permanent
/// 4xx rejections immediately with the Bower reason code, schedules deferred retries for long
/// <c>Retry-After</c> destination pauses without burning delivery attempts, and backs off short
/// retryable failures before abandoning (or dead-lettering once
/// <see cref="FunctionSettings.ServiceBusMaxDeliveryCount"/> is reached).
/// </summary>
public sealed partial class ServiceBusDeliveryProcessor(
    FunctionSettings settings,
    IOutputAdapter output,
    TimeProvider clock,
    ILogger<ServiceBusDeliveryProcessor> logger,
    Func<TimeSpan, CancellationToken, Task>? delayAsync = null,
    IDurableIngestBroker? broker = null,
    TimeSpan? lockRenewalInterval = null,
    IEventIdentityStore? identityStore = null,
    TimeSpan? lockRenewalCallTimeout = null)
{
    public const string InvalidJsonReason = "payload-invalid-json";
    public const string DeliveryTimeoutReason = "delivery-timeout";
    public const string DestinationExceptionReason = "destination-exception";
    public const string UnacknowledgedReason = "destination-unacknowledged";
    public const string DestinationPausedCode = "destination-azure-paused";
    public const int MaximumDeferredRetries = 24;

    public static readonly TimeSpan MinimumBackoff = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan MaximumInFunctionBackoff = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan DefaultDeferredRetryDelay = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan MaximumDeferredRetryDelay = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan DefaultLockRenewalInterval = TimeSpan.FromSeconds(25);
    public static readonly TimeSpan LockRenewalCallTimeout = TimeSpan.FromSeconds(10);

    private static readonly TimeSpan MaximumTimerInterval = TimeSpan.FromMilliseconds(int.MaxValue);

    private readonly Func<TimeSpan, CancellationToken, Task> delay =
        delayAsync ?? ((wait, token) => Task.Delay(wait, clock, token));
    private readonly TimeSpan renewalInterval = ClampTimerInterval(lockRenewalInterval, DefaultLockRenewalInterval);
    private readonly TimeSpan renewalCallTimeout = ClampTimerInterval(lockRenewalCallTimeout, LockRenewalCallTimeout);

    private static TimeSpan ClampTimerInterval(TimeSpan? configured, TimeSpan fallback)
    {
        if (configured is not { } value || value <= TimeSpan.Zero)
        {
            return fallback;
        }

        return value > MaximumTimerInterval ? MaximumTimerInterval : value;
    }

    public async Task<DeliveryBatchSummary> ProcessBatchAsync(
        IReadOnlyList<DeliveryQueueMessage> messages,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(messages);
        if (messages.Count == 0)
        {
            return new DeliveryBatchSummary(0, 0, 0, 0);
        }

        int completed = 0;
        int abandoned = 0;
        int deadLettered = 0;
        int deferred = 0;
        int maxBodyBytes = ServiceBusEnvelopeCodec.MaximumBodyBytes(settings.ServiceBusTier);

        List<(DeliveryQueueMessage Message, QueuedEvent Event)> valid = new(messages.Count);
        foreach (DeliveryQueueMessage message in messages)
        {
            if (!ServiceBusEnvelopeCodec.TryDecode(message.Body, maxBodyBytes, out ServiceBusQueuedEnvelope? envelope)
                || envelope is null)
            {
                LogDeadLettered(logger, InvalidJsonReason, message.DeliveryCount);
                if (await TrySettleAsync(
                    () => message.DeadLetterAsync(InvalidJsonReason, "Malformed or oversized queued event envelope.", cancellationToken),
                    "dead-letter",
                    cancellationToken))
                {
                    deadLettered++;
                }

                continue;
            }

            valid.Add((message, new QueuedEvent(envelope.EventId, envelope.Fingerprint, envelope.Payload, envelope.EnqueuedAtUtc)));
        }

        if (valid.Count == 0)
        {
            return new DeliveryBatchSummary(completed, abandoned, deadLettered, deferred);
        }

        ConcurrentDictionary<long, DeliveryQueueMessage> activeLocks = new();
        foreach ((DeliveryQueueMessage message, _) in valid)
        {
            if (message.RenewLockAsync is not null)
            {
                activeLocks[message.SequenceNumber] = message;
            }
        }

        using CancellationTokenSource renewalCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task renewalTask = activeLocks.IsEmpty
            ? Task.CompletedTask
            : RunLockRenewalLoopAsync(activeLocks, renewalCts.Token);

        try
        {
            // Receiving a valid queued event from Service Bus proves broker acceptance (not
            // destination delivery). Reconcile Enqueued=true immediately so post-window retries
            // deduplicate even if intake's Table confirmation failed and delivery later defers.
            if (identityStore is not null)
            {
                DateTimeOffset receivedAt = clock.GetUtcNow();
                foreach ((_, QueuedEvent queued) in valid)
                {
                    try
                    {
                        await identityStore.MarkEnqueuedAsync(queued.EventId, receivedAt, cancellationToken, queued.Fingerprint);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        // Best-effort reconciliation; never block delivery if Table Storage is transiently unavailable.
                    }
                }
            }

            DeliveryResult delivery;
            using CancellationTokenSource timeout = new(settings.DeliveryTimeout, clock);
            using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
            try
            {
                delivery = await output.DeliverAsync([.. valid.Select(item => item.Event)], linked.Token);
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
                cancellationToken.ThrowIfCancellationRequested();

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

            DateTimeOffset now = clock.GetUtcNow();
            List<(DeliveryQueueMessage Message, DeliveryFailure Failure)> retryable = [];
            foreach ((DeliveryQueueMessage message, QueuedEvent queued) in valid)
            {
                if (acknowledged.Contains(queued.EventId))
                {
                    activeLocks.TryRemove(message.SequenceNumber, out _);
                    if (await TrySettleAsync(() => message.CompleteAsync(cancellationToken), "complete", cancellationToken))
                    {
                        completed++;
                    }

                    continue;
                }

                DeliveryFailure failure = failuresByEvent.TryGetValue(queued.EventId, out DeliveryFailure? found)
                    ? found
                    : new DeliveryFailure(queued.EventId, UnacknowledgedReason, IsRetryable: true, RetryAfter: null);

                if (!failure.IsRetryable)
                {
                    activeLocks.TryRemove(message.SequenceNumber, out _);
                    LogDeadLettered(logger, failure.Code, message.DeliveryCount);
                    if (await TrySettleAsync(
                        () => message.DeadLetterAsync(failure.Code, "Destination permanently rejected the event.", cancellationToken),
                        "dead-letter",
                        cancellationToken))
                    {
                        deadLettered++;
                    }

                    continue;
                }

                if (ShouldDeferRetry(message, failure, now) && broker is not null)
                {
                    DateTimeOffset scheduledAt = ComputeDeferredEnqueueTime(failure, now);
                    bool scheduled = false;
                    try
                    {
                        await broker.ScheduleRetryAsync(
                            queued,
                            message.MessageId,
                            scheduledAt,
                            message.DeferredRetryCount + 1,
                            cancellationToken);
                        scheduled = true;
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        // Scheduling failed transiently; fall back to normal AbandonAsync so the event is never lost.
                    }

                    if (scheduled)
                    {
                        // Deferred copy is already accepted by Service Bus; settle the original
                        // separately and never dead-letter it on a settlement/lock-lost error.
                        deferred++;
                        LogDeferred(logger, failure.Code, (int)Math.Ceiling((scheduledAt - now).TotalSeconds), message.DeferredRetryCount + 1);
                        activeLocks.TryRemove(message.SequenceNumber, out _);
                        await TrySettleAsync(() => message.CompleteAsync(cancellationToken), "complete-deferred", cancellationToken);
                        continue;
                    }
                }

                if (message.DeliveryCount >= settings.ServiceBusMaxDeliveryCount)
                {
                    activeLocks.TryRemove(message.SequenceNumber, out _);
                    string exhaustedCode = $"delivery-attempts-exhausted:{failure.Code}";
                    LogDeadLettered(logger, exhaustedCode, message.DeliveryCount);
                    if (await TrySettleAsync(
                        () => message.DeadLetterAsync(exhaustedCode, "Retryable destination failures exhausted max delivery count.", cancellationToken),
                        "dead-letter",
                        cancellationToken))
                    {
                        deadLettered++;
                    }

                    continue;
                }

                retryable.Add((message, failure));
            }

            if (retryable.Count > 0)
            {
                TimeSpan backoff = ComputeBatchBackoff(retryable, clock.GetUtcNow());
                LogAbandoned(logger, retryable[0].Failure.Code, retryable.Count, (int)Math.Ceiling(backoff.TotalSeconds));
                if (backoff > TimeSpan.Zero)
                {
                    await delay(backoff, cancellationToken);
                }

                foreach ((DeliveryQueueMessage message, _) in retryable)
                {
                    activeLocks.TryRemove(message.SequenceNumber, out _);
                    if (await TrySettleAsync(() => message.AbandonAsync(cancellationToken), "abandon", cancellationToken))
                    {
                        abandoned++;
                    }
                }
            }

            return new DeliveryBatchSummary(completed, abandoned, deadLettered, deferred);
        }
        finally
        {
            await renewalCts.CancelAsync();
            try
            {
                await renewalTask;
            }
            catch (OperationCanceledException)
            {
                // Expected when ProcessBatchAsync completes and stops lock renewal.
            }
        }
    }

    private bool ShouldDeferRetry(DeliveryQueueMessage message, DeliveryFailure failure, DateTimeOffset now)
    {
        if (broker is null || message.DeferredRetryCount >= MaximumDeferredRetries)
        {
            return false;
        }

        if (string.Equals(failure.Code, DestinationPausedCode, StringComparison.Ordinal))
        {
            return true;
        }

        return failure.RetryAfter is { } retryAfter && (retryAfter - now) > MaximumInFunctionBackoff;
    }

    private static DateTimeOffset ComputeDeferredEnqueueTime(DeliveryFailure failure, DateTimeOffset now)
    {
        TimeSpan requested = failure.RetryAfter is { } retryAfter
            ? retryAfter - now
            : DefaultDeferredRetryDelay;
        if (requested < MaximumInFunctionBackoff)
        {
            requested = DefaultDeferredRetryDelay;
        }
        else if (requested > MaximumDeferredRetryDelay)
        {
            requested = MaximumDeferredRetryDelay;
        }

        return now > DateTimeOffset.MaxValue - requested
            ? DateTimeOffset.MaxValue
            : now.Add(requested);
    }

    private async Task RunLockRenewalLoopAsync(
        ConcurrentDictionary<long, DeliveryQueueMessage> activeLocks,
        CancellationToken cancellationToken)
    {
        using PeriodicTimer timer = new(renewalInterval, clock);
        while (await timer.WaitForNextTickAsync(cancellationToken))
        {
            KeyValuePair<long, DeliveryQueueMessage>[] snapshot = [.. activeLocks];
            if (snapshot.Length == 0)
            {
                continue;
            }

            // Renew every outstanding message lock concurrently with a bounded per-call timeout
            // so one slow renewal never delays or expires later messages in the same batch.
            Task[] renewals = new Task[snapshot.Length];
            for (int index = 0; index < snapshot.Length; index++)
            {
                KeyValuePair<long, DeliveryQueueMessage> entry = snapshot[index];
                renewals[index] = RenewOneLockAsync(activeLocks, entry.Key, entry.Value, cancellationToken);
            }

            await Task.WhenAll(renewals);
        }
    }

    private async Task<bool> TrySettleAsync(
        Func<Task> settle,
        string action,
        CancellationToken cancellationToken)
    {
        try
        {
            await settle();
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Message-local settlement error (e.g. lock lost): never log exception text or abort
            // settling the remaining acknowledged messages in the batch.
            LogSettlementFailed(logger, action);
            return false;
        }
    }

    private async Task RenewOneLockAsync(
        ConcurrentDictionary<long, DeliveryQueueMessage> activeLocks,
        long sequenceNumber,
        DeliveryQueueMessage message,
        CancellationToken cancellationToken)
    {
        Func<CancellationToken, Task>? renew = message.RenewLockAsync;
        if (renew is null || !activeLocks.ContainsKey(sequenceNumber) || cancellationToken.IsCancellationRequested)
        {
            return;
        }

        using CancellationTokenSource callTimeout = new(renewalCallTimeout, clock);
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, callTimeout.Token);
        Task renewal;
        try
        {
            renewal = renew(linked.Token);
        }
        catch (Exception)
        {
            return;
        }

        try
        {
            // Enforce the upper bound even if the broker call ignores cancellationToken so a
            // stalled renewal cannot block batch shutdown or delay later renewal ticks.
            await renewal.WaitAsync(renewalCallTimeout, clock, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ObserveFaultedRenewal(renewal);
        }
        catch (Exception)
        {
            ObserveFaultedRenewal(renewal);
            // Best-effort per-message lock renewal: never log exception text; settlement handles any lost lock.
        }
    }

    private static void ObserveFaultedRenewal(Task renewal)
    {
        if (!renewal.IsCompleted)
        {
            _ = renewal.ContinueWith(
                static task => _ = task.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
        else if (renewal.IsFaulted)
        {
            _ = renewal.Exception;
        }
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

    [LoggerMessage(EventId = 2103, Level = LogLevel.Warning,
        Message = "Service Bus delivery deferred ({FailureCode}, delay {DelaySeconds}s, deferred attempt {DeferredAttempt}).")]
    private static partial void LogDeferred(ILogger logger, string failureCode, int delaySeconds, int deferredAttempt);

    [LoggerMessage(EventId = 2104, Level = LogLevel.Warning,
        Message = "Service Bus message settlement failed ({Action}); remaining batch messages continue settling.")]
    private static partial void LogSettlementFailed(ILogger logger, string action);
}
