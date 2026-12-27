using Azure.Core;
using Azure.Core.Pipeline;
using Bower.Abstractions;

namespace Bower.Output.AzureLogsIngestion;

/// <summary>Capacity signal from one upload attempt.</summary>
public enum ConcurrencySignal
{
    /// <summary>2xx: the RTT feeds the EWMA and may grow the limit.</summary>
    Healthy,

    /// <summary>Other 4xx: not a capacity signal.</summary>
    Neutral,

    /// <summary>429.</summary>
    Throttled,

    /// <summary>5xx.</summary>
    ServerError,

    /// <summary>408, network timeout or transport failure.</summary>
    Timeout
}

/// <summary>
/// AIMD request concurrency for one DCR stream (one output). Starts at the configured
/// maximum, so the healthy case is never slower than the fixed setting. Halves the limit
/// on 429, 5xx, 408 and transport failures; cuts it by a quarter when an RTT exceeds
/// twice the EWMA by at least <see cref="LatencySpikeFloorMilliseconds"/>; adds one slot after <c>limit</c> consecutive healthy attempts. One
/// decrease per window: attempts started before the last decrease cannot decrease (or
/// grow) it again. Deterministic: no clock or randomness inside; callers pass RTT and
/// time. Thread-safe. Waiting for a slot is the back-pressure: nothing is buffered
/// beyond the leased batch, which stays durable in the queue.
/// </summary>
public sealed class AdaptiveConcurrencyController
{
    public const int MinimumLimit = 1;

    /// <summary>Same ceiling as <see cref="AzureLogsIngestionOptions.MaximumConcurrency"/>.</summary>
    public const int MaximumAllowedLimit = 32;

    /// <summary>Latency spikes are only judged once the EWMA has this many samples.</summary>
    public const int LatencySamplesBeforeSpikes = 4;

    /// <summary>Absolute RTT rise needed for a spike, so jitter on fast links is not congestion.</summary>
    public const double LatencySpikeFloorMilliseconds = 250;

    private const double EwmaWeight = 0.25;

    private readonly Lock gate = new();
    private TaskCompletionSource changed = NewSignal();
    private int limit;
    private int inFlight;
    private int healthy;
    private long generation;
    private double ewmaMilliseconds;
    private long samples;
    private long requests;
    private long throttles;
    private long serverErrors;
    private long timeouts;
    private long latencySpikes;
    private long decreases;
    private long increases;
    private long pauses;
    private DateTimeOffset? pausedUntil;
    private int? lastErrorStatusCode;
    private DateTimeOffset? lastErrorAtUtc;

    public AdaptiveConcurrencyController(int maximumLimit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumLimit, MinimumLimit);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maximumLimit, MaximumAllowedLimit);
        MaximumLimit = maximumLimit;
        limit = maximumLimit;
    }

    public int MaximumLimit { get; }

    public int Limit
    {
        get
        {
            lock (gate) return limit;
        }
    }

    /// <summary>Waits until fewer than <see cref="Limit"/> requests are in flight.</summary>
    public async ValueTask AcquireAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Task wait;
            lock (gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (inFlight < limit)
                {
                    inFlight++;
                    return;
                }

                wait = changed.Task;
            }

            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public void Release()
    {
        lock (gate)
        {
            if (inFlight <= 0)
            {
                throw new InvalidOperationException("Cannot release an adaptive concurrency slot when none are in flight.");
            }

            inFlight--;
            Signal();
        }
    }

    /// <summary>Window token for one attempt; pass it back to <see cref="Complete"/>.</summary>
    public long BeginAttempt()
    {
        lock (gate) return generation;
    }

    public void Complete(long attemptGeneration, ConcurrencySignal signal, TimeSpan roundTrip)
    {
        lock (gate)
        {
            requests++;
            switch (signal)
            {
                case ConcurrencySignal.Throttled:
                    throttles++;
                    Decrease(attemptGeneration, limit / 2);
                    break;
                case ConcurrencySignal.ServerError:
                    serverErrors++;
                    Decrease(attemptGeneration, limit / 2);
                    break;
                case ConcurrencySignal.Timeout:
                    timeouts++;
                    Decrease(attemptGeneration, limit / 2);
                    break;
                case ConcurrencySignal.Healthy:
                    double milliseconds = Math.Max(0, roundTrip.TotalMilliseconds);
                    bool spike = samples >= LatencySamplesBeforeSpikes && milliseconds > ewmaMilliseconds * 2
                        && milliseconds - ewmaMilliseconds >= LatencySpikeFloorMilliseconds;
                    ewmaMilliseconds = samples == 0
                        ? milliseconds
                        : ewmaMilliseconds + ((milliseconds - ewmaMilliseconds) * EwmaWeight);
                    samples++;
                    if (spike)
                    {
                        latencySpikes++;
                        Decrease(attemptGeneration, limit * 3 / 4);
                    }
                    else if (attemptGeneration == generation && ++healthy >= limit)
                    {
                        healthy = 0;
                        if (limit < MaximumLimit)
                        {
                            limit++;
                            increases++;
                            Signal();
                        }
                    }

                    break;
            }
        }
    }

    /// <summary>Records a server-requested pause (Retry-After). Extending one is not a new pause.</summary>
    public void Pause(DateTimeOffset until, DateTimeOffset now)
    {
        lock (gate)
        {
            if (until <= now) return;
            if (!(pausedUntil > now)) pauses++;
            if (!(pausedUntil >= until)) pausedUntil = until;
        }
    }

    public DateTimeOffset? PausedUntil(DateTimeOffset now)
    {
        lock (gate) return pausedUntil > now ? pausedUntil : null;
    }

    /// <summary>Records the HTTP status code of any non-2xx attempt (including SDK-retried ones).</summary>
    public void RecordHttpError(int statusCode, DateTimeOffset now)
    {
        lock (gate)
        {
            lastErrorStatusCode = statusCode;
            lastErrorAtUtc = now;
        }
    }

    public OutputConcurrencySnapshot Snapshot(string outputId, DateTimeOffset now)
    {
        lock (gate)
        {
            return new OutputConcurrencySnapshot(
                outputId,
                limit,
                MinimumLimit,
                MaximumLimit,
                inFlight,
                samples == 0 ? null : (long)Math.Round(ewmaMilliseconds, MidpointRounding.AwayFromZero),
                requests,
                throttles,
                serverErrors,
                timeouts,
                latencySpikes,
                decreases,
                increases,
                pauses,
                pausedUntil > now ? pausedUntil : null,
                lastErrorStatusCode,
                lastErrorAtUtc);
        }
    }

    public static ConcurrencySignal Classify(int status) => status switch
    {
        >= 200 and < 300 => ConcurrencySignal.Healthy,
        429 => ConcurrencySignal.Throttled,
        0 or 408 => ConcurrencySignal.Timeout,
        >= 500 and < 600 => ConcurrencySignal.ServerError,
        _ => ConcurrencySignal.Neutral
    };

    private void Decrease(long attemptGeneration, int target)
    {
        // Attempts from an earlier window already caused (or missed) their decrease.
        if (attemptGeneration != generation) return;
        generation++;
        healthy = 0;
        target = Math.Max(MinimumLimit, target);
        if (target < limit)
        {
            limit = target;
            decreases++;
        }
    }

    private void Signal()
    {
        changed.TrySetResult();
        changed = NewSignal();
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}

/// <summary>
/// One delivery: the controller bounding it and the Retry-After deadline seen by any of
/// its attempts. Across deliveries the durable destination circuit holds the stream.
/// </summary>
internal sealed class DeliveryScope(AdaptiveConcurrencyController controller)
{
    /// <summary>Flows from <c>DeliverAsync</c> into the pipeline policy of its uploads.</summary>
    public static readonly AsyncLocal<DeliveryScope?> Current = new();

    private long pausedUntilTicks;
    private int credentialFailed;

    public AdaptiveConcurrencyController Controller { get; } = controller;

    public bool HasCredentialFailed => Volatile.Read(ref credentialFailed) != 0;

    public void MarkCredentialFailed() => Interlocked.Exchange(ref credentialFailed, 1);

    public void Pause(DateTimeOffset until, DateTimeOffset now)
    {
        Controller.Pause(until, now);
        long ticks = until.UtcTicks;
        long seen;
        while ((seen = Interlocked.Read(ref pausedUntilTicks)) < ticks
            && Interlocked.CompareExchange(ref pausedUntilTicks, ticks, seen) != seen)
        {
        }
    }

    public DateTimeOffset? PausedUntil(DateTimeOffset now)
    {
        long ticks = Interlocked.Read(ref pausedUntilTicks);
        return ticks > now.UtcTicks ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;
    }
}

/// <summary>
/// Per-retry pipeline policy: feeds every upload attempt (including SDK retries) to the
/// delivery's controller with its status and RTT, and records any Retry-After as a
/// pause, so a short delay the SDK sleeps through in memory still holds new batches.
/// Caller cancellation is not a capacity signal.
/// </summary>
internal sealed class ConcurrencyObserverPolicy(TimeProvider clock) : HttpPipelinePolicy
{
    public override void Process(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline) =>
        ProcessAsync(message, pipeline, false).AsTask().GetAwaiter().GetResult();

    public override ValueTask ProcessAsync(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline) =>
        ProcessAsync(message, pipeline, true);

    private async ValueTask ProcessAsync(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline, bool async)
    {
        if (DeliveryScope.Current.Value is not { } scope)
        {
            await ProcessNextAsync(message, pipeline, async).ConfigureAwait(false);
            return;
        }

        AdaptiveConcurrencyController controller = scope.Controller;
        long attempt = controller.BeginAttempt();
        long started = clock.GetTimestamp();
        try
        {
            if (async)
            {
                await ProcessNextAsync(message, pipeline).ConfigureAwait(false);
            }
            else
            {
                ProcessNext(message, pipeline);
            }
        }
        catch (Exception exception) when (!message.CancellationToken.IsCancellationRequested)
        {
            ConcurrencySignal signal = AzureLogsIngestionOutput.IsCredentialFailure(exception)
                ? ConcurrencySignal.Neutral
                : ConcurrencySignal.Timeout;
            controller.Complete(attempt, signal, clock.GetElapsedTime(started));
            throw;
        }

        int status = message.Response.Status;
        controller.Complete(attempt, AdaptiveConcurrencyController.Classify(status), clock.GetElapsedTime(started));
        if (status is >= 200 and < 300) return;
        DateTimeOffset now = clock.GetUtcNow();
        controller.RecordHttpError(status, now);
        if (AzureLogsIngestionOutput.ReadRetryAfter(message.Response, now) is { } retryAfter && retryAfter > now)
        {
            DateTimeOffset maximum = AzureLogsIngestionOutput.AddBounded(now, AzureLogsIngestionOutput.MaximumDurableRetryDelay);
            scope.Pause(retryAfter > maximum ? maximum : retryAfter, now);
        }
    }

    private static async ValueTask ProcessNextAsync(
        HttpMessage message,
        ReadOnlyMemory<HttpPipelinePolicy> pipeline,
        bool async)
    {
        if (async)
        {
            await HttpPipelinePolicy.ProcessNextAsync(message, pipeline).ConfigureAwait(false);
        }
        else
        {
            HttpPipelinePolicy.ProcessNext(message, pipeline);
        }
    }
}
