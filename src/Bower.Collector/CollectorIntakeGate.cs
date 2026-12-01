namespace Bower.Collector;

/// <summary>
/// Thread-safe intake pause gate controlled by signed administrator commands
/// (<c>pause-intake</c>, <c>resume-intake</c>, <c>drain-queue</c>). While paused, HTTP
/// intake returns 503 with Retry-After while existing queued events continue delivering.
/// </summary>
public sealed class CollectorIntakeGate(TimeProvider? clock = null)
{
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private long commandPause;
    private long configuredPause;

    public bool IsPaused => PausedAt.HasValue;

    public DateTimeOffset? PausedAt
    {
        get
        {
            long command = Volatile.Read(ref commandPause);
            long configured = Volatile.Read(ref configuredPause);
            long ticks = command == 0 || configured == 0 ? Math.Max(command, configured) : Math.Min(command, configured);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    public void Pause() => Interlocked.CompareExchange(ref commandPause, time.GetUtcNow().UtcTicks, 0);

    public void Resume() => Volatile.Write(ref commandPause, 0);

    public bool SetConfiguredPause(bool paused) => paused
        ? Interlocked.CompareExchange(ref configuredPause, time.GetUtcNow().UtcTicks, 0) == 0
        : Interlocked.Exchange(ref configuredPause, 0) != 0;
}

/// <summary>Rejects HTTP intake with 503 while <see cref="CollectorIntakeGate.IsPaused"/> is set.</summary>
internal sealed class IntakeGateFilter(CollectorIntakeGate gate) : IEndpointFilter
{
    public ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        if (gate.IsPaused)
        {
            context.HttpContext.Response.Headers.RetryAfter = "60";
            return ValueTask.FromResult<object?>(Results.Json(
                new ErrorResponse("Collector intake is paused by an administrator; retry later."),
                CollectorJsonContext.Default.ErrorResponse,
                statusCode: StatusCodes.Status503ServiceUnavailable));
        }

        return next(context);
    }
}
