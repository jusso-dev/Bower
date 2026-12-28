using Azure.Core;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.PolicyEngine;

namespace Bower.UnitTests;

internal sealed class TemporaryDirectory : IDisposable
{
    public TemporaryDirectory()
    {
        Path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            $"bower-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public void Dispose()
    {
        if (Directory.Exists(Path))
        {
            Directory.Delete(Path, recursive: true);
        }
    }
}

/// <summary>
/// Polls until a condition holds on the last value read, then returns that value. A test
/// that asserts several fields of one snapshot must poll on all of them: a single
/// <c>/v1/status</c> body can show a new failure code before the queue row it belongs to
/// has been settled.
/// </summary>
internal static class Polling
{
    public static async Task<T> UntilAsync<T>(
        Func<Task<T>> read,
        Func<T, bool> settled,
        CancellationToken cancellationToken,
        int attempts = 200,
        int delayMilliseconds = 50)
    {
        T last = await read();
        for (int attempt = 1; attempt < attempts && !settled(last); attempt++)
        {
            await Task.Delay(delayMilliseconds, cancellationToken);
            last = await read();
        }

        Assert.True(settled(last), $"Never settled after {attempts} reads. Last value: {last}");
        return last;
    }

    public static Task UntilAsync(Func<bool> condition, CancellationToken cancellationToken, int attempts = 200, int delayMilliseconds = 25) =>
        UntilAsync(() => Task.FromResult(condition()), static value => value, cancellationToken, attempts, delayMilliseconds);
}

/// <summary>
/// Collectors built by tests see an ample queue volume unless a test supplies its own probe:
/// the default watermarks (critical below 5%) would otherwise refuse intake on a nearly full
/// development disk. <see cref="Bower.Persistence.SystemDiskSpaceProbe"/> stays tested directly.
/// </summary>
internal static class AmpleTestDisk
{
    [System.Runtime.CompilerServices.ModuleInitializer]
    internal static void Install() =>
        Bower.Persistence.StorageGuard.DefaultProbe = new FakeDiskSpaceProbe(500L * 1024 * 1024 * 1024, 1024L * 1024 * 1024 * 1024);
}

/// <summary>Scripted free space for the queue volume.</summary>
internal sealed class FakeDiskSpaceProbe(long freeBytes, long totalBytes) : Bower.Persistence.IDiskSpaceProbe
{
    private long free = freeBytes;
    private int calls;

    public long FreeBytes
    {
        get => Interlocked.Read(ref free);
        set => Interlocked.Exchange(ref free, value);
    }

    public long TotalBytes { get; } = totalBytes;

    public bool Fails { get; set; }

    public int Calls => Volatile.Read(ref calls);

    /// <summary>Runs after each measurement with the call count, so a test can change the volume between inserts.</summary>
    public Action<int>? AfterMeasure { get; set; }

    public Bower.Persistence.DiskSpace? Measure(string directory)
    {
        int call = Interlocked.Increment(ref calls);
        Bower.Persistence.DiskSpace? space = Fails ? null : new Bower.Persistence.DiskSpace(FreeBytes, TotalBytes);
        AfterMeasure?.Invoke(call);
        return space;
    }
}

internal sealed class FakeClock(DateTimeOffset value) : TimeProvider
{
    private long monotonicTicks;

    public DateTimeOffset UtcNow { get; private set; } = value;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => Volatile.Read(ref monotonicTicks);

    public override DateTimeOffset GetUtcNow() => UtcNow;

    public void Advance(TimeSpan duration)
    {
        UtcNow = UtcNow.Add(duration);
        if (duration > TimeSpan.Zero)
        {
            Interlocked.Add(ref monotonicTicks, duration.Ticks);
        }
    }

    public void StepWallClock(TimeSpan delta)
    {
        UtcNow = UtcNow.Add(delta);
    }
}

/// <summary>
/// Fake clock with timers. <see cref="Advance"/> fires due timers in order on the calling
/// thread, with the clock set to each timer's due time, so timer-driven code runs inline.
/// </summary>
internal sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
{
    private readonly Lock gate = new();
    private readonly List<ManualTimer> timers = [];
    private DateTimeOffset now = start;

    public int ActiveTimers
    {
        get
        {
            lock (gate)
            {
                return timers.Count(timer => timer.Due is not null);
            }
        }
    }

    public override DateTimeOffset GetUtcNow()
    {
        lock (gate)
        {
            return now;
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        ManualTimer timer = new(this, callback, state);
        timer.Change(dueTime, period);
        return timer;
    }

    public void Advance(TimeSpan duration)
    {
        DateTimeOffset target;
        lock (gate)
        {
            target = now + duration;
        }

        while (true)
        {
            ManualTimer? next;
            lock (gate)
            {
                next = timers.Where(timer => timer.Due <= target).MinBy(timer => timer.Due);
                if (next is null)
                {
                    now = target;
                    return;
                }

                // A timer that is overdue (after Jump) fires late, at the current time.
                now = next.Due!.Value > now ? next.Due.Value : now;
                next.Due = next.Period > TimeSpan.Zero ? now + next.Period : null;
            }

            next.Callback(next.State);
        }
    }

    /// <summary>Moves time without firing timers, as if their callbacks were starved.</summary>
    public void Jump(TimeSpan duration)
    {
        lock (gate)
        {
            now += duration;
        }
    }

    /// <summary>
    /// A fake-time wait whose completion and cancellation both run continuations inline
    /// (a cancelled <c>Task.Delay</c> continuation may resume on the thread pool).
    /// </summary>
    public Task Delay(TimeSpan duration, CancellationToken cancellationToken)
    {
        TaskCompletionSource completion = new();
        ITimer? timer = duration == Timeout.InfiniteTimeSpan
            ? null
            : CreateTimer(static state => ((TaskCompletionSource)state!).TrySetResult(), completion, duration, Timeout.InfiniteTimeSpan);
        CancellationTokenRegistration registration = cancellationToken.Register(
            () => completion.TrySetCanceled(cancellationToken));
        completion.Task.ContinueWith(
            _ =>
            {
                timer?.Dispose();
                registration.Dispose();
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        return completion.Task;
    }

    private sealed class ManualTimer(ManualTimeProvider owner, TimerCallback callback, object? state) : ITimer
    {
        public TimerCallback Callback { get; } = callback;

        public object? State { get; } = state;

        public DateTimeOffset? Due { get; set; }

        public TimeSpan Period { get; private set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (owner.gate)
            {
                Due = dueTime == Timeout.InfiniteTimeSpan ? null : owner.now + dueTime;
                Period = period == Timeout.InfiniteTimeSpan ? TimeSpan.Zero : period;
                if (!owner.timers.Contains(this))
                {
                    owner.timers.Add(this);
                }
            }

            return true;
        }

        public void Dispose()
        {
            lock (owner.gate)
            {
                owner.timers.Remove(this);
            }
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

internal static class TestEvents
{
    private static long lastEventId;

    public static DateTimeOffset Now { get; } =
        new(2026, 7, 26, 2, 14, 19, TimeSpan.Zero);

    /// <summary>
    /// A process-unique event id no privacy detector matches. Not a random GUID: those are
    /// exempt from the structured number detectors now (canonical identifier tokens), but a
    /// fixed sequence keeps these tests independent of that rule and reproducible.
    /// </summary>
    public static string UniqueEventId() =>
        "test-event-" + Interlocked.Increment(ref lastEventId).ToString(System.Globalization.CultureInfo.InvariantCulture);

    public static SecurityEventEnvelope AuthenticationFailure(
        DateTimeOffset now,
        string eventId = "event-1",
        string? originalId = "source-1")
    {
        return new SecurityEventEnvelope
        {
            SchemaVersion = SecurityEventEnvelope.CurrentSchemaVersion,
            EventId = eventId,
            EventOriginalId = originalId,
            TimeGenerated = now,
            EventCategory = SecurityEventCategories.Authentication,
            EventType = SecurityEventTypes.AuthenticationFailure,
            EventAction = "authentication.attempt",
            EventResult = EventResult.Failure,
            EventOutcomeReason = "InvalidPassword",
            Application = new ApplicationContext
            {
                Name = "TestApplication",
                Environment = "test"
            },
            Actor = new ActorContext { Username = "test-user" },
            Source = new SourceContext { IpAddress = "192.0.2.10" },
            Request = new RequestContext { CorrelationId = "correlation-1" }
        };
    }

    public static LoadedPolicy AuthenticationPolicy()
    {
        TelemetryPolicy policy = new()
        {
            ApiVersion = "bower.security/v1",
            Kind = "TelemetryPolicy",
            Metadata = new PolicyMetadata
            {
                Id = "BWR-POL-AUTH-FAILURE",
                Name = "Authentication failures",
                Version = "1.0.0",
                Owner = "Security Operations"
            },
            Match = new PolicyMatch
            {
                EventCategories = [SecurityEventCategories.Authentication],
                EventTypes = [SecurityEventTypes.AuthenticationFailure]
            },
            Requirements = new PolicyRequirements
            {
                RequiredFields =
                [
                    "timeGenerated",
                    "eventType",
                    "eventResult",
                    "application.name"
                ],
                AtLeastOne = ["actor.userId", "actor.username"],
                RecommendedFields =
                [
                    "source.ipAddress",
                    "eventOutcomeReason",
                    "request.correlationId"
                ]
            },
            Decision = new PolicyAction
            {
                Action = "accept",
                MinimumValueScore = 70,
                NeverSample = true
            }
        };
        return new LoadedPolicy(policy, "sha256:test-policy", "test");
    }

    public static LoadedPolicy PrivacyDetectionPolicy()
    {
        TelemetryPolicy policy = new()
        {
            ApiVersion = "bower.security/v1",
            Kind = "TelemetryPolicy",
            Metadata = new PolicyMetadata
            {
                Id = "BWR-POL-PRIVACY-DETECT",
                Name = "Sensitive data detected by privacy engine",
                Version = "1.0.0",
                Owner = "Security Operations"
            },
            Match = new PolicyMatch
            {
                EventCategories = [SecurityEventCategories.PrivacyControl],
                EventTypes = [SecurityEventTypes.SensitiveDataDetected]
            },
            Requirements = new PolicyRequirements
            {
                RequiredFields =
                [
                    "timeGenerated",
                    "eventType",
                    "eventResult",
                    "application.name",
                    "target.id"
                ],
                RecommendedFields =
                [
                    "request.correlationId",
                    "eventOutcomeReason"
                ]
            },
            Decision = new PolicyAction
            {
                Action = "accept",
                MinimumValueScore = 80,
                NeverSample = true
            }
        };
        return new LoadedPolicy(policy, "sha256:test-privacy-policy", "test");
    }
}

internal static class TestRepository
{
    public static string Root()
    {
        for (DirectoryInfo? directory = new(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "VERSION")) && File.Exists(Path.Combine(directory.FullName, "Bower.sln")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException("Repository root not found.");
    }
}

internal sealed class StaticCredential(string token = "test-token") : TokenCredential
{
    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
        new(token, DateTimeOffset.UtcNow.AddHours(1));

    public override ValueTask<AccessToken> GetTokenAsync(
        TokenRequestContext requestContext,
        CancellationToken cancellationToken) =>
        ValueTask.FromResult(GetToken(requestContext, cancellationToken));
}

internal sealed class ChunkedStream(byte[] data, int chunk) : MemoryStream(data)
{
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        base.ReadAsync(buffer[..Math.Min(buffer.Length, chunk)], cancellationToken);
}
