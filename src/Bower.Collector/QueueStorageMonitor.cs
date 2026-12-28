using Bower.Abstractions;
using Bower.Collector.Jobs;
using Bower.Core;
using Bower.Jobs;
using Bower.Persistence;

namespace Bower.Collector;

public sealed record VolumeHealthStatus(
    string Volume,
    string State,
    long? FreeBytes,
    long? TotalBytes,
    double? FreePercent);

/// <summary>
/// Free-space health across auxiliary Bower volumes (AMA spool and queue archive when configured),
/// evaluated alongside the queue volume so a full spool or archive volume degrades <c>/health</c>.
/// Metadata only: never exposes directory paths.
/// </summary>
public sealed class MonitoredVolumes(IReadOnlyList<(string Name, StorageGuard Guard)> volumes)
{
    public bool HasVolumes => volumes.Count > 0;

    public bool AnyCritical() =>
        volumes.Any(item => item.Guard.Evaluate().State == StorageState.Critical);

    public IReadOnlyList<VolumeHealthStatus> Evaluate() =>
        [.. volumes.Select(item =>
        {
            StorageWatermarkSnapshot snapshot = item.Guard.Evaluate();
            return new VolumeHealthStatus(
                item.Name,
                StorageWatermarkSnapshot.Name(snapshot.State),
                snapshot.FreeBytes,
                snapshot.TotalBytes,
                snapshot.FreePercent);
        })];
}

/// <summary>
/// Storage pressure facts shared by the monitor, the retention job and status: acknowledged
/// rows purged early under pressure. In memory; resets on restart.
/// </summary>
public sealed class QueueStoragePressure
{
    private long purgedEvents;
    private long lastPurgeTicks;

    public long PurgedEvents => Interlocked.Read(ref purgedEvents);

    public DateTimeOffset? LastPurgeAt
    {
        get
        {
            long ticks = Interlocked.Read(ref lastPurgeTicks);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    public void RecordPurge(int count, DateTimeOffset at)
    {
        if (count <= 0)
        {
            return;
        }

        Interlocked.Exchange(ref lastPurgeTicks, at.UtcTicks);
        Interlocked.Add(ref purgedEvents, count);
    }
}

/// <summary>
/// Queue volume watermarks, queue files and storage refusals for <c>/v1/status</c>
/// (<c>storage</c>), the management heartbeat and the <c>collector_health</c> record. Page
/// use is reported once, in <c>queuePages</c> (<see cref="QueuePageUsage"/>). Metadata only:
/// sizes, ratios, ages, states and counters; never paths, payloads or event ids.
/// </summary>
/// <param name="State"><c>normal</c>, <c>warning</c>, <c>critical</c> or <c>unknown</c> (free space unmeasurable).</param>
/// <param name="IntakePaused">True while the critical watermark refuses new events.</param>
public sealed record QueueStorageStatus(
    string State,
    bool IntakePaused,
    DateTimeOffset ObservedAt,
    long? FreeBytes,
    long? TotalBytes,
    double? FreePercent,
    long? WarningFreeBytes,
    long? CriticalFreeBytes,
    DateTimeOffset? StateChangedAt,
    long WarningTransitions,
    long CriticalTransitions,
    long QueueFileBytes,
    long QueueDatabaseBytes,
    long QueueWalBytes,
    long QueueMaximumBytes,
    long QueueUndeliveredBytes,
    double QueueUtilisationPercent,
    long? OldestPendingAgeSeconds,
    long PressurePurgedEvents,
    DateTimeOffset? LastPressurePurgeAt,
    long StorageRefusals,
    long StorageRefusedBytes,
    DateTimeOffset? LastStorageRefusalAt,
    string? LastStorageRefusalReason)
{
    /// <summary>
    /// Page use, or null when the queue cannot report it or reading failed (busy, full or
    /// unreadable volume): status and health records must still be produced.
    /// </summary>
    public static async Task<QueuePageUsage?> TryReadPagesAsync(IDurableEventStore queue, CancellationToken cancellationToken)
    {
        if (queue is not IQueuePageUsageSource source)
        {
            return null;
        }

        try
        {
            return await source.GetPageUsageAsync(cancellationToken);
        }
        catch (Exception exception) when (IsStorageFailure(exception))
        {
            return null;
        }
    }

    /// <summary><see cref="CaptureAsync"/>, or null (the storage block is omitted) when the volume or queue cannot be read.</summary>
    public static async Task<QueueStorageStatus?> TryCaptureAsync(
        IDurableEventStore queue,
        QueueSnapshot snapshot,
        QueueStoragePressure? pressure,
        PipelineTelemetry? telemetry,
        DateTimeOffset now,
        QueuePageUsage? pages,
        CancellationToken cancellationToken)
    {
        try
        {
            return await CaptureAsync(queue, snapshot, pressure, telemetry, now, cancellationToken, pages);
        }
        catch (Exception exception) when (IsStorageFailure(exception))
        {
            return null;
        }
    }

    private static bool IsStorageFailure(Exception exception) =>
        exception is Microsoft.Data.Sqlite.SqliteException or QueueCapacityExceededException or IOException;

    public static async Task<QueueStorageStatus?> CaptureAsync(
        IDurableEventStore queue,
        QueueSnapshot snapshot,
        QueueStoragePressure? pressure,
        PipelineTelemetry? telemetry,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        QueuePageUsage? pages = null)
    {
        if (queue is not SqliteEventStore store || store.Storage is not { } guard)
        {
            return null;
        }

        StorageWatermarkSnapshot disk = guard.Evaluate();
        // Callers that already read page use pass it, so it is read once per status or record.
        QueueStorageSnapshot files = pages is null
            ? await store.GetStorageSnapshotAsync(cancellationToken)
            : store.GetStorageSnapshot(pages);
        long maximum = store.MaximumUndeliveredBytes;
        StorageRefusalSnapshot refusals = telemetry?.StorageRefusalSnapshot() ?? new StorageRefusalSnapshot(0, 0, null, null);
        return new QueueStorageStatus(
            StorageWatermarkSnapshot.Name(disk.State),
            disk.State == StorageState.Critical,
            disk.ObservedAt,
            disk.FreeBytes,
            disk.TotalBytes,
            disk.FreePercent,
            disk.WarningThresholdBytes,
            disk.CriticalThresholdBytes,
            disk.StateChangedAt,
            disk.WarningTransitions,
            disk.CriticalTransitions,
            files.FileBytes,
            files.DatabaseBytes,
            files.WalBytes,
            maximum,
            snapshot.UndeliveredBytes,
            // Health records may use a small reserve above the cap; report at most 100 like the health record.
            maximum <= 0 ? 0.0 : Math.Clamp(Math.Round(Math.Max(0, snapshot.UndeliveredBytes) * 100.0 / maximum, 2), 0.0, 100.0),
            snapshot.OldestUndelivered is { } oldest ? Math.Max(0, (long)(now - oldest).TotalSeconds) : null,
            pressure?.PurgedEvents ?? 0,
            pressure?.LastPurgeAt,
            refusals.Refusals,
            refusals.RefusedBytes,
            refusals.LastRefusalAt,
            refusals.LastRefusalReason);
    }
}

/// <summary>
/// Samples the queue volume's free-space watermarks and page use every
/// <see cref="Interval"/>, logs state changes and refused intake (rate limited, metadata
/// only), and asks the retention job to reclaim acknowledged rows under pressure. It never
/// writes queue state itself: the store enforces the watermark on every insert.
/// </summary>
public sealed partial class QueueStorageMonitor(
    IDurableEventStore queue,
    PipelineTelemetry telemetry,
    RecurringJobRegistry jobs,
    TimeProvider clock,
    ILogger<QueueStorageMonitor> logger) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    /// <summary>Most one refusal summary (and one retention trigger) per this period.</summary>
    public static readonly TimeSpan RepeatInterval = TimeSpan.FromMinutes(1);

    /// <summary>Page use of the queue ceiling at which retention reclaims acknowledged rows early.</summary>
    public const double PagePressurePercent = 80;

    private StorageState loggedState = StorageState.Normal;
    private long loggedRefusals;
    private bool hasLoggedRefusal;
    private long lastRefusalLogTimestamp;
    private bool hasTriggeredRetention;
    private long lastTriggerTimestamp;
    private bool hasLoggedFailure;
    private long lastFailureLogTimestamp;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        loggedRefusals = telemetry.IntakeSnapshot().CapacityRefusals;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await SampleAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                // A busy or full volume must never stop the monitor; report it rarely.
                long nowTimestamp = clock.GetTimestamp();
                if (IsRepeatDue(hasLoggedFailure, lastFailureLogTimestamp, nowTimestamp))
                {
                    hasLoggedFailure = true;
                    lastFailureLogTimestamp = nowTimestamp;
                    LogSampleFailure(logger, exception.GetType().Name);
                }
            }

            try
            {
                await Task.Delay(Interval, clock, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    /// <summary>One sample. Public for tests.</summary>
    public async Task SampleAsync(CancellationToken cancellationToken)
    {
        if (queue is not SqliteEventStore store || store.Storage is not { } guard)
        {
            return;
        }

        long nowTimestamp = clock.GetTimestamp();
        StorageWatermarkSnapshot disk = guard.Evaluate(force: true);
        if (disk.State != loggedState)
        {
            LogTransition(disk);
            loggedState = disk.State;
        }

        IntakeMetricsSnapshot intake = telemetry.IntakeSnapshot();
        if (intake.CapacityRefusals > loggedRefusals && IsRepeatDue(hasLoggedRefusal, lastRefusalLogTimestamp, nowTimestamp))
        {
            StorageRefusalSnapshot storage = telemetry.StorageRefusalSnapshot();
            LogIntakeRefused(
                logger,
                intake.CapacityRefusals - loggedRefusals,
                storage.LastRefusalAt >= intake.LastRefusalAt
                    ? storage.LastRefusalReason ?? intake.LastRefusalReason ?? PipelineTelemetry.QueueCapacityReason
                    : intake.LastRefusalReason ?? PipelineTelemetry.QueueCapacityReason,
                storage.Refusals);
            loggedRefusals = intake.CapacityRefusals;
            hasLoggedRefusal = true;
            lastRefusalLogTimestamp = nowTimestamp;
        }

        QueueStorageSnapshot files = await store.GetStorageSnapshotAsync(cancellationToken);
        // A new event the page limit refused counts at any page use (a large event).
        bool pressure = disk.State is StorageState.Warning or StorageState.Critical
            || files.PageUtilisationPercent >= PagePressurePercent
            || store.RefusedIntakePages > 0;
        if (pressure && IsRepeatDue(hasTriggeredRetention, lastTriggerTimestamp, nowTimestamp) && jobs.Trigger(QueueRetentionJob.Id))
        {
            hasTriggeredRetention = true;
            lastTriggerTimestamp = nowTimestamp;
        }
    }

    private bool IsRepeatDue(bool hasRun, long lastTimestamp, long nowTimestamp) =>
        !hasRun || clock.GetElapsedTime(lastTimestamp, nowTimestamp) >= RepeatInterval;

    private void LogTransition(StorageWatermarkSnapshot disk)
    {
        long free = disk.FreeBytes ?? 0;
        double percent = disk.FreePercent ?? 0;
        long warning = disk.WarningThresholdBytes ?? 0;
        long critical = disk.CriticalThresholdBytes ?? 0;
        switch (disk.State)
        {
            case StorageState.Critical:
                LogCritical(logger, free, percent, critical);
                break;
            case StorageState.Warning:
                LogWarning(logger, free, percent, warning, critical);
                break;
            case StorageState.Normal:
                LogRecovered(logger, free, percent, warning);
                break;
            default:
                LogUnknown(logger);
                break;
        }
    }

    [LoggerMessage(EventId = 1500, Level = LogLevel.Error,
        Message = "Queue volume below the critical free-space watermark: {FreeBytes} bytes ({FreePercent}%) free, critical below {CriticalBytes}. New events are refused; delivery and acknowledgement continue.")]
    private static partial void LogCritical(ILogger logger, long freeBytes, double freePercent, long criticalBytes);

    [LoggerMessage(EventId = 1501, Level = LogLevel.Warning,
        Message = "Queue volume below the warning free-space watermark: {FreeBytes} bytes ({FreePercent}%) free, warning below {WarningBytes}, critical below {CriticalBytes}. Intake continues.")]
    private static partial void LogWarning(ILogger logger, long freeBytes, double freePercent, long warningBytes, long criticalBytes);

    [LoggerMessage(EventId = 1502, Level = LogLevel.Information,
        Message = "Queue volume free space recovered: {FreeBytes} bytes ({FreePercent}%) free, warning below {WarningBytes}. Intake is accepted.")]
    private static partial void LogRecovered(ILogger logger, long freeBytes, double freePercent, long warningBytes);

    [LoggerMessage(EventId = 1503, Level = LogLevel.Warning,
        Message = "Queue volume free space cannot be measured; free-space watermarks are not enforced until it can. The queue byte cap still applies.")]
    private static partial void LogUnknown(ILogger logger);

    [LoggerMessage(EventId = 1504, Level = LogLevel.Warning,
        Message = "Queue refused {Count} event(s) since the last report (latest reason {Reason}; {StorageRefusals} storage refusals since start). Sources keep them and retry.")]
    private static partial void LogIntakeRefused(ILogger logger, long count, string reason, long storageRefusals);

    [LoggerMessage(EventId = 1505, Level = LogLevel.Warning,
        Message = "Queue storage sampling failed with {ExceptionType}; the watermark is still enforced on every insert.")]
    private static partial void LogSampleFailure(ILogger logger, string exceptionType);
}
