using Bower.Abstractions;
using Bower.Persistence;

namespace Bower.Collector.Jobs;

/// <summary>
/// Removes acknowledged events once they are older than the duplicate-detection window.
/// Undelivered, retrying and dead-lettered events are never touched, nor are events a
/// configured archive does not verifiably hold for this queue: unverified coverage purges
/// nothing.
/// <para>
/// Under storage pressure (queue pages at <see cref="QueueStorageMonitor.PagePressurePercent"/>
/// of the ceiling, or the volume below its warning watermark) it also removes acknowledged
/// events older than <see cref="CollectorSettings.PressureRetentionFloor"/>, oldest first, so retained
/// acknowledgements cannot refuse new events. A new event the page limit refused below
/// that trigger (a large event) removes only as many of the oldest acknowledgements as it
/// needs, at any age. That shortens duplicate detection, never delivery: only acknowledged
/// rows are eligible.
/// </para>
/// </summary>
public sealed partial class QueueRetentionJob(
    IDurableEventStore queue,
    TimeProvider clock,
    CollectorSettings settings,
    ILogger<QueueRetentionJob> logger,
    QueueArchive? archive = null,
    QueueStoragePressure? pressure = null)
{
    public const string Id = "queue-retention";
    public const int RetryAttempts = 3;

    /// <summary>
    /// Maximum queue rows removed per purge transaction. Ledger compaction also verifies
    /// earlier unresolved entries and segments, so a large unresolved prefix can make a
    /// transaction take longer than the batch size alone suggests.
    /// </summary>
    public const int BatchSize = 1_000;

    /// <summary>
    /// Pause between routine and pressure-reclaim batches so waiting writers can take the
    /// write lock. Page utilisation is not an admission gate and may fall during a purge.
    /// </summary>
    public static readonly TimeSpan BatchPause = TimeSpan.FromMilliseconds(100);

    /// <summary>Waits between batches; a test seam (the default is a wall-clock delay).</summary>
    internal Func<TimeSpan, CancellationToken, Task> Pause { get; init; } = Task.Delay;

    // Smaller batches under page pressure, so purging stops close to the target.
    private const int PressureBatchSize = 500;

    // Smaller still for a refused large event, so only about the pages it needs are purged.
    private const int RefusalBatchSize = 50;

    /// <summary>Page use the pressure purge brings the queue down to once it starts.</summary>
    public const double PressureTargetPercent = 70;

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();
        int total = await PurgeAsync(now - settings.DeliveredRetention, BatchSize, _ => Task.FromResult(true), BatchPause, cancellationToken);
        if (total > 0)
        {
            LogPurged(logger, total);
        }

        if (queue is SqliteEventStore store)
        {
            // Opt-in dead-letter retention: warn before expiry and write a ledger evidence record before purge.
            await HandleDeadLetterRetentionAsync(store, now, cancellationToken);

            // Unverified archive coverage purges nothing, but pages already free still go back.
            if (total >= 0)
            {
                await ReclaimUnderPressureAsync(store, now, cancellationToken);
            }

            await ReleaseFreePagesAsync(store, cancellationToken);

            // Checkpoint the WAL after purging delivered rows so multi-day runs do not
            // leave an inflated -wal file between daily maintenance runs.
            if (total > 0)
            {
                await store.TruncateWalAsync(cancellationToken);
            }
        }
    }

    private async Task HandleDeadLetterRetentionAsync(SqliteEventStore store, DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (settings.DeadLetterRetention is not { } retention)
        {
            return;
        }

        DeadLetterHealth health = await store.GetDeadLetterHealthAsync(cancellationToken);
        if (health.Count == 0 || health.OldestReceivedAt is null)
        {
            return;
        }

        TimeSpan lead = TimeSpan.FromHours(Math.Min(24, Math.Max(1, retention.TotalHours * 0.25)));
        DateTimeOffset expiresAt = health.OldestReceivedAt.Value + retention;
        if (expiresAt > now && expiresAt - now <= lead)
        {
            LogDeadLettersApproachingExpiry(logger, health.Count, (long)Math.Max(0, (expiresAt - now).TotalMinutes));
        }

        long? throughSequence = null;
        if (archive is not null)
        {
            ArchiveCoverage coverage = await archive.VerifyCoverageAsync(store, cancellationToken);
            if (!coverage.Verified || coverage.ThroughSequence <= 0)
            {
                return;
            }

            throughSequence = coverage.ThroughSequence;
        }

        DeadLetterPurgeEvidence? evidence = await store.PurgeExpiredDeadLettersAsync(
            now - retention,
            BatchSize,
            now,
            throughSequence,
            cancellationToken);
        if (evidence is not null)
        {
            LogDeadLettersPurged(logger, evidence.PurgedCount, evidence.LedgerSequence);
        }
    }

    /// <summary>Pages returned to the file system per step (8 MiB at 4 KiB pages), so the WAL stays small.</summary>
    public const int ReleaseStepPages = 2_048;

    private const int MaximumReleaseSteps = 64;

    /// <summary>Longest one run spends releasing free pages; the rest waits for the next run.</summary>
    public static readonly TimeSpan MaximumReleaseDuration = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Free pages kept for undelivered rows to settle: about twice their payload (a row takes
    /// about 2.2 times its payload in pages, and acknowledging it rewrites it), plus 64 pages.
    /// </summary>
    public static long SettlementReservePages(long undeliveredBytes, long pageSize) =>
        (undeliveredBytes * 2 + pageSize - 1) / pageSize + 64;

    /// <summary>
    /// Shrinks the database by releasing free pages when the volume is short of space or the
    /// file grew past the intake limit (after settling a large backlog). It keeps
    /// <see cref="SettlementReservePages"/> free for the undelivered rows, which their
    /// acknowledgements reuse instead of regrowing the file, and releases the rest. Without
    /// disk pressure it waits until the pages in use are back within the intake limit (only
    /// settlement puts them past it). Bounded in steps and time, one checkpoint at the end.
    /// </summary>
    private async Task ReleaseFreePagesAsync(SqliteEventStore store, CancellationToken cancellationToken)
    {
        QueueStorageSnapshot files = await store.GetStorageSnapshotAsync(cancellationToken);
        StorageState disk = store.Storage?.Evaluate().State ?? StorageState.Normal;
        bool diskPressure = disk is StorageState.Warning or StorageState.Critical;
        bool grown = files.PageCount > files.IntakeLimitPages && files.UsedPages <= files.IntakeLimitPages;
        if ((!diskPressure && !grown) || files.FreePages == 0)
        {
            return;
        }

        long undelivered = (await store.GetSnapshotAsync(cancellationToken)).UndeliveredBytes;
        long surplus = files.FreePages - SettlementReservePages(undelivered, files.PageSize);
        long released = 0;
        long started = clock.GetTimestamp();
        for (int step = 0; step < MaximumReleaseSteps && released < surplus && !cancellationToken.IsCancellationRequested; step++)
        {
            int wanted = (int)Math.Min(ReleaseStepPages, surplus - released);
            long pages = await store.ReleaseFreePagesAsync(wanted, checkpoint: false, cancellationToken);
            released += pages;
            if (pages < wanted || clock.GetElapsedTime(started) >= MaximumReleaseDuration)
            {
                break;
            }
        }

        if (released > 0)
        {
            await store.TruncateWalAsync(cancellationToken);
            long databaseBytes = (await store.GetStorageSnapshotAsync(cancellationToken)).DatabaseBytes;
            LogPagesReleased(logger, released * files.PageSize, databaseBytes);
        }
    }

    private async Task ReclaimUnderPressureAsync(SqliteEventStore store, DateTimeOffset now, CancellationToken cancellationToken)
    {
        StorageState disk = store.Storage?.Evaluate(force: true).State ?? StorageState.Normal;
        bool diskPressure = disk is StorageState.Warning or StorageState.Critical;
        QueueStorageSnapshot files = await store.GetStorageSnapshotAsync(cancellationToken);

        // A new event the page limit refused, however far below the trigger: a large event
        // can need more pages than the gap, and sources retry it until it fits. Not for
        // archived queues: a verified segment can still change before its row is deleted.
        long refusedPages = store.TakeRefusedIntakePages();
        if (archive is not null)
        {
            refusedPages = 0;
        }

        bool pagePressure = files.PageUtilisationPercent >= QueueStorageMonitor.PagePressurePercent;
        if (diskPressure || pagePressure)
        {
            // Low disk: reclaim eligible rows so new events reuse freed pages instead of
            // growing the file. Page pressure alone stops at the target and keeps the floor:
            // the 95% health threshold does not prove that intake has been refused. Critical
            // disk really does block ordinary intake, so let it reclaim recent acknowledgements.
            bool intakeBlocked = disk == StorageState.Critical;
            double targetPages = files.IntakeLimitPages * PressureTargetPercent / 100;
            int purged = await PurgeAsync(
                intakeBlocked ? now.AddSeconds(1) : now - settings.PressureRetentionFloor,
                diskPressure ? BatchSize : PressureBatchSize,
                async token => diskPressure || (await store.GetStorageSnapshotAsync(token)).UsedPages > targetPages,
                BatchPause,
                cancellationToken);
            await RecordAsync(purged, diskPressure ? "low-disk" : "queue-pages");
        }

        if (refusedPages > 0)
        {
            // Purge oldest acknowledgements at any age until the refused event can fit,
            // checking the target between batches. Remaining rows still detect duplicates.
            long limit = files.IntakeLimitPages;
            int purged = await PurgeAsync(
                now.AddSeconds(1),
                RefusalBatchSize,
                async token => (await store.GetStorageSnapshotAsync(token)).UsedPages + refusedPages > limit,
                BatchPause,
                cancellationToken);
            await RecordAsync(purged, "large-event");
        }

        async Task RecordAsync(int purged, string trigger)
        {
            if (purged <= 0)
            {
                return;
            }

            pressure?.RecordPurge(purged, clock.GetUtcNow());
            QueueStorageSnapshot after = await store.GetStorageSnapshotAsync(cancellationToken);
            LogPressurePurged(
                logger,
                purged,
                trigger,
                files.PageUtilisationPercent,
                after.PageUtilisationPercent,
                (long)settings.PressureRetentionFloor.TotalSeconds);
        }
    }

    /// <summary>Purges acknowledged rows delivered before the cutoff while <paramref name="more"/> holds; -1 when archive coverage refused.</summary>
    private async Task<int> PurgeAsync(
        DateTimeOffset cutoff,
        int batchSize,
        Func<CancellationToken, Task<bool>> more,
        TimeSpan pause,
        CancellationToken cancellationToken)
    {
        // With an archive, purge only what verified archive coverage of this queue holds.
        ArchiveCoverage? coverage = null;
        SqliteEventStore? ledger = queue as SqliteEventStore;
        if (archive is not null)
        {
            coverage = ledger is not null
                ? await archive.VerifyCoverageAsync(ledger, cancellationToken)
                : ArchiveCoverage.Refused("queue-unsupported");
            if (!coverage.Verified)
            {
                LogCoverageRefused(logger, coverage.Reason, coverage.FirstSequence, coverage.ThroughSequence);
                return -1;
            }
        }

        int total = 0;
        int purged;
        do
        {
            if (!await more(cancellationToken))
            {
                break;
            }

            if (coverage is not null)
            {
                // The cache trusts size and write time; re-hash the segments holding this
                // batch so silent corruption is caught before their last local copy goes.
                long through = coverage.ThroughSequence;
                IReadOnlyList<long> batch = await ledger!.ReadPurgeCandidateSequencesAsync(cutoff, batchSize, through, cancellationToken);
                if (batch.Count == 0)
                {
                    break;
                }

                if (await archive!.VerifySegmentsForPurgeAsync(batch, cancellationToken) is { } reason)
                {
                    LogCoverageRefused(logger, reason, coverage.FirstSequence, through);
                    break;
                }

                purged = await ledger!.PurgeVerifiedDeliveredAsync(cutoff, batch, cancellationToken);
            }
            else
            {
                purged = await queue.PurgeDeliveredAsync(cutoff, batchSize, cancellationToken);
            }

            total += purged;
            if (purged == batchSize && pause > TimeSpan.Zero)
            {
                // Wall-clock, not the injected clock: this yields the write lock in real time.
                await Pause(pause, cancellationToken);
            }
        }
        while (purged == batchSize && !cancellationToken.IsCancellationRequested);

        return total;
    }

    [LoggerMessage(
        EventId = 1201,
        Level = LogLevel.Information,
        Message = "Queue retention removed {Count} acknowledged event(s).")]
    private static partial void LogPurged(ILogger logger, int count);

    [LoggerMessage(
        EventId = 1507,
        Level = LogLevel.Information,
        Message = "Queue retention returned {ReleasedBytes} bytes of free pages to the file system; database now {DatabaseBytes} bytes.")]
    private static partial void LogPagesReleased(ILogger logger, long releasedBytes, long databaseBytes);

    [LoggerMessage(
        EventId = 1506,
        Level = LogLevel.Warning,
        Message = "Queue retention removed {Count} acknowledged event(s) early under storage pressure ({Trigger}); queue pages {BeforePercent}% -> {AfterPercent}% of the ceiling. Acknowledged events younger than {FloorSeconds} seconds are kept unless intake was blocked or a refused event needed their pages.")]
    private static partial void LogPressurePurged(
        ILogger logger, int count, string trigger, double beforePercent, double afterPercent, long floorSeconds);

    [LoggerMessage(
        EventId = 1202,
        Level = LogLevel.Warning,
        Message = "Queue retention stopped before purging: archive coverage is not verified ({Reason}; first {FirstSequence}, through {ThroughSequence}).")]
    private static partial void LogCoverageRefused(ILogger logger, string? reason, long firstSequence, long throughSequence);

    [LoggerMessage(
        EventId = 1510,
        Level = LogLevel.Warning,
        Message = "Dead-lettered events ({Count}) are approaching retention expiry; oldest expires in {RemainingMinutes} minute(s). Inspect with 'bower queue dead-letters' or replay before expiry.")]
    private static partial void LogDeadLettersApproachingExpiry(ILogger logger, long count, long remainingMinutes);

    [LoggerMessage(
        EventId = 1511,
        Level = LogLevel.Warning,
        Message = "Opt-in dead-letter retention purged {Count} expired dead-lettered event(s); evidence recorded at queue ledger sequence {LedgerSequence}.")]
    private static partial void LogDeadLettersPurged(ILogger logger, int count, long ledgerSequence);
}
