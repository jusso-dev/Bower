using System.Security.Cryptography;
using Bower.Abstractions;
using Bower.Persistence;
using Bower.Source.WindowsEventLog;
using Microsoft.Data.Sqlite;

namespace Bower.UnitTests;

public sealed class QueueBackupTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task BackupAndRestore_AtomicWecCursorQueueAndSuppressionStayTogetherAcrossRefusal()
    {
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        string live = Path.Combine(directory.Path, "live", "queue.db");
        SqliteEventStore store = new(live, 16 * 1_048_576, clock);
        await store.InitializeAsync(Cancellation);
        EfSourceCursorStore cursors = new(live);
        await cursors.InitializeAsync(Cancellation);
        SuppressionRequest rule = new("policy", "1", "hash", "key", [], [], 3600, 1,
            "authentication", "failure", "application", "test", null);
        QueuedEvent admitted = Event(1, clock) with { Suppression = rule };
        QueuedEvent suppressed = Event(2, clock) with { Suppression = rule };
        const string sourceId = "windows-eventlog:wec";
        string cursorTwo = WindowsEventBookmark.At("ForwardedEvents", 2).Serialize();

        await using (QueueEnqueueBatch committed = await store.BeginEnqueueBatchAsync(Cancellation))
        {
            committed.Join();
            committed.BeginRecord();
            Assert.True((await store.EnqueueAsync(admitted, Cancellation)).Enqueued);
            committed.EndRecord(true);
            committed.BeginRecord();
            Assert.True((await store.EnqueueAsync(suppressed, Cancellation)).Suppressed);
            committed.EndRecord(true);
            Assert.Equal(QueueBatchCursorResult.Committed,
                await committed.CommitWithCursorAsync(cursors, sourceId, 0, cursorTwo, clock.UtcNow, Cancellation));
        }

        string duringWrite = Path.Combine(directory.Path, "backups", "during.bowerbackup");
        store.BatchCommitFaultForTesting = () => new SqliteException("database full", 13);
        await using (QueueEnqueueBatch pending = await store.BeginEnqueueBatchAsync(Cancellation))
        {
            pending.Join();
            pending.BeginRecord();
            Assert.True((await store.EnqueueAsync(Event(3, clock) with { Suppression = rule }, Cancellation)).Suppressed);
            pending.EndRecord(true);
            pending.BeginRecord();
            Assert.True((await store.EnqueueAsync(Event(4, clock), Cancellation)).Enqueued);
            pending.EndRecord(true);
            // A WAL snapshot while this transaction is still open must include only the
            // committed cursor, queue row and suppression count.
            QueueBackupManifest snapshot = await QueueBackup.CreateAsync(live, duringWrite, "collector-a", clock,
                busyTimeout: TimeSpan.FromSeconds(5), cancellationToken: Cancellation);
            Assert.Equal(1, snapshot.SourceCursors);
            Assert.Equal(1, snapshot.Counts!.Queued);
            Assert.Equal(1, snapshot.LedgerSequence);
            Assert.Equal(QueueBatchCursorResult.Refused,
                await pending.CommitWithCursorAsync(cursors, sourceId, 1,
                    WindowsEventBookmark.At("ForwardedEvents", 4).Serialize(), clock.UtcNow, Cancellation));
        }

        string afterRefusal = Path.Combine(directory.Path, "backups", "after.bowerbackup");
        await QueueBackup.CreateAsync(live, afterRefusal, "collector-a", clock, cancellationToken: Cancellation);
        foreach (string backup in new[] { duringWrite, afterRefusal })
        {
            string restoredPath = Path.Combine(directory.Path, Path.GetFileNameWithoutExtension(backup), "queue.db");
            QueueRestoreResult restore = await QueueBackup.RestoreAsync(backup, restoredPath, clock, cancellationToken: Cancellation);
            Assert.True(restore.Backup.LedgerIntact);
            SqliteEventStore restored = new(restoredPath, 16 * 1_048_576, clock);
            await restored.InitializeAsync(Cancellation);
            EfSourceCursorStore restoredCursors = new(restoredPath);
            await restoredCursors.InitializeAsync(Cancellation);
            SourceCursorSnapshot cursor = (await restoredCursors.ReadAsync(sourceId, Cancellation))!;
            Assert.Equal((cursorTwo, 1L), (cursor.Value, cursor.Version));
            Assert.Equal(1, (await restored.GetSnapshotAsync(Cancellation)).Queued);
            Assert.Equal(1, await ScalarAsync(restoredPath, "SELECT COALESCE(SUM(suppressed), 0) FROM suppression_windows;"));
            Assert.True((await restored.VerifyLedgerAsync(Cancellation)).Intact);
            Assert.True((await restored.EnqueueAsync(admitted, Cancellation)).Duplicate);

            // Resume from the restored cursor: the next suppressed record is counted once.
            await using QueueEnqueueBatch retry = await restored.BeginEnqueueBatchAsync(Cancellation);
            retry.Join();
            retry.BeginRecord();
            Assert.True((await restored.EnqueueAsync(Event(3, clock) with { Suppression = rule }, Cancellation)).Suppressed);
            retry.EndRecord(true);
            Assert.Equal(QueueBatchCursorResult.Committed,
                await retry.CommitWithCursorAsync(restoredCursors, sourceId, cursor.Version,
                    WindowsEventBookmark.At("ForwardedEvents", 3).Serialize(), clock.UtcNow, Cancellation));
            Assert.Equal(2, await ScalarAsync(restoredPath, "SELECT COALESCE(SUM(suppressed), 0) FROM suppression_windows;"));
            SourceCursorSnapshot retriedCursor = (await restoredCursors.ReadAsync(sourceId, Cancellation))!;
            Assert.Equal(2, retriedCursor.Version);
            Assert.Equal(3, WindowsEventBookmark.Deserialize(retriedCursor.Value, "ForwardedEvents").RecordId);
        }
    }

    [Fact]
    public async Task Backup_OfLiveQueue_RestoresEveryStateCursorAndDeduplicationOnANewHost()
    {
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        string live = Path.Combine(directory.Path, "live", "queue.db");
        SqliteEventStore store = new(live, 1_048_576, clock);
        await store.InitializeAsync(Cancellation);
        for (int index = 1; index <= 5; index++)
        {
            await store.EnqueueAsync(Event(index, clock), Cancellation);
        }
        IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(3, TimeSpan.FromSeconds(90), Cancellation);
        await store.MarkDeliveredAsync(leased[0].EventId, "ack-1", leased[0].LeaseToken, Cancellation);
        EfSourceCursorStore cursors = new(live);
        await cursors.InitializeAsync(Cancellation);
        Assert.True(await cursors.TryAdvanceAsync("windows-eventlog:wec", 0, "{\"schemaVersion\":2,\"channel\":\"ForwardedEvents\",\"recordId\":42}", clock.UtcNow, Cancellation));

        string backup = Path.Combine(directory.Path, "backups", "queue.bowerbackup");
        QueueBackupManifest manifest = await QueueBackup.CreateAsync(live, backup, "collector-a", clock, cancellationToken: Cancellation);
        // Accepted after the backup: not part of it.
        await store.EnqueueAsync(Event(6, clock), Cancellation);

        Assert.Equal(new QueueBackupCounts(2, 2, 0, 1, 0), manifest.Counts);
        Assert.Equal(1, manifest.SourceCursors);
        Assert.Equal(5, manifest.LedgerSequence);
        Assert.True(manifest.LedgerIntact);
        Assert.True(manifest.IntegrityOk);
        Assert.False(manifest.Damaged);
        Assert.Equal("collector-a", manifest.CollectorId);
        Assert.False(File.Exists(backup + "-wal"));
        Assert.Equal(manifest.DatabaseSha256, Sha256(backup));
        Assert.Equal(manifest, await QueueBackup.ReadManifestAsync(backup + QueueBackup.ManifestSuffix, Cancellation));
        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            Assert.Equal(owner, File.GetUnixFileMode(backup));
            Assert.Equal(owner, File.GetUnixFileMode(backup + QueueBackup.ManifestSuffix));
            // The backup directory did not exist, so it was created owner-only.
            Assert.Equal(owner | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.GetDirectoryName(backup)!));
        }

        string fresh = Path.Combine(directory.Path, "fresh-host", "queue.db");
        FakeClock later = new(TestEvents.Now.AddHours(3));
        QueueRestoreResult restored = await QueueBackup.RestoreAsync(backup, fresh, later, cancellationToken: Cancellation);
        // The backup's own manifest is reported unchanged; the restored file has its own hash
        // after the WAL header change, taken at restore time.
        Assert.Equal(manifest, restored.Backup);
        Assert.Equal(later.UtcNow, restored.RestoredAt);
        Assert.Equal(Sha256(fresh), restored.RestoredDatabaseSha256);
        Assert.Equal(new FileInfo(fresh).Length, restored.RestoredDatabaseBytes);
        Assert.NotEqual(manifest.DatabaseSha256, restored.RestoredDatabaseSha256);
        Assert.False(restored.RestoredDamagedBackup);

        SqliteEventStore recovered = new(fresh, 1_048_576, clock);
        await recovered.InitializeAsync(Cancellation);
        Assert.True((await recovered.VerifyLedgerAsync(Cancellation)).Intact);
        Assert.Equal("{\"schemaVersion\":2,\"channel\":\"ForwardedEvents\",\"recordId\":42}",
            (await new EfSourceCursorStore(fresh).ReadAsync("windows-eventlog:wec", Cancellation))!.Value);
        // A replayed delivered event is still a duplicate; nothing accepted is lost.
        Assert.True((await recovered.EnqueueAsync(Event(1, clock), Cancellation)).Duplicate);
        clock.Advance(TimeSpan.FromSeconds(91));
        IReadOnlyList<QueuedEvent> redelivered = await recovered.LeaseAsync(10, TimeSpan.FromSeconds(90), Cancellation);
        Assert.Equal(["event-2", "event-3", "event-4", "event-5"], redelivered.Select(item => item.EventId).Order());
        Assert.True((await recovered.EnqueueAsync(Event(6, clock), Cancellation)).Enqueued);
    }

    [Fact]
    public void PrivateFiles_AreOwnerOnlyFromCreation()
    {
        using TemporaryDirectory directory = new();
        string file = Path.Combine(directory.Path, "copy.tmp");
        string folder = Path.Combine(directory.Path, "private");

        QueueBackup.CreatePrivateFile(file, privateAcl: true);
        QueueBackup.CreatePrivateDirectory(folder);

        Assert.Equal(0, new FileInfo(file).Length);
        if (!OperatingSystem.IsWindows())
        {
            // Mode is fixed at creation (before any queue page is written), whatever the umask.
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(folder));
        }
        Assert.Throws<IOException>(() => QueueBackup.CreatePrivateFile(file, privateAcl: true));
    }

    [Fact]
    public async Task Backup_InterruptedByCancellation_LeavesNoCopyBehind()
    {
        using TemporaryDirectory directory = new();
        string live = await CreateQueueAsync(directory);
        string output = Path.Combine(directory.Path, "out", "queue.bowerbackup");
        using CancellationTokenSource cancelled = new();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            QueueBackup.CreateAsync(live, output, null, cancellationToken: cancelled.Token));

        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(output)!));
    }

    [Theory]
    [InlineData("")]
    [InlineData("-wal")]
    [InlineData("-shm")]
    public async Task Backup_RefusesToWriteOverTheLiveQueueOrItsWal(string suffix)
    {
        using TemporaryDirectory directory = new();
        string live = await CreateQueueAsync(directory);
        SqliteConnection.ClearAllPools();
        string sha = Sha256(live);

        IOException failure = await Assert.ThrowsAsync<IOException>(() =>
            QueueBackup.CreateAsync(live, live + suffix, null, cancellationToken: Cancellation));

        Assert.Contains("must not be the live queue database", failure.Message, StringComparison.Ordinal);
        SqliteConnection.ClearAllPools();
        Assert.Equal(sha, Sha256(live));
    }

    [Fact]
    public async Task Restore_NeverOverwritesAQueueOrAdoptsAStaleWal()
    {
        using TemporaryDirectory directory = new();
        string backup = await CreateBackupAsync(directory);
        foreach (string suffix in new[] { "", "-wal", "-shm" })
        {
            string target = Path.Combine(directory.Path, "target" + suffix.Replace("-", "", StringComparison.Ordinal), "queue.db");
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            await File.WriteAllTextAsync(target + suffix, "existing", Cancellation);

            await Assert.ThrowsAsync<IOException>(() => QueueBackup.RestoreAsync(backup, target, cancellationToken: Cancellation));

            Assert.Equal("existing", await File.ReadAllTextAsync(target + suffix, Cancellation));
            Assert.Single(Directory.GetFiles(Path.GetDirectoryName(target)!));
        }
    }

    [Fact]
    public async Task Restore_RejectsABackupThatDoesNotMatchItsManifest()
    {
        using TemporaryDirectory directory = new();
        string backup = await CreateBackupAsync(directory);
        await using (FileStream stream = new(backup, FileMode.Open, FileAccess.Write))
        {
            stream.Seek(-1, SeekOrigin.End);
            stream.WriteByte(0x5a);
        }
        string target = Path.Combine(directory.Path, "target", "queue.db");

        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.RestoreAsync(backup, target, cancellationToken: Cancellation));

        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.GetDirectoryName(target)!));
    }

    [Fact]
    public async Task Restore_StagesVerifiedBytesBeforeSourceReplacement()
    {
        using TemporaryDirectory directory = new();
        string backup = await CreateBackupAsync(directory);
        string expected = Sha256(backup);
        long bytes = new FileInfo(backup).Length;
        string staged = Path.Combine(directory.Path, "staged.db");
        await QueueBackup.StageBackupAsync(backup, staged, bytes, expected, Cancellation);
        File.Delete(backup);
        await File.WriteAllTextAsync(backup, "replacement", Cancellation);
        Assert.Equal(expected, Sha256(staged));
        string rejected = Path.Combine(directory.Path, "rejected.db");
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.StageBackupAsync(backup, rejected, bytes, expected, Cancellation));
        string oversized = Path.Combine(directory.Path, "oversized.db");
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.StageBackupAsync(staged, oversized, bytes - 1, expected, Cancellation));
        Assert.Equal(0, new FileInfo(oversized).Length);
    }

    [Fact]
    public async Task Backup_RefusesToOverwriteAnExistingBackup()
    {
        using TemporaryDirectory directory = new();
        string backup = await CreateBackupAsync(directory);
        string sha = Sha256(backup);

        await Assert.ThrowsAsync<IOException>(() => QueueBackup.CreateAsync(
            Path.Combine(directory.Path, "live", "queue.db"), backup, null, cancellationToken: Cancellation));

        Assert.Equal(sha, Sha256(backup));
    }

    [Fact]
    public async Task DamagedQueue_IsStillBackedUpButRestoresOnlyWithExplicitConsent()
    {
        using TemporaryDirectory directory = new();
        string live = await CreateQueueAsync(directory, events: 3);
        // Tamper with a ledger entry: the database is readable, the evidence chain is not intact.
        await ExecuteAsync(live, "UPDATE queue_ledger SET chain_hash = 'tampered' WHERE sequence = 2;");
        SqliteConnection.ClearAllPools();
        string backup = Path.Combine(directory.Path, "damaged.bowerbackup");

        QueueBackupManifest manifest = await QueueBackup.CreateAsync(live, backup, null, cancellationToken: Cancellation);

        Assert.True(manifest.Damaged);
        Assert.False(manifest.LedgerIntact);
        Assert.True(manifest.IntegrityOk);
        Assert.Equal(manifest.DatabaseSha256, Sha256(backup));
        Assert.True((await QueueBackup.ReadManifestAsync(backup + QueueBackup.ManifestSuffix, Cancellation)).Damaged);

        string target = Path.Combine(directory.Path, "target", "queue.db");
        InvalidDataException refused = await Assert.ThrowsAsync<InvalidDataException>(() =>
            QueueBackup.RestoreAsync(backup, target, cancellationToken: Cancellation));
        Assert.Contains("--allow-damaged", refused.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(target));

        QueueRestoreResult restored = await QueueBackup.RestoreAsync(backup, target, allowDamaged: true, cancellationToken: Cancellation);
        Assert.True(restored.RestoredDamagedBackup);
        Assert.Equal(3, await ScalarAsync(target, "SELECT COUNT(*) FROM queue_events_v5;"));
    }

    [Fact]
    public async Task CorruptPages_AreStillCopiedAndMarkedDamaged()
    {
        using TemporaryDirectory directory = new();
        string live = await CreateQueueAsync(directory, events: 200, payloadBytes: 3000);
        await ExecuteAsync(live, "PRAGMA wal_checkpoint(TRUNCATE);");
        SqliteConnection.ClearAllPools();
        long pageSize = await ScalarAsync(live, "PRAGMA page_size;");
        long pages = await ScalarAsync(live, "PRAGMA page_count;");
        SqliteConnection.ClearAllPools();
        await using (FileStream stream = new(live, FileMode.Open, FileAccess.Write))
        {
            // Overwrite interior pages (never page 1, which holds the header and schema).
            for (long page = pages / 2; page < pages / 2 + 4; page++)
            {
                stream.Seek(page * pageSize, SeekOrigin.Begin);
                stream.Write(new byte[pageSize]);
            }
        }
        string backup = Path.Combine(directory.Path, "corrupt.bowerbackup");

        QueueBackupManifest manifest = await QueueBackup.CreateAsync(live, backup, null, cancellationToken: Cancellation);

        Assert.True(manifest.Damaged);
        Assert.False(manifest.IntegrityOk);
        Assert.StartsWith("failed", manifest.IntegrityCheck, StringComparison.Ordinal);
        Assert.True(File.Exists(backup));
        Assert.True(File.Exists(backup + QueueBackup.ManifestSuffix));
    }

    [Fact]
    public async Task Backup_WaitsOutABusyQueueWithinItsBound()
    {
        using TemporaryDirectory directory = new();
        string live = await CreateQueueAsync(directory);
        string output = Path.Combine(directory.Path, "busy.bowerbackup");
        SqliteConnection holder = await HoldExclusiveLockAsync(live);
        Task<QueueBackupManifest> backup = Task.Run(() => QueueBackup.CreateAsync(
            live, output, null, busyTimeout: TimeSpan.FromSeconds(20), cancellationToken: Cancellation), Cancellation);
        await Task.Delay(TimeSpan.FromMilliseconds(1500), Cancellation);
        Assert.False(backup.IsCompleted);

        await holder.DisposeAsync();
        QueueBackupManifest manifest = await backup;

        Assert.True(manifest.LedgerIntact);
        Assert.Equal(1, manifest.Counts!.Total);
    }

    [Fact]
    public async Task Backup_GivesUpOnAPersistentLockWithoutLeavingFiles()
    {
        using TemporaryDirectory directory = new();
        string live = await CreateQueueAsync(directory);
        string output = Path.Combine(directory.Path, "out", "busy.bowerbackup");
        await using SqliteConnection holder = await HoldExclusiveLockAsync(live);

        await Assert.ThrowsAsync<TimeoutException>(() => QueueBackup.CreateAsync(
            live, output, null, busyTimeout: TimeSpan.FromSeconds(1), cancellationToken: Cancellation));

        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(output)!));
    }

    [Fact]
    public async Task Backup_IsConsistentWhileAWriterAndCheckpointsRun()
    {
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        string live = Path.Combine(directory.Path, "live", "queue.db");
        SqliteEventStore store = new(live, 64L * 1024 * 1024, clock);
        await store.InitializeAsync(Cancellation);
        using CancellationTokenSource stop = new();
        int written = 0;
        Task writer = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await store.EnqueueAsync(Event(Interlocked.Increment(ref written), clock), CancellationToken.None);
                if (written % 25 == 0)
                {
                    await store.MaintainAsync(CancellationToken.None); // wal_checkpoint(TRUNCATE)
                }
            }
        }, Cancellation);

        List<QueueBackupManifest> manifests = [];
        for (int round = 0; round < 5; round++)
        {
            await Task.Delay(50, Cancellation);
            manifests.Add(await QueueBackup.CreateAsync(
                live, Path.Combine(directory.Path, $"round-{round}.bowerbackup"), null, cancellationToken: Cancellation));
        }
        await stop.CancelAsync();
        await writer;

        foreach (QueueBackupManifest manifest in manifests)
        {
            Assert.False(manifest.Damaged);
            // A point-in-time copy: every accepted row has its ledger entry and nothing more.
            Assert.Equal(manifest.LedgerSequence, manifest.Counts!.Total);
        }
        Assert.True(manifests[^1].Counts!.Total >= manifests[0].Counts!.Total);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NewerSchema_FailsClosedWithoutChangingTheDatabase(bool futureRenamedQueueTable)
    {
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, "queue.db");
        SqliteEventStore store = new(path, 1_048_576);
        await store.InitializeAsync(Cancellation);
        await store.EnqueueAsync(Event(1, new FakeClock(TestEvents.Now)), Cancellation);
        // Simulate a future release: a higher schema version, optionally after it has moved
        // the writable table. An old build must not recreate or migrate legacy tables in it.
        await ExecuteAsync(path, (futureRenamedQueueTable
            ? "DROP VIEW queue_events; ALTER TABLE queue_events_v5 RENAME TO queue_events_v6; "
            : "") + "INSERT INTO schema_history(version, applied_at, hash) VALUES (6, '2027-01-01T00:00:00Z', 'future'); PRAGMA wal_checkpoint(TRUNCATE);");
        SqliteConnection.ClearAllPools();
        string before = Sha256(path);
        long objects = await ScalarAsync(path, "SELECT COUNT(*) FROM sqlite_master;");
        SqliteConnection.ClearAllPools();

        UnsupportedQueueSchemaException failure = await Assert.ThrowsAsync<UnsupportedQueueSchemaException>(
            () => new SqliteEventStore(path, 1_048_576).InitializeAsync(Cancellation));
        await Assert.ThrowsAsync<UnsupportedQueueSchemaException>(() => new EfSourceCursorStore(path).InitializeAsync(Cancellation));
        await Assert.ThrowsAsync<UnsupportedQueueSchemaException>(() => QueueBackup.CreateAsync(
            path, Path.Combine(directory.Path, "backup.db"), null, cancellationToken: Cancellation));

        Assert.Equal(6, failure.Found);
        Assert.Equal(SqliteEventStore.SchemaVersion, failure.Supported);
        Assert.Contains("newer than this Bower build supports", failure.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(directory.Path, "backup.db")));
        Assert.All(Directory.GetFiles(directory.Path), file => Assert.StartsWith("queue.db", Path.GetFileName(file), StringComparison.Ordinal));
        Assert.Equal(objects, await ScalarAsync(path, "SELECT COUNT(*) FROM sqlite_master;"));
        SqliteConnection.ClearAllPools();
        Assert.Equal(before, Sha256(path));
    }

    [Fact]
    public async Task Restore_RefusesAManifestFromANewerSchema()
    {
        using TemporaryDirectory directory = new();
        string backup = await CreateBackupAsync(directory);
        string manifestPath = backup + QueueBackup.ManifestSuffix;
        string manifest = await File.ReadAllTextAsync(manifestPath, Cancellation);
        await File.WriteAllTextAsync(manifestPath, manifest.Replace("\"schemaVersion\": 5", "\"schemaVersion\": 6", StringComparison.Ordinal), Cancellation);
        string target = Path.Combine(directory.Path, "target", "queue.db");

        await Assert.ThrowsAsync<UnsupportedQueueSchemaException>(() => QueueBackup.RestoreAsync(backup, target, cancellationToken: Cancellation));

        Assert.False(File.Exists(target));
    }

    [Fact]
    public async Task ReadManifestAsync_AcceptsBomPrefixedJsonAndRejectsInvalidSchemaOrBlankDatabaseFile()
    {
        using TemporaryDirectory directory = new();
        string backup = await CreateBackupAsync(directory);
        string manifestPath = backup + QueueBackup.ManifestSuffix;
        byte[] raw = File.ReadAllBytes(manifestPath);
        File.WriteAllBytes(manifestPath, [0xEF, 0xBB, 0xBF, .. raw]);

        QueueBackupManifest loaded = await QueueBackup.ReadManifestAsync(manifestPath, Cancellation);
        Assert.Equal(SqliteEventStore.SchemaVersion, loaded.SchemaVersion);

        string badSchema = Path.Combine(directory.Path, "zero-schema.manifest.json");
        File.WriteAllText(badSchema, QueueBackup.ToJson(loaded with { SchemaVersion = 0 }));
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(badSchema, Cancellation));

        string blankDb = Path.Combine(directory.Path, "blank-db.manifest.json");
        File.WriteAllText(blankDb, QueueBackup.ToJson(loaded with { DatabaseFile = "   " }));
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(blankDb, Cancellation));

        QueueBackupManifest[] invalidManifests =
        [
            loaded with { DatabaseFile = "../escape.bowerbackup" },
            loaded with { DatabaseFile = "sub/queue.bowerbackup" },
            loaded with { DatabaseFile = ".." },
            loaded with { DatabaseSha256 = "not-a-sha256-digest" },
            loaded with { DatabaseSha256 = loaded.DatabaseSha256.ToUpperInvariant() },
            loaded with { Counts = loaded.Counts! with { Queued = -1 } },
            loaded with { SourceCursors = -1 },
            loaded with { LedgerSequence = -1 },
            loaded with { SourceCursors = null },
            loaded with { LedgerSequence = null }
        ];
        for (int index = 0; index < invalidManifests.Length; index++)
        {
            string badPath = Path.Combine(directory.Path, $"invalid-{index}.manifest.json");
            File.WriteAllText(badPath, QueueBackup.ToJson(invalidManifests[index]));
            await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(badPath, Cancellation));
        }
    }

    [Fact]
    public void DeleteTemporary_RemovesOrphanedWalShmAndJournalSidecarsWhenMainTempIsAbsent()
    {
        using TemporaryDirectory directory = new();
        string tempPath = Path.Combine(directory.Path, ".queue.bowerbackup.abc.tmp");
        File.WriteAllText(tempPath + "-wal", "wal");
        File.WriteAllText(tempPath + "-shm", "shm");
        File.WriteAllText(tempPath + "-journal", "journal");

        QueueBackup.DeleteTemporary(tempPath);

        Assert.False(File.Exists(tempPath + "-wal"));
        Assert.False(File.Exists(tempPath + "-shm"));
        Assert.False(File.Exists(tempPath + "-journal"));
    }

    [Fact]
    public async Task Backup_CopyTimeoutHonoursCustomTimeProviderWithoutWallClockWait()
    {
        using TemporaryDirectory directory = new();
        string live = await CreateQueueAsync(directory);
        string output = Path.Combine(directory.Path, "out", "busy-clock.bowerbackup");
        await using SqliteConnection holder = await HoldExclusiveLockAsync(live);
        JumpingTimestampClock clock = new(TestEvents.Now, TimeSpan.FromSeconds(10));

        // busyTimeout is 5 seconds, but the custom TimeProvider jumps 10 seconds on the first
        // elapsed check, so CopyAsync times out immediately without sleeping for 5 real seconds.
        await Assert.ThrowsAsync<TimeoutException>(() => QueueBackup.CreateAsync(
            live, output, null, clock, busyTimeout: TimeSpan.FromSeconds(5), cancellationToken: Cancellation));

        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(output)!));
    }

    private sealed class JumpingTimestampClock(DateTimeOffset now, TimeSpan stepPerRead) : TimeProvider
    {
        private long ticks;

        public override DateTimeOffset GetUtcNow() => now;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Add(ref ticks, stepPerRead.Ticks);
    }

    /// <summary>
    /// Holds an EXCLUSIVE write lock. WAL readers are never blocked by writers, so the queue is
    /// switched to a rollback journal first: then every other reader gets SQLITE_BUSY until
    /// this connection ends its transaction, the same error path a busy WAL queue takes.
    /// </summary>
    private static async Task<SqliteConnection> HoldExclusiveLockAsync(string path)
    {
        SqliteConnection.ClearAllPools();
        await ExecuteAsync(path, "PRAGMA journal_mode = DELETE;");
        SqliteConnection holder = new($"Data Source={path};Pooling=False");
        await holder.OpenAsync(Cancellation);
        await using SqliteCommand command = holder.CreateCommand();
        command.CommandText = "BEGIN EXCLUSIVE;";
        await command.ExecuteNonQueryAsync(Cancellation);
        return holder;
    }

    private static async Task<string> CreateQueueAsync(TemporaryDirectory directory, int events = 1, int payloadBytes = 0)
    {
        FakeClock clock = new(TestEvents.Now);
        string live = Path.Combine(directory.Path, "live", "queue.db");
        SqliteEventStore store = new(live, 16L * 1024 * 1024, clock);
        await store.InitializeAsync(Cancellation);
        for (int index = 1; index <= events; index++)
        {
            string padding = new('x', payloadBytes);
            await store.EnqueueAsync(new QueuedEvent($"event-{index}", $"sha256:{index}",
                $$"""{"eventId":"event-{{index}}","pad":"{{padding}}"}""", clock.UtcNow), Cancellation);
        }
        return live;
    }

    private static async Task<string> CreateBackupAsync(TemporaryDirectory directory)
    {
        string live = await CreateQueueAsync(directory);
        string backup = Path.Combine(directory.Path, "queue.bowerbackup");
        await QueueBackup.CreateAsync(live, backup, null, new FakeClock(TestEvents.Now), cancellationToken: Cancellation);
        return backup;
    }

    private static QueuedEvent Event(int index, FakeClock clock) =>
        new($"event-{index}", $"sha256:{index}", $$"""{"eventId":"event-{{index}}"}""", clock.UtcNow);

    private static string Sha256(string path)
    {
        using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    private static async Task ExecuteAsync(string path, string sql)
    {
        await using SqliteConnection connection = new($"Data Source={path};Pooling=False");
        await connection.OpenAsync(Cancellation);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(Cancellation);
    }

    private static async Task<long> ScalarAsync(string path, string sql)
    {
        await using SqliteConnection connection = new($"Data Source={path};Mode=ReadOnly;Pooling=False");
        await connection.OpenAsync(Cancellation);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        return Convert.ToInt64(await command.ExecuteScalarAsync(Cancellation), System.Globalization.CultureInfo.InvariantCulture);
    }
}
