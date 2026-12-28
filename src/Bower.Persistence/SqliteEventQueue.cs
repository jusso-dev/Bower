using System.Data;
using System.Globalization;
using Bower.Abstractions;
using Microsoft.Data.Sqlite;

namespace Bower.Persistence;

public sealed partial class SqliteEventStore : IDurableEventStore
{
    private const string TimestampFormat = "O";
    private const int MaximumEventIdLength = 128;
    private readonly string databasePath;
    private readonly string connectionString;
    private readonly long maximumBytes;
    public long MaximumStorageBytes { get; }

    /// <summary>
    /// Physical headroom a write must leave below <see cref="MaximumStorageBytes"/> before
    /// it starts: one full WAL transaction plus database growth during checkpoint.
    /// </summary>
    public long StorageReserveBytes => MaximumStorageBytes / 2 + MaximumStorageBytes / 128 + 65_536;

    /// <summary>
    /// Share of the intake page ceiling (<see cref="MaximumStorageBytes"/> / 4) that new
    /// events cannot use.
    /// </summary>
    public const int SettlementReservePercent = 15;

    /// <summary>
    /// The database may grow to this multiple (in quarters) of the intake page ceiling, for
    /// settlement only. Leasing, acknowledging, retrying and dead-lettering enlarge rows, and
    /// pages packed by appends split when their rows grow, so settling a full backlog can
    /// nearly double the table. Without this room a backlog that filled the ceiling could
    /// never be acknowledged and the queue could not drain. 1.75 times the intake ceiling
    /// stays below the pre-write reserve check.
    /// </summary>
    private const long SettlementCeilingQuarters = 7;

    private const long SettlementReserveMinimumBytes = 2 * 1_048_576;

    private static readonly TimeSpan WalTruncateInterval = TimeSpan.FromSeconds(10);
    private long nextWalTruncateTicks;
    private long refusedIntakePages;
    private int refusedPayloadBytes;
    private readonly TimeProvider clock;
    private readonly StorageGuard? storage;

    internal bool SharesDatabase(EfSourceCursorStore cursors) => string.Equals(
        databasePath, cursors.DatabasePath,
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    public SqliteEventStore(string databasePath, long maximumBytes, TimeProvider? clock = null)
        : this(databasePath, maximumBytes, clock, null)
    {
    }

    /// <param name="storage">
    /// Free-space watermarks for the queue volume. New events are refused below the critical
    /// watermark; acknowledgement, retries, retention and maintenance are never refused by it.
    /// </param>
    public SqliteEventStore(string databasePath, long maximumBytes, TimeProvider? clock, StorageGuard? storage)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        if (HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(databasePath))
        {
            throw new ArgumentException("Database path must not contain control or unpaired surrogate characters.", nameof(databasePath));
        }

        if (maximumBytes < 1_048_576)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maximumBytes),
                "Queue maximum must be at least 1 MiB.");
        }

        string fullPath = Path.GetFullPath(databasePath);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        SqliteConnectionStringBuilder builder = new()
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            // Private cache: shared-cache mode is discouraged with WAL and serialises readers.
            Cache = SqliteCacheMode.Private,
            Pooling = true
        };
        connectionString = builder.ToString();
        this.databasePath = fullPath;
        this.maximumBytes = maximumBytes;
        MaximumStorageBytes = checked(maximumBytes * 4 + 16_777_216);
        this.clock = clock ?? TimeProvider.System;
        this.storage = storage;
    }

    /// <summary>Queue schema version this build reads and writes.</summary>
    public const int SchemaVersion = 5;

    /// <summary>The configured logical cap on undelivered payload bytes.</summary>
    public long MaximumUndeliveredBytes => maximumBytes;

    public StorageGuard? Storage => storage;

    /// <summary>
    /// Undelivered bytes past <see cref="MaximumUndeliveredBytes"/> that only the collector's
    /// own health records (<see cref="QueuedEvent.UsesStorageReserve"/>) may use: a sixteenth
    /// of the cap, at most 1 MiB (about 300 records).
    /// </summary>
    public long HealthRecordReserveBytes => Math.Min(maximumBytes / 16, 1_048_576);

    /// <summary>
    /// Pages the largest new event refused by the page limit needed since retention last
    /// took it (0 when none). A large event can be refused well below the pressure trigger;
    /// retention reclaims acknowledged rows for it instead of leaving it refused forever.
    /// </summary>
    public long RefusedIntakePages => Interlocked.Read(ref refusedIntakePages);

    /// <summary>Returns and clears <see cref="RefusedIntakePages"/>.</summary>
    public long TakeRefusedIntakePages() => Interlocked.Exchange(ref refusedIntakePages, 0);

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand check = connection.CreateCommand();
        // Before any DDL: an older build must never create, migrate or repair tables in a
        // database a newer build has already moved to a schema it does not understand.
        await RefuseNewerSchemaAsync(check, cancellationToken);
        check.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='queue_events_v5';";
        if (Convert.ToInt64(await check.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) == 0)
        {
            check.CommandText = "SELECT COUNT(*) FROM sqlite_master;";
            if (Convert.ToInt64(await check.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) == 0)
            {
                await InitializeFreshV5Async(connection, cancellationToken);
            }
            else
            {
                await InitializeLegacyAsync(cancellationToken);
                await using SqliteTransaction migration = await BeginWriteAsync(connection, true, cancellationToken);
                await QueueMigration.UpgradeAsync(connection, migration, cancellationToken);
                await migration.CommitAsync(cancellationToken);
            }
        }
        check.CommandText = "SELECT MAX(version) FROM schema_history;";
        if (Convert.ToInt64(await check.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) != SchemaVersion)
        {
            throw new InvalidOperationException("Unsupported queue schema version.");
        }
        await using SqliteTransaction repair = await BeginWriteAsync(connection, true, cancellationToken);
        check.Transaction = repair;
        check.CommandText = """
            CREATE INDEX IF NOT EXISTS ix_queue_events_state_bytes ON queue_events_v5(state, payload_bytes, received_at);
            CREATE INDEX IF NOT EXISTS ix_queue_events_uploading_lease ON queue_events_v5(state, lease_until, received_at) WHERE state = 1;
            CREATE INDEX IF NOT EXISTS ix_queue_events_outage ON queue_events_v5(state, next_attempt_at) WHERE state = 2 AND last_failure_code GLOB 'destination-*';
            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v4-capacity-index');
            """ + AuxiliarySchema + DeadLetterPurgeSchema + "\n" + ConfigReloadSchema + "\n" + CapacitySchema;
        await check.ExecuteNonQueryAsync(cancellationToken);
        await repair.CommitAsync(cancellationToken);
        ApplyRestrictivePermissions();
    }

    /// <summary>Read-only check: throws when schema_history records a version above <see cref="SchemaVersion"/>.</summary>
    internal static async Task RefuseNewerSchemaAsync(SqliteCommand command, CancellationToken cancellationToken)
    {
        command.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_history';";
        if (Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) == 0)
        {
            return;
        }
        command.CommandText = "SELECT COALESCE(MAX(version), 0) FROM schema_history;";
        long version = Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
        if (version > SchemaVersion)
        {
            throw new UnsupportedQueueSchemaException(version, SchemaVersion);
        }
    }

    private async Task InitializeFreshV5Async(SqliteConnection connection, CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        // New databases let retention return freed pages to the file system (incremental
        // vacuum). The mode can only be chosen before the first table exists.
        command.CommandText = "PRAGMA auto_vacuum = INCREMENTAL;";
        await command.ExecuteNonQueryAsync(cancellationToken);
        command.CommandText = "PRAGMA journal_mode = WAL;";
        await command.ExecuteNonQueryAsync(cancellationToken);

        await using SqliteTransaction transaction = await BeginWriteAsync(connection, true, cancellationToken);
        command.Transaction = transaction;
        command.CommandText =
            """
            CREATE TABLE IF NOT EXISTS queue_events_v5 (
                event_id TEXT PRIMARY KEY NOT NULL,
                fingerprint TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL,
                received_at TEXT NOT NULL,
                state INTEGER NOT NULL,
                delivery_attempts INTEGER NOT NULL DEFAULT 0,
                lease_until TEXT NULL,
                next_attempt_at TEXT NULL,
                last_failure_code TEXT NULL,
                acknowledgement TEXT NULL,
                delivered_at TEXT NULL,
                enqueue_sequence INTEGER NOT NULL DEFAULT 0,
                lease_generation INTEGER NOT NULL DEFAULT 0,
                CHECK (length(event_id) BETWEEN 1 AND 128),
                CHECK (payload_bytes > 0)
            );

            CREATE INDEX IF NOT EXISTS ix_queue_events_delivery
                ON queue_events_v5(state, next_attempt_at, received_at);

            CREATE INDEX IF NOT EXISTS ix_queue_events_delivered_at
                ON queue_events_v5(state, delivered_at);

            CREATE INDEX IF NOT EXISTS ix_queue_events_state_bytes
                ON queue_events_v5(state, payload_bytes, received_at);

            CREATE INDEX IF NOT EXISTS ix_queue_events_uploading_lease
                ON queue_events_v5(state, lease_until, received_at) WHERE state = 1;

            CREATE INDEX IF NOT EXISTS ix_queue_events_outage
                ON queue_events_v5(state, next_attempt_at) WHERE state = 2 AND last_failure_code GLOB 'destination-*';

            CREATE UNIQUE INDEX IF NOT EXISTS ix_queue_events_incarnation
                ON queue_events_v5(enqueue_sequence);

            CREATE VIEW IF NOT EXISTS queue_events AS SELECT event_id, fingerprint, payload, payload_bytes,
                received_at, state, delivery_attempts, lease_until, next_attempt_at,
                last_failure_code, acknowledgement, delivered_at FROM queue_events_v5;

            CREATE TABLE IF NOT EXISTS schema_history (
                version INTEGER PRIMARY KEY NOT NULL,
                applied_at TEXT NOT NULL,
                hash TEXT NOT NULL
            );

            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v1');

            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v2-retention');
            """ + QueueLedger.Schema +
            """

            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v4-capacity-index');

            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (5, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v5-fencing-segments');
            """;
        await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    private async Task InitializeLegacyAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        // New databases let retention return freed pages to the file system (incremental
        // vacuum). The mode can only be chosen before the first table exists; existing
        // queues keep reusing freed pages inside the file.
        command.CommandText = "SELECT COUNT(*) FROM sqlite_master;";
        if (Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) == 0)
        {
            command.CommandText = "PRAGMA auto_vacuum = INCREMENTAL;";
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        command.CommandText = "PRAGMA journal_mode = WAL;";
        await command.ExecuteNonQueryAsync(cancellationToken);
        await using SqliteTransaction transaction = await BeginWriteAsync(connection, true, cancellationToken);
        command.Transaction = transaction;
        command.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='queue_events_v5';";
        if (Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) != 0)
        {
            return;
        }
        command.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE name = 'queue_ledger';";
        bool needsBackfill = Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) == 0;
        command.CommandText =
            """
            CREATE TABLE IF NOT EXISTS queue_events (
                event_id TEXT PRIMARY KEY NOT NULL,
                fingerprint TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL,
                payload_bytes INTEGER NOT NULL,
                received_at TEXT NOT NULL,
                state INTEGER NOT NULL,
                delivery_attempts INTEGER NOT NULL DEFAULT 0,
                lease_until TEXT NULL,
                next_attempt_at TEXT NULL,
                last_failure_code TEXT NULL,
                acknowledgement TEXT NULL,
                delivered_at TEXT NULL,
                CHECK (length(event_id) BETWEEN 1 AND 128),
                CHECK (payload_bytes > 0)
            );

            CREATE INDEX IF NOT EXISTS ix_queue_events_delivery
                ON queue_events(state, next_attempt_at, received_at);

            CREATE INDEX IF NOT EXISTS ix_queue_events_delivered_at
                ON queue_events(state, delivered_at);

            -- Covering index for queue snapshots and compatibility with older writers.
            -- payload_bytes and received_at sit after the payload column, so without it
            -- both queries read every stored payload (including overflow pages).
            CREATE INDEX IF NOT EXISTS ix_queue_events_state_bytes
                ON queue_events(state, payload_bytes, received_at);

            CREATE TABLE IF NOT EXISTS schema_history (
                version INTEGER PRIMARY KEY NOT NULL,
                applied_at TEXT NOT NULL,
                hash TEXT NOT NULL
            );

            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v1');

            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v2-retention');
            """ + QueueLedger.Schema +
            """

            INSERT OR IGNORE INTO schema_history(version, applied_at, hash)
            VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'bower-queue-v4-capacity-index');
            """;
        await command.ExecuteNonQueryAsync(cancellationToken);
        if (needsBackfill)
        {
            await QueueLedger.BackfillAsync(connection, transaction, cancellationToken);
        }
        await transaction.CommitAsync(cancellationToken);
        ApplyRestrictivePermissions();
    }

    public async Task<EnqueueResult> EnqueueAsync(QueuedEvent candidate, CancellationToken cancellationToken = default)
    {
        if (QueueEnqueueBatch.Current(this) is { } batch)
        {
            return await batch.EnqueueAsync(candidate, cancellationToken);
        }

        try
        {
            return await EnqueueCoreAsync(candidate, cancellationToken);
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == SqliteFull)
        {
            // The page ceiling and a full volume both surface as SQLITE_FULL. Nothing was
            // committed: SQLite rolled the statement or transaction back.
            throw new QueueCapacityExceededException(
                MaximumStorageBytes, MaximumStorageBytes, 0, VolumeCritical() ? QueueCapacityReasons.StorageFull : QueueCapacityReasons.Queue);
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == SqliteIoError && VolumeCritical())
        {
            // Out of space while writing the WAL, syncing or growing shared memory. Report it
            // as backpressure so sources keep the event (and the connection) and retry.
            throw new QueueCapacityExceededException(MaximumStorageBytes, MaximumStorageBytes, 0, QueueCapacityReasons.StorageFull);
        }
    }

    private const int SqliteIoError = 10;
    private const int SqliteFull = 13;

    // A fresh measurement: the error may be the first sign that the volume filled.
    private bool VolumeCritical() => storage?.Evaluate(force: true).State == StorageState.Critical;

    private async Task<EnqueueResult> EnqueueCoreAsync(
        QueuedEvent candidate,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        // Reject what the table's NOT NULL and CHECK constraints would refuse, so invalid
        // input is an error and never mistaken for a duplicate.
        ValidateCandidate(candidate);

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        // BEGIN IMMEDIATE takes the write lock before the duplicate and capacity checks so
        // concurrent enqueues cannot both pass them and insert or overshoot the limit.
        await using SqliteTransaction transaction =
            await BeginWriteAsync(connection, false, cancellationToken);
        EnqueueResult result = await EnqueueInTransactionAsync(connection, transaction, candidate, cancellationToken);
        if (result.Enqueued || result.Suppressed)
        {
            await transaction.CommitAsync(cancellationToken);
        }

        return result;
    }

    /// <summary>Test seam: an exception to raise in place of the next batch commit (for example SQLITE_FULL).</summary>
    internal Func<Exception?>? BatchCommitFaultForTesting { get; set; }

    /// <summary>
    /// Opens a group commit for one source read: every <see cref="EnqueueAsync"/> from the
    /// flow that calls <see cref="QueueEnqueueBatch.Join"/> runs in this one write transaction
    /// (a savepoint each) and becomes durable together at <see cref="QueueEnqueueBatch.CommitAsync"/>;
    /// disposing without committing rolls all of it back. Holds the write lock until then, so
    /// callers keep batches short (one read of a bounded batch).
    /// </summary>
    public async Task<QueueEnqueueBatch> BeginEnqueueBatchAsync(CancellationToken cancellationToken = default)
    {
        SqliteConnection connection = await OpenAsync(cancellationToken);
        try
        {
            SqliteTransaction transaction = await BeginWriteAsync(connection, false, cancellationToken);
            return new QueueEnqueueBatch(this, connection, transaction);
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    /// <summary>Duplicate, suppression and capacity checks, insert and ledger append; the caller commits.</summary>
    internal async Task<EnqueueResult> EnqueueInTransactionAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        QueuedEvent candidate,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ValidateCandidate(candidate);

        // Idempotency wins over backpressure: a re-sent event is a duplicate even when the
        // queue is full.
        if (await ExistsAsync(connection, transaction, candidate, cancellationToken))
        {
            return new EnqueueResult(false, true, candidate.EventId);
        }

        // Suppression is decided under the same write lock, after the duplicate check so a
        // retried event never consumes allowance, and committed with the count it changed.
        if (candidate.Suppression is { } suppression)
        {
            // A suppressed event commits a counter change, so it needs the same physical
            // budget as an insert; refusing here leaves the counters untouched.
            CheckStorage();
            storage?.ThrowIfCritical();
            if (!await AdmitAsync(connection, transaction, suppression, candidate.ReceivedAt, cancellationToken))
            {
                return new EnqueueResult(false, false, candidate.EventId, Suppressed: true);
            }
        }

        await InsertAsync(connection, transaction, candidate, cancellationToken);
        return new EnqueueResult(true, false, candidate.EventId);
    }

    /// <summary>SQLITE_FULL, or an I/O error with the volume critically low, as the capacity refusal sources retry.</summary>
    internal QueueCapacityExceededException? AsCapacityRefusal(SqliteException exception) => exception.SqliteErrorCode switch
    {
        SqliteFull => new QueueCapacityExceededException(
            MaximumStorageBytes, MaximumStorageBytes, 0, VolumeCritical() ? QueueCapacityReasons.StorageFull : QueueCapacityReasons.Queue),
        SqliteIoError when VolumeCritical() => new QueueCapacityExceededException(
            MaximumStorageBytes, MaximumStorageBytes, 0, QueueCapacityReasons.StorageFull),
        _ => null
    };

    /// <summary>
    /// Capacity check, insert and ledger append for a candidate already proven new under
    /// the caller's write transaction.
    /// </summary>
    private async Task InsertAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        QueuedEvent candidate,
        CancellationToken cancellationToken)
    {
        int payloadBytes = System.Text.Encoding.UTF8.GetByteCount(candidate.Payload);
        CheckStorage();
        // After the duplicate check, so an exact replay is still answered as a duplicate.
        if (!candidate.UsesStorageReserve)
        {
            storage?.ThrowIfCritical();
        }

        await CheckIntakePagesAsync(connection, transaction, payloadBytes, candidate.UsesStorageReserve, cancellationToken);
        long currentBytes = await GetUndeliveredBytesAsync(connection, transaction, cancellationToken);
        // Health records may also use a small reserve past the cap, so a backlog of large
        // events at the cap cannot silence them; the total stays bounded by the reserve.
        long allowedBytes = candidate.UsesStorageReserve ? maximumBytes + HealthRecordReserveBytes : maximumBytes;
        if (payloadBytes > allowedBytes - currentBytes)
        {
            if (!candidate.UsesStorageReserve && payloadBytes <= maximumBytes) RecordRefusedPayloadBytes(payloadBytes);
            throw new QueueCapacityExceededException(allowedBytes, currentBytes, payloadBytes);
        }

        // Compute next ledger sequence before INSERT so enqueue_sequence is written once,
        // avoiding a redundant UPDATE and second index mutation on ix_queue_events_incarnation.
        (long headSequence, string previousHash) = await QueueLedger.HeadAsync(connection, transaction, cancellationToken);
        long nextSequence = headSequence + 1;
        string receivedAt = candidate.ReceivedAt.ToUniversalTime().ToString(TimestampFormat, CultureInfo.InvariantCulture);

        // Plain INSERT: duplicates were ruled out under the write lock, so any constraint
        // failure is an error instead of being silently ignored.
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            INSERT INTO queue_events_v5 (
                event_id, fingerprint, payload, payload_bytes, received_at, state,
                delivery_attempts, enqueue_sequence)
            VALUES (
                $event_id, $fingerprint, $payload, $payload_bytes, $received_at,
                $state, $delivery_attempts, $enqueue_sequence);
            """;
        command.Parameters.AddWithValue("$event_id", candidate.EventId);
        command.Parameters.AddWithValue("$fingerprint", candidate.Fingerprint);
        command.Parameters.AddWithValue("$payload", candidate.Payload);
        command.Parameters.AddWithValue("$payload_bytes", payloadBytes);
        command.Parameters.AddWithValue("$received_at", receivedAt);
        command.Parameters.AddWithValue("$state", (int)QueueState.Queued);
        command.Parameters.AddWithValue("$delivery_attempts", candidate.DeliveryAttempts);
        command.Parameters.AddWithValue("$enqueue_sequence", nextSequence);

        await command.ExecuteNonQueryAsync(cancellationToken);
        await QueueLedger.AppendPreparedAsync(
            connection,
            transaction,
            nextSequence,
            previousHash,
            candidate.EventId,
            candidate.Payload,
            receivedAt,
            cancellationToken);
    }

    /// <summary>
    /// Mirrors the table constraints: event id 1 to 128 characters (SQLite <c>length()</c>
    /// counts Unicode characters and stops at NUL), non-empty fingerprint and payload.
    /// Blank ids and fingerprints are also rejected: a blank id could never be settled.
    /// </summary>
    private static void ValidateCandidate(QueuedEvent candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate.EventId))
        {
            throw new ArgumentException("Event identifier cannot be empty or whitespace.", nameof(candidate));
        }

        if (candidate.EventId.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("Event identifier cannot contain NUL characters.", nameof(candidate));
        }

        if (candidate.EventId.Length > MaximumEventIdLength
            && candidate.EventId.EnumerateRunes().Count() > MaximumEventIdLength)
        {
            throw new ArgumentException("Event identifier cannot exceed 128 characters.", nameof(candidate));
        }

        if (string.IsNullOrWhiteSpace(candidate.Fingerprint))
        {
            throw new ArgumentException("Event fingerprint cannot be empty or whitespace.", nameof(candidate));
        }

        if (string.IsNullOrEmpty(candidate.Payload))
        {
            throw new ArgumentException("Event payload cannot be empty.", nameof(candidate));
        }
    }

    private static async Task<bool> ExistsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        QueuedEvent candidate,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            SELECT payload, fingerprint FROM queue_events_v5 WHERE event_id = $event_id OR fingerprint = $fingerprint;
            """;
        command.Parameters.AddWithValue("$event_id", candidate.EventId);
        command.Parameters.AddWithValue("$fingerprint", candidate.Fingerprint);
        bool found = false;
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            found = true;
            if (!string.Equals(reader.GetString(1), candidate.Fingerprint, StringComparison.Ordinal)
                || !ReplayContent.Equivalent(reader.GetString(0), candidate.Payload))
            {
                throw new EventIdentityConflictException(candidate.EventId);
            }
        }
        return found;
    }

    public async Task<IReadOnlyList<QueuedEvent>> LeaseAsync(
        int maximumCount,
        TimeSpan leaseDuration,
        CancellationToken cancellationToken = default)
    {
        if (maximumCount is < 1 or > 10_000)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumCount));
        }

        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(leaseDuration, TimeSpan.Zero);

        DateTimeOffset now = clock.GetUtcNow();
        string nowValue = now.ToString(TimestampFormat, CultureInfo.InvariantCulture);
        string leaseValue = now.Add(leaseDuration).ToString(TimestampFormat, CultureInfo.InvariantCulture);

        await using SqliteConnection connection = await OpenAsync(cancellationToken);

        // Read-only probe before taking BEGIN IMMEDIATE so idle polls and destination
        // outages never hold the exclusive write lock or stall WAL checkpoints.
        await using (SqliteCommand probe = connection.CreateCommand())
        {
            probe.CommandText =
                """
                SELECT
                    EXISTS (
                        SELECT 1 FROM queue_events_v5
                        WHERE state = 2 AND last_failure_code GLOB 'destination-*' AND next_attempt_at > $now
                        LIMIT 1),
                    (EXISTS (SELECT 1 FROM queue_events_v5 WHERE state = 0 AND next_attempt_at IS NULL LIMIT 1)
                        OR EXISTS (SELECT 1 FROM queue_events_v5 WHERE state = 2 AND (next_attempt_at IS NULL OR next_attempt_at <= $now) LIMIT 1)
                        OR EXISTS (SELECT 1 FROM queue_events_v5 WHERE state = 1 AND lease_until <= $now LIMIT 1));
                """;
            probe.Parameters.AddWithValue("$now", nowValue);
            await using SqliteDataReader probeReader = await probe.ExecuteReaderAsync(cancellationToken);
            if (await probeReader.ReadAsync(cancellationToken)
                && (probeReader.GetInt64(0) != 0 || probeReader.GetInt64(1) == 0))
            {
                return [];
            }
        }

        await using SqliteTransaction transaction =
            await BeginWriteAsync(connection, true, cancellationToken);

        await using (SqliteCommand outageCheck = connection.CreateCommand())
        {
            outageCheck.Transaction = transaction;
            outageCheck.CommandText =
                """
                SELECT 1 FROM queue_events_v5
                WHERE state = 2 AND last_failure_code GLOB 'destination-*' AND next_attempt_at > $now
                LIMIT 1;
                """;
            outageCheck.Parameters.AddWithValue("$now", nowValue);
            if (await outageCheck.ExecuteScalarAsync(cancellationToken) is not null)
            {
                await transaction.CommitAsync(cancellationToken);
                return [];
            }
        }

        // Literal state constants let SQLite match ix_queue_events_delivery (state = 0 AND
        // next_attempt_at IS NULL is an exact prefix in received_at order) and the partial
        // indexes (ix_queue_events_uploading_lease, ix_queue_events_outage) without sorting
        // the full backlog.
        await using SqliteCommand select = connection.CreateCommand();
        select.Transaction = transaction;
        select.CommandText =
            """
            SELECT event_id, fingerprint, payload, received_at, state, delivery_attempts, lease_token
            FROM (
                SELECT * FROM (
                    SELECT event_id, fingerprint, payload, received_at, state, delivery_attempts,
                        CAST(enqueue_sequence AS TEXT) || ':' || CAST(lease_generation + 1 AS TEXT) AS lease_token
                    FROM queue_events_v5
                    WHERE state = 0 AND next_attempt_at IS NULL
                    ORDER BY received_at ASC
                    LIMIT $maximum_count
                )
                UNION ALL
                SELECT * FROM (
                    SELECT event_id, fingerprint, payload, received_at, state, delivery_attempts,
                        CAST(enqueue_sequence AS TEXT) || ':' || CAST(lease_generation + 1 AS TEXT) AS lease_token
                    FROM queue_events_v5
                    WHERE state = 2 AND next_attempt_at IS NULL
                    ORDER BY received_at ASC
                    LIMIT $maximum_count
                )
                UNION ALL
                SELECT * FROM (
                    SELECT event_id, fingerprint, payload, received_at, state, delivery_attempts,
                        CAST(enqueue_sequence AS TEXT) || ':' || CAST(lease_generation + 1 AS TEXT) AS lease_token
                    FROM queue_events_v5
                    WHERE state = 2 AND next_attempt_at <= $now
                    ORDER BY received_at ASC
                    LIMIT $maximum_count
                )
                UNION ALL
                SELECT * FROM (
                    SELECT event_id, fingerprint, payload, received_at, state, delivery_attempts,
                        CAST(enqueue_sequence AS TEXT) || ':' || CAST(lease_generation + 1 AS TEXT) AS lease_token
                    FROM queue_events_v5
                    WHERE state = 1 AND lease_until <= $now
                    ORDER BY received_at ASC
                    LIMIT $maximum_count
                )
            )
            ORDER BY received_at ASC
            LIMIT $maximum_count;
            """;
        select.Parameters.AddWithValue("$now", nowValue);
        select.Parameters.AddWithValue("$maximum_count", maximumCount);

        List<QueuedEvent> selected = [];
        await using (SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken))
        {
            while (await reader.ReadAsync(cancellationToken))
            {
                selected.Add(new QueuedEvent(
                    reader.GetString(0),
                    reader.GetString(1),
                    reader.GetString(2),
                    DateTimeOffset.Parse(
                        reader.GetString(3),
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.RoundtripKind),
                    (QueueState)reader.GetInt32(4),
                    reader.GetInt32(5), reader.GetString(6)));
            }
        }

        // One prepared statement for the whole batch instead of one per leased row.
        await using SqliteCommand update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText =
            """
            UPDATE queue_events_v5
            SET state = $uploading,
                lease_until = $lease_until,
                delivery_attempts = delivery_attempts + 1,
                lease_generation = lease_generation + 1
            WHERE event_id = $event_id;
            """;
        update.Parameters.AddWithValue("$uploading", (int)QueueState.Uploading);
        update.Parameters.AddWithValue("$lease_until", leaseValue);
        SqliteParameter leasedEventId = update.Parameters.Add("$event_id", SqliteType.Text);
        foreach (QueuedEvent item in selected)
        {
            leasedEventId.Value = item.EventId;
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
        return selected
            .Select(item => item with
            {
                State = QueueState.Uploading,
                DeliveryAttempts = item.DeliveryAttempts + 1
            })
            .ToArray();
    }

    public async Task MarkDeliveredAsync(
        string eventId,
        string acknowledgement,
        string? leaseToken,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(acknowledgement);

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = await BeginWriteAsync(connection, true, cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            UPDATE queue_events_v5
            SET state = $delivered,
                acknowledgement = $acknowledgement,
                delivered_at = $delivered_at,
                lease_until = NULL,
                next_attempt_at = NULL,
                last_failure_code = NULL
            WHERE event_id = $event_id AND state = $uploading
              AND CAST(enqueue_sequence AS TEXT) || ':' || CAST(lease_generation AS TEXT) = $lease_token;
            """;
        command.Parameters.AddWithValue("$delivered", (int)QueueState.Delivered);
        command.Parameters.AddWithValue("$uploading", (int)QueueState.Uploading);
        command.Parameters.AddWithValue("$acknowledgement", acknowledgement);
        command.Parameters.AddWithValue(
            "$delivered_at",
            clock.GetUtcNow().ToString(TimestampFormat, CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$event_id", eventId);
        command.Parameters.AddWithValue("$lease_token", (object?)leaseToken ?? DBNull.Value);

        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            throw new InvalidQueueTransitionException(eventId, "uploading", "delivered");
        }
        await transaction.CommitAsync(cancellationToken);
    }

    public Task<IReadOnlyList<string>> MarkDeliveredBatchAsync(
        IReadOnlyList<string> eventIds,
        string acknowledgement,
        IReadOnlyDictionary<string, string>? leaseTokens,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(eventIds);
        ArgumentException.ThrowIfNullOrWhiteSpace(acknowledgement);
        return MarkDeliveredBatchAsync(
            [.. eventIds.Select(eventId => new DeliverySettlement(eventId, acknowledgement))], leaseTokens, cancellationToken);
    }

    public async Task<IReadOnlyList<string>> MarkDeliveredBatchAsync(
        IReadOnlyList<DeliverySettlement> deliveries,
        IReadOnlyDictionary<string, string>? leaseTokens,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(deliveries);
        foreach (DeliverySettlement delivery in deliveries)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(delivery.EventId);
            ArgumentException.ThrowIfNullOrWhiteSpace(delivery.Acknowledgement);
        }

        if (deliveries.Count == 0)
        {
            return [];
        }

        // One transaction (one WAL commit and sync) for the whole batch instead of one per
        // event. Same guarded transition as MarkDeliveredAsync: only uploading rows change.
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction =
            await BeginWriteAsync(connection, true, cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            UPDATE queue_events_v5
            SET state = $delivered,
                acknowledgement = $acknowledgement,
                delivered_at = $delivered_at,
                lease_until = NULL,
                next_attempt_at = NULL,
                last_failure_code = NULL
            WHERE event_id = $event_id AND state = $uploading
              AND enqueue_sequence = $enqueue_sequence AND lease_generation = $lease_generation;
            """;
        command.Parameters.AddWithValue("$delivered", (int)QueueState.Delivered);
        command.Parameters.AddWithValue("$uploading", (int)QueueState.Uploading);
        SqliteParameter deliveredAcknowledgement = command.Parameters.Add("$acknowledgement", SqliteType.Text);
        command.Parameters.AddWithValue(
            "$delivered_at",
            clock.GetUtcNow().ToString(TimestampFormat, CultureInfo.InvariantCulture));
        SqliteParameter deliveredEventId = command.Parameters.Add("$event_id", SqliteType.Text);

        SqliteParameter sequenceParam = command.Parameters.Add("$enqueue_sequence", SqliteType.Integer);
        SqliteParameter generationParam = command.Parameters.Add("$lease_generation", SqliteType.Integer);
        List<string> notLeased = [];
        foreach ((string eventId, string acknowledgement) in deliveries)
        {
            if (leaseTokens is null
                || !leaseTokens.TryGetValue(eventId, out string? claim)
                || !TryParseLeaseToken(claim, out long seq, out int gen))
            {
                notLeased.Add(eventId);
                continue;
            }

            deliveredEventId.Value = eventId;
            deliveredAcknowledgement.Value = acknowledgement;
            sequenceParam.Value = seq;
            generationParam.Value = gen;
            if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                notLeased.Add(eventId);
            }
        }

        await transaction.CommitAsync(cancellationToken);
        return notLeased;
    }

    public async Task MarkRetryingAsync(
        string eventId,
        string failureCode,
        DateTimeOffset retryAfter,
        string? leaseToken,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(failureCode);

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = await BeginWriteAsync(connection, true, cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            UPDATE queue_events_v5
            SET state = $retrying,
                next_attempt_at = $next_attempt_at,
                last_failure_code = $failure_code,
                lease_until = NULL
            WHERE event_id = $event_id AND state = $uploading
              AND CAST(enqueue_sequence AS TEXT) || ':' || CAST(lease_generation AS TEXT) = $lease_token;
            """;
        command.Parameters.AddWithValue("$retrying", (int)QueueState.Retrying);
        command.Parameters.AddWithValue("$uploading", (int)QueueState.Uploading);
        command.Parameters.AddWithValue(
            "$next_attempt_at",
            retryAfter.ToUniversalTime().ToString(TimestampFormat, CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$failure_code", failureCode);
        command.Parameters.AddWithValue("$event_id", eventId);
        command.Parameters.AddWithValue("$lease_token", (object?)leaseToken ?? DBNull.Value);

        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            throw new InvalidQueueTransitionException(eventId, "uploading", "retrying");
        }
        await transaction.CommitAsync(cancellationToken);
    }

    public async Task MarkDeadLetteredAsync(
        string eventId,
        string failureCode,
        string? leaseToken,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(failureCode);

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = await BeginWriteAsync(connection, true, cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText =
            """
            UPDATE queue_events_v5
            SET state = $dead_lettered,
                last_failure_code = $failure_code,
                lease_until = NULL,
                next_attempt_at = NULL
            WHERE event_id = $event_id AND state = $uploading
              AND CAST(enqueue_sequence AS TEXT) || ':' || CAST(lease_generation AS TEXT) = $lease_token;
            """;
        command.Parameters.AddWithValue("$dead_lettered", (int)QueueState.DeadLettered);
        command.Parameters.AddWithValue("$uploading", (int)QueueState.Uploading);
        command.Parameters.AddWithValue("$failure_code", failureCode);
        command.Parameters.AddWithValue("$event_id", eventId);
        command.Parameters.AddWithValue("$lease_token", (object?)leaseToken ?? DBNull.Value);

        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            throw new InvalidQueueTransitionException(eventId, "uploading", "dead-lettered");
        }
        await transaction.CommitAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<string>> MarkFailedBatchAsync(
        IReadOnlyList<FailureSettlement> failures,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(failures);
        foreach (FailureSettlement failure in failures)
        {
            ArgumentNullException.ThrowIfNull(failure);
            ArgumentException.ThrowIfNullOrWhiteSpace(failure.EventId);
            ArgumentException.ThrowIfNullOrWhiteSpace(failure.FailureCode);
        }

        if (failures.Count == 0)
        {
            return [];
        }

        // One transaction for every failure in the batch, with the same guarded transitions
        // as MarkRetryingAsync and MarkDeadLetteredAsync. Any error rolls the whole batch
        // back, so the events stay leased and are redelivered after the lease expires.
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction =
            await BeginWriteAsync(connection, true, cancellationToken);
        await using SqliteCommand retry = connection.CreateCommand();
        retry.Transaction = transaction;
        retry.CommandText =
            """
            UPDATE queue_events_v5
            SET state = $retrying,
                next_attempt_at = $next_attempt_at,
                delivery_attempts = MAX(0, delivery_attempts - CASE WHEN $failure_code GLOB 'destination-*' THEN 1 ELSE 0 END),
                last_failure_code = $failure_code,
                lease_until = NULL
            WHERE event_id = $event_id AND state = $uploading
              AND enqueue_sequence = $enqueue_sequence AND lease_generation = $lease_generation;
            """;
        retry.Parameters.AddWithValue("$retrying", (int)QueueState.Retrying);
        retry.Parameters.AddWithValue("$uploading", (int)QueueState.Uploading);
        SqliteParameter retryAt = retry.Parameters.Add("$next_attempt_at", SqliteType.Text);
        SqliteParameter retryCode = retry.Parameters.Add("$failure_code", SqliteType.Text);
        SqliteParameter retryEventId = retry.Parameters.Add("$event_id", SqliteType.Text);

        await using SqliteCommand deadLetter = connection.CreateCommand();
        deadLetter.Transaction = transaction;
        deadLetter.CommandText =
            """
            UPDATE queue_events_v5
            SET state = $dead_lettered,
                last_failure_code = $failure_code,
                lease_until = NULL,
                next_attempt_at = NULL
            WHERE event_id = $event_id AND state = $uploading
              AND enqueue_sequence = $enqueue_sequence AND lease_generation = $lease_generation;
            """;
        deadLetter.Parameters.AddWithValue("$dead_lettered", (int)QueueState.DeadLettered);
        deadLetter.Parameters.AddWithValue("$uploading", (int)QueueState.Uploading);
        SqliteParameter deadCode = deadLetter.Parameters.Add("$failure_code", SqliteType.Text);
        SqliteParameter deadEventId = deadLetter.Parameters.Add("$event_id", SqliteType.Text);

        SqliteParameter retrySeq = retry.Parameters.Add("$enqueue_sequence", SqliteType.Integer);
        SqliteParameter retryGen = retry.Parameters.Add("$lease_generation", SqliteType.Integer);
        SqliteParameter deadSeq = deadLetter.Parameters.Add("$enqueue_sequence", SqliteType.Integer);
        SqliteParameter deadGen = deadLetter.Parameters.Add("$lease_generation", SqliteType.Integer);
        List<string> notLeased = [];
        foreach (FailureSettlement failure in failures)
        {
            if (!TryParseLeaseToken(failure.LeaseToken, out long seq, out int gen))
            {
                notLeased.Add(failure.EventId);
                continue;
            }

            SqliteCommand command;
            if (failure.RetryAfter is DateTimeOffset retryAfter)
            {
                retryAt.Value = retryAfter.ToUniversalTime().ToString(TimestampFormat, CultureInfo.InvariantCulture);
                retryCode.Value = failure.FailureCode;
                retryEventId.Value = failure.EventId;
                retrySeq.Value = seq;
                retryGen.Value = gen;
                command = retry;
            }
            else
            {
                deadCode.Value = failure.FailureCode;
                deadEventId.Value = failure.EventId;
                deadSeq.Value = seq;
                deadGen.Value = gen;
                command = deadLetter;
            }

            if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                notLeased.Add(failure.EventId);
            }
        }

        await transaction.CommitAsync(cancellationToken);
        return notLeased;
    }

    public async Task<QueueSnapshot> GetSnapshotAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT
                SUM(CASE WHEN state = 0 THEN 1 ELSE 0 END),
                SUM(CASE WHEN state = 2 THEN 1 ELSE 0 END),
                SUM(CASE WHEN state = 1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN state = 3 THEN 1 ELSE 0 END),
                SUM(CASE WHEN state = 4 THEN 1 ELSE 0 END),
                COALESCE(SUM(payload_bytes), 0),
                MIN(CASE WHEN state IN (0, 1, 2) THEN received_at END),
                COALESCE(SUM(CASE WHEN state <> 3 THEN payload_bytes ELSE 0 END), 0)
            FROM queue_events_v5;
            """;

        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        await reader.ReadAsync(cancellationToken);
        DateTimeOffset? oldest = reader.IsDBNull(6)
            ? null
            : DateTimeOffset.Parse(
                reader.GetString(6),
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind);

        return new QueueSnapshot(
            GetInt64OrZero(reader, 0),
            GetInt64OrZero(reader, 1),
            GetInt64OrZero(reader, 2),
            GetInt64OrZero(reader, 3),
            GetInt64OrZero(reader, 4),
            GetInt64OrZero(reader, 5),
            oldest,
            GetInt64OrZero(reader, 7));
    }

    public Task<int> PurgeDeliveredAsync(
        DateTimeOffset deliveredBefore,
        int maximumCount,
        CancellationToken cancellationToken = default) =>
        PurgeDeliveredCoreAsync(deliveredBefore, maximumCount, null, null, cancellationToken);

    public Task<int> PurgeDeliveredAsync(
        DateTimeOffset deliveredBefore,
        int maximumCount,
        long archivedThroughSequence,
        CancellationToken cancellationToken = default) =>
        PurgeDeliveredCoreAsync(deliveredBefore, maximumCount, archivedThroughSequence, null, cancellationToken);

    /// <summary>Purges only the supplied, already archive-verified sequences that remain eligible.</summary>
    public Task<int> PurgeVerifiedDeliveredAsync(
        DateTimeOffset deliveredBefore,
        IReadOnlyList<long> verifiedSequences,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(verifiedSequences);
        long[] sequences = verifiedSequences.ToArray();
        if (sequences.Length is < 1 or > 5_000 || sequences.Any(sequence => sequence <= 0))
        {
            throw new ArgumentOutOfRangeException(nameof(verifiedSequences));
        }
        return PurgeDeliveredCoreAsync(deliveredBefore, sequences.Length, null, sequences, cancellationToken);
    }

    private async Task<int> PurgeDeliveredCoreAsync(
        DateTimeOffset deliveredBefore,
        int maximumCount,
        long? archivedThroughSequence,
        IReadOnlyList<long>? verifiedSequences,
        CancellationToken cancellationToken)
    {
        if (maximumCount is < 1 or > 100_000)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumCount));
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction =
            await BeginWriteAsync(connection, true, cancellationToken);
        List<string> eventIds = [];
        await using (SqliteCommand select = connection.CreateCommand())
        {
            select.Transaction = transaction;
            // Only acknowledged rows are eligible. Undelivered, retrying and dead-lettered
            // events are never deleted here.
            string verifiedFilter = verifiedSequences is null
                ? ""
                : $"AND enqueue_sequence IN ({string.Join(',', verifiedSequences.Select(sequence => sequence.ToString(CultureInfo.InvariantCulture)))})";
            select.CommandText =
                $"""
                SELECT event_id
                FROM queue_events_v5
                WHERE state = $delivered
                  AND acknowledgement IS NOT NULL
                  AND delivered_at IS NOT NULL
                  AND delivered_at < $delivered_before
                  AND ($archived_through IS NULL OR enqueue_sequence <= $archived_through)
                  {verifiedFilter}
                ORDER BY delivered_at ASC
                LIMIT $maximum_count;
                """;
            select.Parameters.AddWithValue("$archived_through", (object?)archivedThroughSequence ?? DBNull.Value);
            select.Parameters.AddWithValue("$delivered", (int)QueueState.Delivered);
            select.Parameters.AddWithValue(
                "$delivered_before",
                deliveredBefore.ToUniversalTime().ToString(TimestampFormat, CultureInfo.InvariantCulture));
            select.Parameters.AddWithValue("$maximum_count", maximumCount);
            await using SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                eventIds.Add(reader.GetString(0));
            }
        }

        await using (SqliteCommand delete = connection.CreateCommand())
        {
            delete.Transaction = transaction;
            delete.CommandText = "DELETE FROM queue_events_v5 WHERE event_id = $event_id AND state = $delivered;";
            SqliteParameter deletedEventId = delete.Parameters.Add("$event_id", SqliteType.Text);
            delete.Parameters.AddWithValue("$delivered", (int)QueueState.Delivered);
            foreach (string eventId in eventIds)
            {
                deletedEventId.Value = eventId;
                await delete.ExecuteNonQueryAsync(cancellationToken);
            }
        }

        // Record the purge in the ledger in the same transaction so verification can tell
        // retention from tampering.
        long through = await QueueLedger.MarkPurgedAsync(
            connection,
            transaction,
            eventIds,
            clock.GetUtcNow().ToString(TimestampFormat, CultureInfo.InvariantCulture),
            cancellationToken);
        await QueueLedger.CompactAsync(
            connection,
            transaction,
            through,
            cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return eventIds.Count;
    }

    public async Task<IReadOnlyList<DeadLetterRecord>> ListDeadLetteredAsync(
        int maximumCount,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumCount, 1);
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT event_id, last_failure_code, delivery_attempts, received_at
            FROM queue_events_v5
            WHERE state = $dead_lettered
            ORDER BY received_at ASC
            LIMIT $maximum_count;
            """;
        command.Parameters.AddWithValue("$dead_lettered", (int)QueueState.DeadLettered);
        command.Parameters.AddWithValue("$maximum_count", maximumCount);
        List<DeadLetterRecord> records = [];
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            records.Add(new DeadLetterRecord(
                reader.GetString(0),
                reader.IsDBNull(1) ? null : reader.GetString(1),
                reader.GetInt32(2),
                DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)));
        }

        return records;
    }

    public async Task<int> ReplayDeadLetteredAsync(
        string? failureCodePrefix,
        IReadOnlyCollection<string>? eventIds,
        int maximumCount,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumCount, 1);
        if (string.IsNullOrWhiteSpace(failureCodePrefix) && (eventIds is null || eventIds.Count == 0))
        {
            return 0;
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction =
            await BeginWriteAsync(connection, true, cancellationToken);
        List<string> selected = [];
        await using (SqliteCommand select = connection.CreateCommand())
        {
            select.Transaction = transaction;
            select.CommandText =
                """
                SELECT event_id, last_failure_code FROM queue_events_v5
                WHERE state = $dead_lettered
                ORDER BY received_at ASC;
                """;
            select.Parameters.AddWithValue("$dead_lettered", (int)QueueState.DeadLettered);
            await using SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken);
            HashSet<string>? ids = eventIds is null ? null : new HashSet<string>(eventIds, StringComparer.Ordinal);
            while (await reader.ReadAsync(cancellationToken) && selected.Count < maximumCount)
            {
                string eventId = reader.GetString(0);
                string code = reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
                bool idMatch = ids is null || ids.Count == 0 || ids.Contains(eventId);
                bool codeMatch = string.IsNullOrWhiteSpace(failureCodePrefix)
                    || code.StartsWith(failureCodePrefix, StringComparison.Ordinal);
                if (idMatch && codeMatch)
                {
                    selected.Add(eventId);
                }
            }
        }

        await using (SqliteCommand update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText =
                """
                UPDATE queue_events_v5
                SET state = $queued, delivery_attempts = 0, next_attempt_at = NULL, lease_until = NULL
                WHERE event_id = $event_id AND state = $dead_lettered;
                """;
            update.Parameters.AddWithValue("$queued", (int)QueueState.Queued);
            update.Parameters.AddWithValue("$dead_lettered", (int)QueueState.DeadLettered);
            SqliteParameter replayedEventId = update.Parameters.Add("$event_id", SqliteType.Text);
            foreach (string eventId in selected)
            {
                replayedEventId.Value = eventId;
                await update.ExecuteNonQueryAsync(cancellationToken);
            }
        }

        await transaction.CommitAsync(cancellationToken);
        return selected.Count;
    }

    /// <summary>Physical queue files and page use (<see cref="GetPageUsageAsync"/>). Read-only.</summary>
    public async Task<QueueStorageSnapshot> GetStorageSnapshotAsync(CancellationToken cancellationToken = default) =>
        GetStorageSnapshot(await GetPageUsageAsync(cancellationToken));

    /// <summary>Physical queue files with page use the caller already read.</summary>
    public QueueStorageSnapshot GetStorageSnapshot(QueuePageUsage pages) =>
        new(
            FileLength(databasePath),
            FileLength(databasePath + "-wal"),
            FileLength(databasePath + "-shm"),
            pages,
            maximumBytes,
            MaximumStorageBytes);

    /// <summary>
    /// Returns up to <paramref name="maximumPages"/> free pages to the file system
    /// (incremental vacuum) and checkpoints so the file shrinks. Only databases created with
    /// incremental auto-vacuum can; others return 0 and keep reusing free pages. Never
    /// touches rows: it only moves pages already freed by retention.
    /// </summary>
    public async Task<long> ReleaseFreePagesAsync(int maximumPages, CancellationToken cancellationToken = default) =>
        await ReleaseFreePagesAsync(maximumPages, checkpoint: true, cancellationToken);

    /// <summary>
    /// <see cref="ReleaseFreePagesAsync(int, CancellationToken)"/>; a caller releasing in
    /// several steps passes <paramref name="checkpoint"/> false and checkpoints once with
    /// <see cref="TruncateWalAsync"/>.
    /// </summary>
    public async Task<long> ReleaseFreePagesAsync(int maximumPages, bool checkpoint, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumPages, 1);
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "PRAGMA auto_vacuum;";
        if (Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture) != 2)
        {
            return 0;
        }

        long released;
        await using (SqliteTransaction transaction = await BeginWriteAsync(connection, false, cancellationToken))
        {
            command.Transaction = transaction;
            command.CommandText = "PRAGMA freelist_count;";
            long before = Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            if (before == 0)
            {
                return 0;
            }

            command.CommandText = $"PRAGMA incremental_vacuum({maximumPages});";
            await using (SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken))
            {
                while (await reader.ReadAsync(cancellationToken))
                {
                }
            }

            command.CommandText = "PRAGMA freelist_count;";
            long after = Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            released = before - after;
            await transaction.CommitAsync(cancellationToken);
        }

        if (checkpoint)
        {
            command.Transaction = null;
            command.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        return released;
    }

    /// <summary>Checkpoints and truncates the WAL so released pages leave the file.</summary>
    public async Task TruncateWalAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;";
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static long FileLength(string path)
    {
        try
        {
            return File.Exists(path) ? new FileInfo(path).Length : 0;
        }
        catch (IOException)
        {
            return 0;
        }
    }

    public async Task<LedgerHead> GetLedgerHeadAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        (long sequence, string hash) = await QueueLedger.HeadAsync(connection, null, cancellationToken);
        return new LedgerHead(sequence, hash);
    }

    public async Task<LedgerVerification> VerifyLedgerAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        return await QueueLedger.VerifyAsync(connection, cancellationToken);
    }

    public async Task MaintainAsync(CancellationToken cancellationToken = default)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;";
        await command.ExecuteNonQueryAsync(cancellationToken);
        await using SqliteTransaction transaction = await BeginWriteAsync(connection, true, cancellationToken);
        command.Transaction = transaction;
        command.CommandText = "PRAGMA optimize;";
        await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    private long cachedPageSize;
    private long cachedCeilingPages;

    internal long WalAutoCheckpointPages(long pageSize)
    {
        long journalLimit = Math.Max(65_536L, StorageReserveBytes / 4);
        long effectivePageSize = pageSize > 0 ? pageSize : 4_096L;
        return Math.Clamp(journalLimit / (effectivePageSize * 2), 16L, 1_000L);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        SqliteConnection connection = new(connectionString);
        try
        {
            await connection.OpenAsync(cancellationToken);
            // Connection-scoped settings must be applied on every pooled connection.
            // Keep synchronous=FULL for power-loss durability, while bounding WAL auto-checkpoint
            // well inside StorageReserveBytes instead of checkpointing + truncating on every commit.
            long journalLimit = Math.Max(65_536L, StorageReserveBytes / 4);
            long pageSize = Volatile.Read(ref cachedPageSize);
            long ceiling = Volatile.Read(ref cachedCeilingPages);
            await using SqliteCommand pragmas = connection.CreateCommand();
            if (pageSize <= 0)
            {
                pragmas.CommandText = "PRAGMA busy_timeout = 5000;";
                await pragmas.ExecuteNonQueryAsync(cancellationToken);
                pragmas.CommandText = "PRAGMA page_size;";
                pageSize = Convert.ToInt64(await pragmas.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
                ceiling = SettlementCeilingPages(pageSize);
                Volatile.Write(ref cachedPageSize, pageSize);
                Volatile.Write(ref cachedCeilingPages, ceiling);
            }

            long walAutoCheckpointPages = WalAutoCheckpointPages(pageSize);
            pragmas.CommandText =
                $"""
                PRAGMA busy_timeout = 5000;
                PRAGMA synchronous = FULL;
                PRAGMA foreign_keys = ON;
                PRAGMA wal_autocheckpoint = {walAutoCheckpointPages};
                PRAGMA journal_size_limit = {journalLimit};
                PRAGMA cache_size = -4096;
                PRAGMA cache_spill = OFF;
                """;
            await pragmas.ExecuteNonQueryAsync(cancellationToken);

            pragmas.CommandText = $"PRAGMA max_page_count = {ceiling};";
            long effective = Convert.ToInt64(await pragmas.ExecuteScalarAsync(cancellationToken), CultureInfo.InvariantCulture);
            if (effective > ceiling)
            {
                throw new QueueCapacityExceededException(MaximumStorageBytes, effective * pageSize, 0);
            }

            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    private async Task<SqliteTransaction> BeginWriteAsync(SqliteConnection connection, bool checkCapacity, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!StorageWithinBudget())
        {
            await TryTruncateWalAsync(connection, cancellationToken);
        }


        SqliteTransaction transaction = connection.BeginTransaction(IsolationLevel.Serializable, deferred: false);
        try
        {
            if (checkCapacity)
            {
                CheckStorage();
            }
            return transaction;
        }
        catch
        {
            await transaction.DisposeAsync();
            throw;
        }
    }

    private void CheckStorage()
    {
        if (!StorageWithinBudget(out long current))
        {
            throw new QueueCapacityExceededException(MaximumStorageBytes, current, StorageReserveBytes);
        }
    }

    private bool StorageWithinBudget() => StorageWithinBudget(out _);

    private bool StorageWithinBudget(out long current)
    {
        // cache_spill=OFF bounds a transaction to one WAL frame per database page.
        // Reserve both a full WAL transaction and database growth during checkpoint.
        current = FileLength(databasePath) + FileLength(databasePath + "-wal");
        return current <= MaximumStorageBytes - StorageReserveBytes;
    }

    /// <summary>
    /// A WAL that checkpoints could not reset (readers kept it pinned) can exhaust the write
    /// budget and refuse acknowledgements too. Reset it before refusing; a reader that still
    /// pins it makes this a no-op (bounded by the busy timeout) and the write is refused.
    /// </summary>
    private async Task TryTruncateWalAsync(SqliteConnection connection, CancellationToken cancellationToken)
    {
        // At most once per interval: a pinned WAL makes the attempt wait for the busy timeout.
        long now = clock.GetUtcNow().UtcTicks;
        long due = Interlocked.Read(ref nextWalTruncateTicks);
        if (now < due || Interlocked.CompareExchange(ref nextWalTruncateTicks, now + WalTruncateInterval.Ticks, due) != due)
        {
            return;
        }

        try
        {
            await using SqliteCommand command = connection.CreateCommand();
            command.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
        catch (SqliteException)
        {
            // Busy or out of space: the caller's budget check decides.
        }
    }

    /// <summary>
    /// Refuses a new event that would take pages from the settlement reserve. Pages in use
    /// exclude the free list, so pages freed by retention are reused first.
    /// </summary>
    private async Task CheckIntakePagesAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        int payloadBytes,
        bool reserve,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT page_size, page_count, freelist_count FROM pragma_page_size, pragma_page_count, pragma_freelist_count;";
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        await reader.ReadAsync(cancellationToken);
        long pageSize = reader.GetInt64(0);
        long used = reader.GetInt64(1) - reader.GetInt64(2);
        long intakeLimit = IntakePageLimit(MaximumStorageBytes / 4 / pageSize, pageSize);
        // Health records may use the settlement reserve, leaving a quarter of it for settlement.
        long limit = reserve ? intakeLimit + (SettlementCeilingPages(pageSize) - intakeLimit) * 3 / 4 : intakeLimit;
        // The payload (overflow pages for large events) plus its row, ledger and index entries.
        long needed = (payloadBytes / pageSize) + 8;
        if (used + needed > limit)
        {
            if (!reserve)
            {
                if (needed <= limit && payloadBytes <= maximumBytes) RecordRefusedPayloadBytes(payloadBytes);
                long recorded = Interlocked.Read(ref refusedIntakePages);
                while (needed > recorded && Interlocked.CompareExchange(ref refusedIntakePages, needed, recorded) != recorded)
                {
                    recorded = Interlocked.Read(ref refusedIntakePages);
                }
            }

            throw new QueueCapacityExceededException(limit * pageSize, used * pageSize, payloadBytes);
        }
    }

    private static bool TryParseLeaseToken(string? token, out long enqueueSequence, out int leaseGeneration)
    {
        enqueueSequence = 0;
        leaseGeneration = 0;
        if (string.IsNullOrEmpty(token))
        {
            return false;
        }

        ReadOnlySpan<char> span = token.AsSpan();
        int colon = span.IndexOf(':');
        return colon > 0
            && colon < span.Length - 1
            && long.TryParse(span[..colon], NumberStyles.None, CultureInfo.InvariantCulture, out enqueueSequence)
            && int.TryParse(span[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out leaseGeneration);
    }

    private void RecordRefusedPayloadBytes(int payloadBytes)
    {
        int recorded = Volatile.Read(ref refusedPayloadBytes);
        while (payloadBytes > recorded && Interlocked.CompareExchange(ref refusedPayloadBytes, payloadBytes, recorded) != recorded)
        {
            recorded = Volatile.Read(ref refusedPayloadBytes);
        }
    }

    /// <summary>The hard page limit SQLite enforces on every connection.</summary>
    private long SettlementCeilingPages(long pageSize) => MaximumStorageBytes / 4 / pageSize * SettlementCeilingQuarters / 4;

    /// <summary>Pages new events may use: the intake ceiling minus the settlement reserve.</summary>
    public static long IntakePageLimit(long maximumPages, long pageSize) =>
        maximumPages - Math.Min(
            maximumPages / 2,
            Math.Max(maximumPages * SettlementReservePercent / 100, SettlementReserveMinimumBytes / pageSize));

    // Database triggers cover every writer, including older binaries and source savepoints.
    // Reconcile at startup in the same immediate transaction that installs the triggers.
    private const string CapacitySchema = """
        CREATE TABLE IF NOT EXISTS queue_capacity (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            undelivered_bytes INTEGER NOT NULL CHECK (undelivered_bytes >= 0)
        );
        INSERT OR REPLACE INTO queue_capacity
        SELECT 1, COALESCE(SUM(payload_bytes), 0) FROM queue_events_v5 WHERE state <> 3;
        CREATE TRIGGER IF NOT EXISTS queue_capacity_insert AFTER INSERT ON queue_events_v5
        WHEN NEW.state <> 3 BEGIN
            UPDATE queue_capacity SET undelivered_bytes = undelivered_bytes + NEW.payload_bytes WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS queue_capacity_remove AFTER DELETE ON queue_events_v5
        WHEN OLD.state <> 3 BEGIN
            UPDATE queue_capacity SET undelivered_bytes = undelivered_bytes - OLD.payload_bytes WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS queue_capacity_change AFTER UPDATE OF state, payload_bytes ON queue_events_v5
        WHEN (NEW.state = 3) <> (OLD.state = 3) OR NEW.payload_bytes <> OLD.payload_bytes BEGIN
            UPDATE queue_capacity SET undelivered_bytes = undelivered_bytes
                + CASE WHEN NEW.state <> 3 THEN NEW.payload_bytes ELSE 0 END
                - CASE WHEN OLD.state <> 3 THEN OLD.payload_bytes ELSE 0 END WHERE id = 1;
        END;
        """;

    private static async Task<long> GetUndeliveredBytesAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT undelivered_bytes FROM queue_capacity WHERE id = 1;";
        return await command.ExecuteScalarAsync(cancellationToken) is long bytes
            ? bytes : throw new InvalidDataException("Queue capacity accounting is missing.");
    }

    public async Task<bool> HasIntakeCapacityAsync(CancellationToken cancellationToken)
    {
        if (storage?.Evaluate().State == StorageState.Critical) return false;
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        if (!StorageWithinBudget())
        {
            await TryTruncateWalAsync(connection, cancellationToken);
            if (!StorageWithinBudget()) return false;
        }
        int refused = Volatile.Read(ref refusedPayloadBytes);
        await using SqliteCommand pages = connection.CreateCommand();
        pages.CommandText = "SELECT page_size, page_count - freelist_count FROM pragma_page_size, pragma_page_count, pragma_freelist_count;";
        await using (SqliteDataReader reader = await pages.ExecuteReaderAsync(cancellationToken))
        {
            await reader.ReadAsync(cancellationToken);
            long pageSize = reader.GetInt64(0);
            if (reader.GetInt64(1) + refused / pageSize + 8 > IntakePageLimit(MaximumStorageBytes / 4 / pageSize, pageSize)) return false;
        }
        long used = await GetUndeliveredBytesAsync(connection, null, cancellationToken);
        if (maximumBytes - used < Math.Max(1, refused)) return false;
        Interlocked.CompareExchange(ref refusedPayloadBytes, 0, refused);
        return true;
    }

    private static long GetInt64OrZero(SqliteDataReader reader, int ordinal)
    {
        return reader.IsDBNull(ordinal) ? 0 : reader.GetInt64(ordinal);
    }

    private void ApplyRestrictivePermissions()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        foreach (string path in new[] { databasePath, $"{databasePath}-wal", $"{databasePath}-shm" })
        {
            // Never chmod through a link: only the queue's own regular files.
            if (File.Exists(path) && new FileInfo(path).LinkTarget is null)
            {
                File.SetUnixFileMode(path, mode);
            }
        }
    }
}

public sealed class QueueCapacityExceededException(
    long maximumBytes,
    long currentBytes,
    long attemptedBytes,
    string reason = QueueCapacityReasons.Queue)
    : Exception(
        $"Queue capacity exceeded ({reason}). Maximum={maximumBytes}, Current={currentBytes}, Attempted={attemptedBytes}.")
{
    /// <summary>A <see cref="QueueCapacityReasons"/> code. Nothing was committed for the refused event.</summary>
    public string Reason { get; } = reason;

    public bool IsStorage => Reason is QueueCapacityReasons.StorageCritical or QueueCapacityReasons.StorageFull;
}

/// <summary>
/// The queue was written by a newer Bower. Nothing was changed; run that version or restore
/// a backup taken before the upgrade. Never edit schema_history to force an older build.
/// </summary>
public sealed class UnsupportedQueueSchemaException(long found, long supported)
    : InvalidOperationException(
        $"Queue schema version {found} is newer than this Bower build supports ({supported}). " +
        "The database was not modified. Run the newer Bower version or restore a backup taken before the upgrade.")
{
    public long Found { get; } = found;

    public long Supported { get; } = supported;
}

public sealed class InvalidQueueTransitionException(
    string eventId,
    string expectedState,
    string requestedState)
    : Exception(
        $"Event '{eventId}' is not in required state '{expectedState}' for transition to '{requestedState}'.")
{
}

public sealed class EventIdentityConflictException(string eventId)
    : InvalidOperationException($"Event identity conflict for '{eventId}'.");
