using System.Globalization;
using Bower.Jobs;
using Microsoft.Data.Sqlite;

namespace Bower.Management.Api;

public sealed partial class ManagementStore(string databasePath)
{
    private readonly string _connectionString = new SqliteConnectionStringBuilder
    {
        DataSource = Path.GetFullPath(databasePath),
        Mode = SqliteOpenMode.ReadWriteCreate,
        Cache = SqliteCacheMode.Private,
        Pooling = true
    }.ToString();

    // Bump this version whenever adding tables, columns, or indexes so existing
    // databases re-run InitializeAsync instead of returning early at user_version.
    private const int CurrentSchemaVersion = 1;

    private static readonly (string Table, string Column, string Definition)[] LegacyAdditiveColumns =
    [
        ("collectors", "reported_environment", "TEXT NULL"),
        ("collectors", "desired_policy_hash", "TEXT NULL"),
        ("collectors", "ledger_sequence", "INTEGER NULL"),
        ("collectors", "ledger_hash", "TEXT NULL"),
        ("collectors", "dead_lettered", "INTEGER NOT NULL DEFAULT 0"),
        ("collectors", "desired_privacy_profile_version_id", "TEXT NULL"),
        ("collectors", "reported_privacy_profile_hash", "TEXT NULL"),
        ("collectors", "heartbeat_schema_version", "INTEGER NOT NULL DEFAULT 1"),
        ("collectors", "heartbeat_interval_seconds", "INTEGER NULL"),
        ("collectors", "oldest_undelivered_age_seconds", "INTEGER NULL"),
        ("collectors", "last_successful_delivery_at", "TEXT NULL"),
        ("collectors", "last_canary_command_id", "TEXT NULL"),
        ("collectors", "last_canary_event_id", "TEXT NULL"),
        ("collectors", "last_canary_at", "TEXT NULL"),
        ("collectors", "last_canary_outcome", "TEXT NULL"),
        ("collectors", "command_capabilities", "TEXT NULL"),
        ("collectors", "delivery_failing_since", "TEXT NULL"),
        ("collectors", "redactions_observed_since", "TEXT NULL"),
        ("collectors", "is_offline_site", "INTEGER NOT NULL DEFAULT 0"),
        ("collectors", "last_bundle_sequence", "INTEGER NULL"),
        ("collectors", "last_bundle_hash", "TEXT NULL"),
        ("management_audit", "initiated_by_object_id", "TEXT NULL"),
        ("management_audit", "initiated_by_name", "TEXT NULL"),
        ("management_audit", "justification", "TEXT NULL")
    ];

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        string? directory = Path.GetDirectoryName(Path.GetFullPath(databasePath));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await ExecuteAsync(connection, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=1000;", cancellationToken);

        string? versionText = await ScalarAsync(connection, null, "PRAGMA user_version;", [], cancellationToken);
        if (int.TryParse(versionText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int schemaVersion)
            && schemaVersion >= CurrentSchemaVersion)
        {
            return;
        }

        bool hadLegacySchema = await ScalarAsync(
            connection,
            null,
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'collectors';",
            [],
            cancellationToken) is not null;

        await ExecuteAsync(
            connection,
            """
            CREATE TABLE IF NOT EXISTS collectors (
                id TEXT PRIMARY KEY,
                machine_name TEXT NOT NULL,
                environment TEXT NOT NULL,
                version TEXT NOT NULL,
                status TEXT NOT NULL,
                principal_object_id TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                configuration_hash TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                queue_depth INTEGER NOT NULL DEFAULT 0,
                delivery_status TEXT NOT NULL DEFAULT 'unknown',
                reported_environment TEXT NULL,
                desired_policy_hash TEXT NULL,
                ledger_sequence INTEGER NULL,
                ledger_hash TEXT NULL,
                dead_lettered INTEGER NOT NULL DEFAULT 0,
                desired_privacy_profile_version_id TEXT NULL,
                reported_privacy_profile_hash TEXT NULL,
                heartbeat_schema_version INTEGER NOT NULL DEFAULT 1,
                heartbeat_interval_seconds INTEGER NULL,
                oldest_undelivered_age_seconds INTEGER NULL,
                last_successful_delivery_at TEXT NULL,
                last_canary_command_id TEXT NULL,
                last_canary_event_id TEXT NULL,
                last_canary_at TEXT NULL,
                last_canary_outcome TEXT NULL,
                command_capabilities TEXT NULL,
                delivery_failing_since TEXT NULL,
                redactions_observed_since TEXT NULL,
                is_offline_site INTEGER NOT NULL DEFAULT 0,
                last_bundle_sequence INTEGER NULL,
                last_bundle_hash TEXT NULL
            );
            CREATE TABLE IF NOT EXISTS collector_sources (
                collector_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                type TEXT NOT NULL,
                status TEXT NOT NULL,
                lag_seconds INTEGER NULL,
                last_event_at TEXT NULL,
                PRIMARY KEY (collector_id, source_id),
                FOREIGN KEY (collector_id) REFERENCES collectors(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS collector_outputs (
                collector_id TEXT NOT NULL,
                output_id TEXT NOT NULL,
                type TEXT NOT NULL,
                status TEXT NOT NULL,
                last_acknowledged_at TEXT NULL,
                last_error_code TEXT NULL,
                PRIMARY KEY (collector_id, output_id),
                FOREIGN KEY (collector_id) REFERENCES collectors(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS collector_jobs (
                collector_id TEXT NOT NULL,
                job_id TEXT NOT NULL,
                schedule TEXT NOT NULL,
                last_run_at TEXT NULL,
                last_state TEXT NULL,
                next_run_at TEXT NULL,
                PRIMARY KEY (collector_id, job_id),
                FOREIGN KEY (collector_id) REFERENCES collectors(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY,
                collector_id TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT NOT NULL,
                actor_object_id TEXT NOT NULL,
                actor_name TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                FOREIGN KEY (collector_id) REFERENCES collectors(id)
            );
            CREATE TABLE IF NOT EXISTS management_audit (
                id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                actor_object_id TEXT NOT NULL,
                actor_name TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                initiated_by_object_id TEXT NULL,
                initiated_by_name TEXT NULL,
                justification TEXT NULL
            );
            CREATE TABLE IF NOT EXISTS privacy_profile_versions (
                id TEXT PRIMARY KEY,
                profile_id TEXT NOT NULL,
                version TEXT NOT NULL,
                description TEXT NULL,
                content TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                change_summary TEXT NOT NULL,
                status TEXT NOT NULL,
                author_object_id TEXT NOT NULL,
                author_name TEXT NULL,
                created_at TEXT NOT NULL,
                reviewer_object_id TEXT NULL,
                reviewer_name TEXT NULL,
                reviewed_at TEXT NULL,
                review_reason TEXT NULL,
                UNIQUE(profile_id, version)
            );
            CREATE TABLE IF NOT EXISTS privacy_profile_assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                collector_id TEXT NOT NULL REFERENCES collectors(id),
                version_id TEXT NULL REFERENCES privacy_profile_versions(id),
                action TEXT NOT NULL,
                reason TEXT NOT NULL,
                actor_object_id TEXT NOT NULL,
                actor_name TEXT NULL,
                occurred_at TEXT NOT NULL
            );
            """,
            cancellationToken);
        await InitializeHeartbeatV2Async(connection, cancellationToken);
        await InitializeSetupAsync(connection, cancellationToken);
        await InitializeEnrolmentAsync(connection, cancellationToken);
        await InitializeHomeAsync(connection, cancellationToken);
        await InitializeSourceSetupAsync(connection, cancellationToken);
        await InitializePipelinesAsync(connection, cancellationToken);
        await InitializePackInstallsAsync(connection, cancellationToken);
        await InitializeAlertsAsync(connection, cancellationToken);
        await InitializeEndpointControlsAsync(connection, cancellationToken);

        if (hadLegacySchema)
        {
            foreach ((string table, string column, string definition) in LegacyAdditiveColumns)
            {
                await AddColumnIfMissingAsync(connection, table, column, definition, cancellationToken);
            }
        }

        await ExecuteAsync(connection, $"PRAGMA user_version = {CurrentSchemaVersion};", cancellationToken);
    }

    public async Task<CollectorRecord> RegisterAsync(
        CollectorRegistration registration,
        string principalObjectId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ValidateRegistration(registration);
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        string? boundPrincipal = await ScalarAsync(
            connection,
            transaction,
            "SELECT principal_object_id FROM collectors WHERE id = $id;",
            ("$id", registration.CollectorId),
            cancellationToken);
        if (boundPrincipal is not null &&
            !string.Equals(boundPrincipal, principalObjectId, StringComparison.Ordinal))
        {
            throw new CollectorIdentityConflictException(registration.CollectorId);
        }

        string? boundEnvironment = await ScalarAsync(connection, transaction,
            "SELECT environment FROM collectors WHERE id = $id;", ("$id", registration.CollectorId), cancellationToken);
        if (boundEnvironment is not null && !string.Equals(boundEnvironment, registration.Environment, StringComparison.Ordinal))
        {
            int changed = await CommandAsync(connection, transaction,
                "UPDATE collectors SET reported_environment = $reported WHERE id = $id AND reported_environment IS NOT $reported;",
                [("$reported", registration.Environment), ("$id", registration.CollectorId)], cancellationToken);
            if (changed != 0)
            {
                await InsertAuditAsync(connection, transaction, "collector.environment-change-denied",
                    registration.CollectorId, principalObjectId, registration.CollectorId, now, cancellationToken);
            }
            await transaction.CommitAsync(cancellationToken);
            throw new CollectorStateException(registration.CollectorId, "environment-mismatch");
        }

        string? lifecycle = await ScalarAsync(connection, transaction,
            "SELECT status FROM collectors WHERE id = $id;",
            ("$id", registration.CollectorId), cancellationToken);
        if (lifecycle is "Suspended" or "Revoked")
        {
            await InsertAuditAsync(connection, transaction, "collector.registration-denied",
                registration.CollectorId, principalObjectId, registration.CollectorId, now, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            throw new CollectorStateException(registration.CollectorId, lifecycle);
        }

        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO collectors (
                id, machine_name, environment, version, status, principal_object_id,
                first_seen_at, last_seen_at, configuration_hash, policy_hash)
            VALUES (
                $id, $machine, $environment, $version, 'Pending', $principal,
                $now, $now, $configuration, $policy)
            ON CONFLICT(id) DO UPDATE SET
                machine_name = excluded.machine_name,
                reported_environment = NULL,
                version = excluded.version,
                last_seen_at = excluded.last_seen_at,
                configuration_hash = excluded.configuration_hash,
                policy_hash = excluded.policy_hash;
            """,
            [
                ("$id", registration.CollectorId),
                ("$machine", registration.MachineName),
                ("$environment", registration.Environment),
                ("$version", registration.Version),
                ("$principal", principalObjectId),
                ("$now", Format(now)),
                ("$configuration", registration.ConfigurationHash),
                ("$policy", registration.PolicyHash)
            ],
            cancellationToken);
        await ReplaceReportsAsync(
            connection,
            transaction,
            registration.CollectorId,
            registration.Sources,
            registration.Outputs,
            cancellationToken);
        await InsertAuditAsync(
            connection,
            transaction,
            boundPrincipal is null ? "collector.registered" : "collector.inventory-updated",
            registration.CollectorId,
            principalObjectId,
            registration.CollectorId,
            now,
            cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return (await GetAsync(registration.CollectorId, cancellationToken))!;
    }

    public async Task<CollectorRecord?> HeartbeatAsync(
        string collectorId,
        CollectorHeartbeat heartbeat,
        string principalObjectId,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        (await ExchangeHeartbeatAsync(collectorId, heartbeat, principalObjectId, now, cancellationToken))?.Record;

    /// <summary>
    /// Records a heartbeat. For v2 it also records command results, expires overdue commands
    /// and returns the signed commands to deliver (all in the heartbeat transaction).
    /// </summary>
    public async Task<HeartbeatExchange?> ExchangeHeartbeatAsync(
        string collectorId,
        CollectorHeartbeat heartbeat,
        string principalObjectId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ValidateHeartbeat(heartbeat);
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        string? status = await ScalarAsync(
            connection,
            transaction,
            """
            SELECT status FROM collectors
            WHERE id = $id AND principal_object_id = $principal;
            """,
            ("$id", collectorId),
            ("$principal", principalObjectId),
            cancellationToken);
        if (status is null)
        {
            return null;
        }

        if (status is "Pending" or "Suspended" or "Revoked")
        {
            throw new CollectorStateException(collectorId, status);
        }

        string deliveryStatus = heartbeat.DeliveryStatus;
        if (heartbeat.Ledger is { } ledger
            && await LedgerRegressedAsync(connection, transaction, collectorId, ledger, cancellationToken))
        {
            // The collector's queue history went backwards or was rewritten since the last
            // witnessed head: flag it and keep the witnessed head, not the new one.
            deliveryStatus = "ledger-regression";
            await InsertAuditAsync(
                connection, transaction, "collector.ledger-regression", collectorId,
                principalObjectId, collectorId, now, cancellationToken);
        }
        else if (heartbeat.Ledger is { } accepted)
        {
            await CommandAsync(
                connection,
                transaction,
                "UPDATE collectors SET ledger_sequence = $sequence, ledger_hash = $hash WHERE id = $id;",
                [("$sequence", accepted.Sequence), ("$hash", accepted.Hash), ("$id", collectorId)],
                cancellationToken);
        }

        await CommandAsync(
            connection,
            transaction,
            """
            UPDATE collectors SET
                version = $version,
                status = 'Active',
                last_seen_at = $now,
                configuration_hash = $configuration,
                policy_hash = $policy,
                queue_depth = $queue,
                delivery_status = $delivery,
                dead_lettered = $dead_lettered,
                reported_privacy_profile_hash = $privacy_profile
            WHERE id = $id;
            """,
            [
                ("$version", heartbeat.Version),
                ("$now", Format(now)),
                ("$configuration", heartbeat.ConfigurationHash),
                ("$policy", heartbeat.PolicyHash),
                ("$queue", heartbeat.QueueDepth),
                ("$delivery", deliveryStatus),
                ("$dead_lettered", heartbeat.DeadLettered ?? 0),
                ("$privacy_profile", heartbeat.PrivacyProfileHash),
                ("$id", collectorId)
            ],
            cancellationToken);
        await ReplaceReportsAsync(
            connection,
            transaction,
            collectorId,
            heartbeat.Sources,
            heartbeat.Outputs,
            cancellationToken);
        if (heartbeat.Jobs is not null)
        {
            await ReplaceJobsAsync(connection, transaction, collectorId, heartbeat.Jobs, cancellationToken);
        }

        await UpdateHeartbeatV2Async(
            connection, transaction, collectorId, heartbeat, deliveryStatus, now, cancellationToken);
        await RecordRedactionsAsync(connection, transaction, collectorId, heartbeat.Redactions, now, cancellationToken);
        await SavePipelineSnapshotAsync(
            connection, transaction, collectorId, heartbeat.Pipeline, heartbeat.Activity, now, cancellationToken);

        (IReadOnlyList<SignedCollectorCommand> commands, IReadOnlyList<string> acknowledged) = heartbeat.IsV2
            ? await ExchangeCommandsAsync(
                connection, transaction, collectorId, heartbeat, principalObjectId, now, cancellationToken)
            : ([], []);
        await transaction.CommitAsync(cancellationToken);
        CollectorRecord record = (await GetAsync(collectorId, cancellationToken))!;
        return new HeartbeatExchange(record, commands, acknowledged);
    }

    public async Task<ApprovalRecord?> DecideAsync(
        string collectorId,
        CollectorStatus targetStatus,
        string action,
        string reason,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (!ValidText(reason, 500))
        {
            throw new ArgumentException("A reason of 1–500 characters is required.", nameof(reason));
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        string? currentStatus = await ScalarAsync(
            connection,
            transaction,
            "SELECT status FROM collectors WHERE id = $id;",
            ("$id", collectorId),
            cancellationToken);
        if (currentStatus is null)
        {
            return null;
        }

        CollectorStatus current = Enum.Parse<CollectorStatus>(currentStatus);
        if (!TransitionAllowed(current, targetStatus, action))
        {
            throw new CollectorStateException(collectorId, currentStatus);
        }

        int changed = await CommandAsync(
            connection,
            transaction,
            "UPDATE collectors SET status = $status WHERE id = $id;",
            [("$status", targetStatus.ToString()), ("$id", collectorId)],
            cancellationToken);
        if (changed == 0)
        {
            return null;
        }

        ApprovalRecord record = new(
            Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture),
            collectorId,
            action,
            reason.Trim(),
            actorObjectId,
            actorName,
            now);
        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO approvals (
                id, collector_id, action, reason, actor_object_id, actor_name, occurred_at)
            VALUES ($id, $collector, $action, $reason, $actor, $name, $occurred);
            """,
            [
                ("$id", record.Id),
                ("$collector", record.CollectorId),
                ("$action", record.Action),
                ("$reason", record.Reason),
                ("$actor", record.ActorObjectId),
                ("$name", record.ActorName),
                ("$occurred", Format(record.OccurredAt))
            ],
            cancellationToken);
        await InsertAuditAsync(
            connection,
            transaction,
            $"collector.{action}",
            collectorId,
            actorObjectId,
            actorName,
            now,
            cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return record;
    }

    private static bool TransitionAllowed(
        CollectorStatus current,
        CollectorStatus target,
        string action) =>
        action switch
        {
            "approved" or "rejected" => current == CollectorStatus.Pending,
            "suspended" or "suspended-inactive" => current is CollectorStatus.Approved or CollectorStatus.Active,
            "reinstated" => current == CollectorStatus.Suspended,
            "revoked" => current != CollectorStatus.Revoked,
            _ => false
        } &&
        target switch
        {
            CollectorStatus.Approved => action is "approved" or "reinstated",
            CollectorStatus.Suspended => action is "suspended" or "suspended-inactive",
            CollectorStatus.Revoked => action is "rejected" or "revoked",
            _ => false
        };

    public async Task<IReadOnlyList<CollectorRecord>> ListAsync(
        CollectorStatus? status,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        List<CollectorRow> rows = status is null
            ? await QueryListAsync(connection, null, "SELECT * FROM collectors ORDER BY last_seen_at DESC;", [], ReadCollectorRow, cancellationToken)
            : await QueryListAsync(connection, null, "SELECT * FROM collectors WHERE status = $status ORDER BY last_seen_at DESC;", [("$status", status.Value.ToString())], ReadCollectorRow, cancellationToken);

        if (rows.Count == 0)
        {
            return [];
        }

        // Batch-load all detail rows on the single open connection instead of opening N+1 connections.
        Dictionary<string, List<SourceReport>> sourcesByCollector = await ReadAllSourcesAsync(connection, cancellationToken);
        Dictionary<string, List<OutputReport>> outputsByCollector = await ReadAllOutputsAsync(connection, cancellationToken);
        Dictionary<string, List<BackgroundJobStatus>> jobsByCollector = await ReadAllJobsAsync(connection, cancellationToken);
        Dictionary<string, DesiredPrivacyProfile> profilesById = await ReadAllDesiredPrivacyProfilesAsync(connection, cancellationToken);

        List<CollectorRecord> records = new(rows.Count);
        foreach (CollectorRow row in rows)
        {
            records.Add(ToCollectorRecord(
                row,
                sourcesByCollector.TryGetValue(row.Id, out List<SourceReport>? sources) ? sources : [],
                outputsByCollector.TryGetValue(row.Id, out List<OutputReport>? outputs) ? outputs : [],
                jobsByCollector.TryGetValue(row.Id, out List<BackgroundJobStatus>? jobs) ? jobs : [],
                row.DesiredPrivacyProfileId is { } profileId && profilesById.TryGetValue(profileId, out DesiredPrivacyProfile? profile)
                    ? profile
                    : null));
        }

        return records;
    }

    public async Task<CollectorRecord?> GetAsync(
        string id,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        CollectorRow? row = await QueryFirstOrDefaultAsync(
            connection, null, "SELECT * FROM collectors WHERE id = $id;", [("$id", id)], ReadCollectorRow, cancellationToken);
        if (row is null)
        {
            return null;
        }

        IReadOnlyList<SourceReport> sources = await ReadSourcesAsync(connection, row.Id, cancellationToken);
        IReadOnlyList<OutputReport> outputs = await ReadOutputsAsync(connection, row.Id, cancellationToken);
        IReadOnlyList<BackgroundJobStatus> jobs = await ReadJobsAsync(connection, row.Id, cancellationToken);
        DesiredPrivacyProfile? desiredPrivacyProfile = row.DesiredPrivacyProfileId is null
            ? null
            : await ReadDesiredPrivacyProfileAsync(connection, row.DesiredPrivacyProfileId, cancellationToken);
        return ToCollectorRecord(row, sources, outputs, jobs, desiredPrivacyProfile);
    }

    public async Task<IReadOnlyList<ApprovalRecord>> ListApprovalsAsync(
        CancellationToken cancellationToken) =>
        await QueryListAsync(
            "SELECT * FROM approvals ORDER BY occurred_at DESC LIMIT 250;",
            [],
            r => new ApprovalRecord(
                r.Str("id"), r.Str("collector_id"), r.Str("action"), r.Str("reason"),
                r.Str("actor_object_id"), r.Str("actor_name"), r.Date("occurred_at")),
            cancellationToken);

    public async Task<IReadOnlyList<AuditRecord>> ListAuditAsync(
        CancellationToken cancellationToken) =>
        await QueryListAsync(
            "SELECT * FROM management_audit ORDER BY occurred_at DESC LIMIT 500;",
            [],
            r => new AuditRecord(
                r.Str("id"), r.Str("action"), r.Str("target_type"), r.Str("target_id"),
                r.Str("actor_object_id"), r.Str("actor_name"), r.Date("occurred_at"),
                r.NullStr("initiated_by_object_id"), r.NullStr("initiated_by_name"),
                r.NullStr("justification")),
            cancellationToken);

    public async Task<OverviewRecord> OverviewAsync(
        DateTimeOffset staleBefore,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<CollectorRecord> collectors = await ListAsync(null, cancellationToken);
        // Computed at query time, so the result does not depend on whether the staleness
        // job has run: only an Active collector with a fresh heartbeat is evidence.
        bool Eligible(CollectorRecord item) =>
            item.Status == CollectorStatus.Active && item.LastSeenAt >= staleBefore;
        bool PrivacyDrift(CollectorRecord item) => Eligible(item) && item.PrivacyProfileInSync == false;
        CollectorRecord[] exceptions = collectors
            .Where(item =>
                item.Status is CollectorStatus.Pending
                    or CollectorStatus.Suspended
                    or CollectorStatus.Revoked ||
                item.LastSeenAt < staleBefore ||
                item.PolicyInSync == false ||
                PrivacyDrift(item) ||
                item.DeadLettered > 0 ||
                !DeliveryOperational(item.DeliveryStatus))
            .Take(12)
            .ToArray();
        CollectorRecord[] privacyDrift = collectors.Where(PrivacyDrift).ToArray();
        IReadOnlyDictionary<string, PrivacyProfileAssignmentHead> assignments = privacyDrift.Length == 0
            ? new Dictionary<string, PrivacyProfileAssignmentHead>()
            : await LatestPrivacyProfileAssignmentsAsync(cancellationToken);
        // The history is read after the collector snapshot. A row is described only when the
        // latest history row assigns exactly the version the snapshot holds; a missing or
        // different row (a concurrent change) omits it rather than inventing a revision.
        PrivacyProfileDriftRecord? Describe(CollectorRecord item)
        {
            DesiredPrivacyProfile desired = item.DesiredPrivacyProfile!;
            if (!assignments.TryGetValue(item.Id, out PrivacyProfileAssignmentHead head)
                || !head.Assigned
                || !string.Equals(head.VersionId, desired.VersionId, StringComparison.Ordinal))
            {
                return null;
            }

            return new PrivacyProfileDriftRecord(
                item.Id, item.MachineName, head.Revision, head.OccurredAt, desired.VersionId,
                desired.ProfileId, desired.Version, desired.ContentHash, item.ReportedPrivacyProfileHash,
                item.LastSeenAt);
        }

        PrivacyProfileDriftRecord[] privacyExceptions = privacyDrift
            .Select(Describe)
            .OfType<PrivacyProfileDriftRecord>()
            .Take(12)
            .ToArray();
        SourceReport[] eligibleSources = collectors.Where(Eligible).SelectMany(item => item.Sources).ToArray();
        int reporting = eligibleSources.Count(item => SourceIs(item, "healthy"));
        // Pending: not seen yet but still inside its allowance, so no evidence either way.
        int unknown = collectors.Where(item => !Eligible(item)).Sum(item => item.Sources.Count)
            + eligibleSources.Count(item => SourceIs(item, "pending"));
        return new OverviewRecord(
            collectors.Count,
            collectors.Count(item => item.Status == CollectorStatus.Pending),
            collectors.Count(item =>
                item.Status is CollectorStatus.Suspended or CollectorStatus.Revoked ||
                !DeliveryOperational(item.DeliveryStatus)),
            collectors.Count(item => item.LastSeenAt < staleBefore),
            SaturatingCount(collectors.Select(item => item.QueueDepth)),
            reporting,
            collectors.Sum(item => item.Sources.Count) - reporting,
            exceptions,
            collectors.Count(item => item.PolicyInSync == false),
            SaturatingCount(collectors.Select(item => item.DeadLettered)),
            privacyDrift.Length,
            privacyExceptions,
            unknown);
    }

    private static bool SourceIs(SourceReport source, string status) =>
        string.Equals(source.Status, status, StringComparison.OrdinalIgnoreCase);

    // Operational progress is distinct from a Sentinel destination-query claim.
    // Keep normal waiting/pending states out of the fleet error count.
    internal static bool DeliveryOperational(string? status) => status?.ToLowerInvariant()
        is "healthy" or "waiting" or "pending" or "idle" or "api-accepted" or "spooled";

    internal static long SaturatingAdd(long total, long value) =>
        value <= 0 ? total : value > long.MaxValue - total ? long.MaxValue : total + value;

    // Existing databases can contain invalid counters from older collectors. Keep
    // overview available without allowing negative rows to cancel valid counts.
    private static long SaturatingCount(IEnumerable<long> values) =>
        values.Aggregate(0L, SaturatingAdd);

    private sealed record CollectorRow(
        string Id,
        string Machine,
        string Environment,
        string Version,
        CollectorStatus Status,
        string Principal,
        DateTimeOffset FirstSeen,
        DateTimeOffset LastSeen,
        string Configuration,
        string Policy,
        long Queue,
        string Delivery,
        string? DesiredPolicy,
        long? LedgerSequence,
        long DeadLettered,
        string? DesiredPrivacyProfileId,
        string? ReportedPrivacyProfile,
        int SchemaVersion,
        int? Interval,
        long? OldestUndelivered,
        DateTimeOffset? LastDelivery,
        CanaryReport? Canary,
        string? Capabilities,
        DateTimeOffset? FailingSince,
        string? ReportedEnvironment);

    private static CollectorRow ReadCollectorRow(SqliteDataReader r) =>
        new(
            r.Str("id"), r.Str("machine_name"), r.Str("environment"), r.Str("version"),
            Enum.Parse<CollectorStatus>(r.Str("status")), r.Str("principal_object_id"),
            r.Date("first_seen_at"), r.Date("last_seen_at"), r.Str("configuration_hash"),
            r.Str("policy_hash"), r.Long("queue_depth"), r.Str("delivery_status"),
            r.NullStr("desired_policy_hash"), r.NullLong("ledger_sequence"), r.Long("dead_lettered"),
            r.NullStr("desired_privacy_profile_version_id"), r.NullStr("reported_privacy_profile_hash"),
            r.Int("heartbeat_schema_version"), r.NullInt("heartbeat_interval_seconds"),
            r.NullLong("oldest_undelivered_age_seconds"), r.NullDate("last_successful_delivery_at"),
            ReadCanary(r), r.NullStr("command_capabilities"), r.NullDate("delivery_failing_since"),
            r.NullStr("reported_environment"));

    private static CollectorRecord ToCollectorRecord(
        CollectorRow row,
        IReadOnlyList<SourceReport> sources,
        IReadOnlyList<OutputReport> outputs,
        IReadOnlyList<BackgroundJobStatus> jobs,
        DesiredPrivacyProfile? desiredPrivacyProfile) =>
        new(
            row.Id, row.Machine, row.Environment, row.Version, row.Status, row.Principal,
            row.FirstSeen, row.LastSeen, row.Configuration, row.Policy, row.Queue, row.Delivery,
            sources, outputs, jobs, row.DesiredPolicy, row.LedgerSequence, row.DeadLettered,
            desiredPrivacyProfile, row.ReportedPrivacyProfile, row.SchemaVersion, row.Interval,
            row.OldestUndelivered, row.LastDelivery, row.Canary, SplitCapabilities(row.Capabilities),
            row.FailingSince)
        { ReportedEnvironment = row.ReportedEnvironment };

    private static SourceReport MapSource(SqliteDataReader r) =>
        new(r.Str("source_id"), r.Str("type"), r.Str("status"), r.NullLong("lag_seconds"), r.NullDate("last_event_at"));

    private static OutputReport MapOutput(SqliteDataReader r) =>
        new(r.Str("output_id"), r.Str("type"), r.Str("status"), r.NullDate("last_acknowledged_at"), r.NullStr("last_error_code"));

    private static BackgroundJobStatus MapJob(SqliteDataReader r) =>
        new(r.Str("job_id"), r.Str("schedule"), r.NullDate("last_run_at"), r.NullStr("last_state"), r.NullDate("next_run_at"));

    private static async Task<Dictionary<string, List<T>>> QueryGroupedByCollectorAsync<T>(
        SqliteConnection connection,
        string sql,
        Func<SqliteDataReader, T> map,
        CancellationToken cancellationToken)
    {
        Dictionary<string, List<T>> grouped = new(StringComparer.Ordinal);
        foreach ((string collectorId, T item) in await QueryListAsync(
            connection, null, sql, [], r => (r.Str("collector_id"), map(r)), cancellationToken))
        {
            if (!grouped.TryGetValue(collectorId, out List<T>? list))
            {
                grouped[collectorId] = list = [];
            }

            list.Add(item);
        }

        return grouped;
    }

    private static Task<Dictionary<string, List<SourceReport>>> ReadAllSourcesAsync(
        SqliteConnection connection, CancellationToken cancellationToken) =>
        QueryGroupedByCollectorAsync(connection, "SELECT * FROM collector_sources ORDER BY collector_id, source_id;", MapSource, cancellationToken);

    private static Task<Dictionary<string, List<OutputReport>>> ReadAllOutputsAsync(
        SqliteConnection connection, CancellationToken cancellationToken) =>
        QueryGroupedByCollectorAsync(connection, "SELECT * FROM collector_outputs ORDER BY collector_id, output_id;", MapOutput, cancellationToken);

    private static Task<Dictionary<string, List<BackgroundJobStatus>>> ReadAllJobsAsync(
        SqliteConnection connection, CancellationToken cancellationToken) =>
        QueryGroupedByCollectorAsync(connection, "SELECT * FROM collector_jobs ORDER BY collector_id, job_id;", MapJob, cancellationToken);

    private static async Task<Dictionary<string, DesiredPrivacyProfile>> ReadAllDesiredPrivacyProfilesAsync(
        SqliteConnection connection, CancellationToken cancellationToken) =>
        (await QueryListAsync(
            connection, null, "SELECT id, profile_id, version, content_hash FROM privacy_profile_versions;", [],
            r => new DesiredPrivacyProfile(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3)),
            cancellationToken)).ToDictionary(p => p.VersionId, StringComparer.Ordinal);

    private static async Task<IReadOnlyList<SourceReport>> ReadSourcesAsync(
        SqliteConnection connection, string collectorId, CancellationToken cancellationToken) =>
        await QueryListAsync(
            connection, null, "SELECT * FROM collector_sources WHERE collector_id = $id ORDER BY source_id;",
            [("$id", collectorId)], MapSource, cancellationToken);

    private static async Task<IReadOnlyList<BackgroundJobStatus>> ReadJobsAsync(
        SqliteConnection connection, string collectorId, CancellationToken cancellationToken) =>
        await QueryListAsync(
            connection, null, "SELECT * FROM collector_jobs WHERE collector_id = $id ORDER BY job_id;",
            [("$id", collectorId)], MapJob, cancellationToken);

    private static async Task ReplaceJobsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string collectorId,
        IReadOnlyList<BackgroundJobStatus> jobs,
        CancellationToken cancellationToken)
    {
        await CommandAsync(
            connection,
            transaction,
            "DELETE FROM collector_jobs WHERE collector_id = $id;",
            [("$id", collectorId)],
            cancellationToken);
        foreach (BackgroundJobStatus job in jobs)
        {
            await CommandAsync(
                connection,
                transaction,
                """
                INSERT INTO collector_jobs (
                    collector_id, job_id, schedule, last_run_at, last_state, next_run_at)
                VALUES ($collector, $id, $schedule, $last, $state, $next);
                """,
                [
                    ("$collector", collectorId),
                    ("$id", job.Id),
                    ("$schedule", job.Schedule),
                    ("$last", job.LastRunAt is null ? null : Format(job.LastRunAt.Value)),
                    ("$state", job.LastState),
                    ("$next", job.NextRunAt is null ? null : Format(job.NextRunAt.Value))
                ],
                cancellationToken);
        }
    }

    private static void ValidateHeartbeat(CollectorHeartbeat heartbeat)
    {
        if (!ValidText(heartbeat.Version, 128)
            || !ValidText(heartbeat.ConfigurationHash, 256)
            || !ValidText(heartbeat.PolicyHash, 256)
            || !ValidText(heartbeat.DeliveryStatus, 64)
            || heartbeat.QueueDepth is < 0 or > MaximumReportedCount
            || !ValidReports(heartbeat.Sources, heartbeat.Outputs)
            || heartbeat.Jobs is { Count: > 50 }
            || heartbeat.Ledger is { } ledger && (ledger.Sequence < 0 || !ValidText(ledger.Hash, 128))
            || heartbeat.DeadLettered is < 0 or > MaximumReportedCount
            || heartbeat.PrivacyProfileHash is { } privacyProfileHash && !IsPrivacyProfileHash(privacyProfileHash)
            || !ValidHeartbeatV2(heartbeat)
            || !ValidRedactions(heartbeat.Redactions)
            || !ValidPipeline(heartbeat.Pipeline)
            || !ValidActivity(heartbeat.Activity)
            || (heartbeat.Jobs?.Any(job =>
                job is null
                || !ValidText(job.Id, 128)
                || !ValidText(job.Schedule, 128)
                || (job.LastState is not null && !ValidText(job.LastState, 64))) ?? false))
        {
            throw new ArgumentException("Collector heartbeat is invalid.", nameof(heartbeat));
        }
    }

    private static bool ValidPipeline(PipelineReport? pipeline)
    {
        if (pipeline is null)
        {
            return true;
        }

        if (pipeline.EventsIn is < 0 or > MaximumReportedCount
            || pipeline.EventsQueued is < 0 or > MaximumReportedCount
            || pipeline.Duplicates is < 0 or > MaximumReportedCount
            || pipeline.Suppressed is < 0 or > MaximumReportedCount
            || pipeline.BytesIn < 0
            || pipeline.BytesQueued < 0
            || pipeline.Rows is { Count: > MaximumPipelineRows })
        {
            return false;
        }

        if (pipeline.Rows is null)
        {
            return true;
        }

        foreach (PipelineRowReport? row in pipeline.Rows)
        {
            if (row is null
                || !ValidText(row.Stage, 64)
                || !ValidText(row.PolicyId, 128)
                || !ValidText(row.Action, 64)
                || row.Events is < 0 or > MaximumReportedCount
                || row.Queued is < 0 or > MaximumReportedCount
                || row.Duplicates is < 0 or > MaximumReportedCount
                || row.Suppressed is < 0 or > MaximumReportedCount
                || row.BytesIn < 0
                || row.BytesQueued < 0)
            {
                return false;
            }
        }

        return true;
    }

    private static bool ValidActivity(IReadOnlyList<SourceActivityReport>? activity)
    {
        if (activity is null)
        {
            return true;
        }

        if (activity.Count > MaximumActivitySources)
        {
            return false;
        }

        foreach (SourceActivityReport? item in activity)
        {
            if (item is null
                || !ValidText(item.Application, 128)
                || !ValidText(item.Environment, 64)
                || item.EventCount is < 0 or > MaximumReportedCount)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Marks active collectors that have not reported since <paramref name="staleBefore"/>
    /// as stale and audits each transition once. A later heartbeat restores its status.
    /// </summary>
    public Task<int> MarkStaleAsync(
        DateTimeOffset staleBefore,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        InTransactionAsync(async (connection, transaction) =>
        {
            List<string> stale = await QueryListAsync(
                connection,
                transaction,
                """
                SELECT id FROM collectors
                WHERE status IN ('Active', 'Approved')
                  AND last_seen_at < $stale_before
                  AND delivery_status <> 'stale'
                ORDER BY id;
                """,
                [("$stale_before", Format(staleBefore))],
                r => r.GetString(0),
                cancellationToken);
            foreach (string collectorId in stale)
            {
                await CommandAsync(
                    connection,
                    transaction,
                    "UPDATE collectors SET delivery_status = 'stale' WHERE id = $id;",
                    [("$id", collectorId)],
                    cancellationToken);
                await InsertAuditAsync(
                    connection,
                    transaction,
                    "collector.stale",
                    collectorId,
                    SystemActorId,
                    SystemActorName,
                    now,
                    cancellationToken);
            }

            return stale.Count;
        }, cancellationToken);

    /// <summary>
    /// Sets the policy bundle hash a collector is expected to run. Heartbeats then show the
    /// collector as in sync or drifted. Null clears the expectation.
    /// </summary>
    public async Task<CollectorRecord?> SetDesiredPolicyAsync(
        string collectorId,
        string? policyHash,
        string reason,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (!ValidText(reason, 500))
        {
            throw new ArgumentException("A reason of 1–500 characters is required.", nameof(reason));
        }

        if (policyHash is not null
            && (!ValidText(policyHash, 256)
                || !policyHash.StartsWith("sha256:", StringComparison.Ordinal)
                || policyHash.Any(char.IsWhiteSpace)))
        {
            throw new ArgumentException("Policy hash must be a sha256: value.", nameof(policyHash));
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        int changed = await CommandAsync(
            connection,
            transaction,
            "UPDATE collectors SET desired_policy_hash = $hash WHERE id = $id;",
            [("$hash", policyHash), ("$id", collectorId)],
            cancellationToken);
        if (changed == 0)
        {
            return null;
        }

        await InsertAuditAsync(
            connection, transaction, "collector.desired-policy-set", collectorId,
            actorObjectId, actorName, now, cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return await GetAsync(collectorId, cancellationToken);
    }

    /// <summary>
    /// Suspends approved or active collectors that have not reported for the inactivity
    /// window, so a forgotten machine identity cannot resume sending unnoticed. An
    /// administrator reinstates it explicitly.
    /// </summary>
    public Task<int> SuspendInactiveAsync(
        DateTimeOffset inactiveBefore,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        InTransactionAsync(async (connection, transaction) =>
        {
            List<string> inactive = await QueryListAsync(
                connection,
                transaction,
                """
                SELECT id FROM collectors
                WHERE status IN ('Active', 'Approved') AND last_seen_at < $before
                ORDER BY id;
                """,
                [("$before", Format(inactiveBefore))],
                r => r.GetString(0),
                cancellationToken);
            foreach (string collectorId in inactive)
            {
                await CommandAsync(
                    connection,
                    transaction,
                    "UPDATE collectors SET status = 'Suspended' WHERE id = $id;",
                    [("$id", collectorId)],
                    cancellationToken);
                await InsertAuditAsync(
                    connection, transaction, "collector.suspended-inactive", collectorId,
                    SystemActorId, SystemActorName, now, cancellationToken);
            }

            return inactive.Count;
        }, cancellationToken);

    private static async Task<bool> LedgerRegressedAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string collectorId,
        LedgerReport ledger,
        CancellationToken cancellationToken)
    {
        (long Sequence, string Hash)? witnessed = await QueryFirstOrDefaultAsync<(long, string)?>(
            connection, transaction,
            "SELECT ledger_sequence, ledger_hash FROM collectors WHERE id = $id AND ledger_sequence IS NOT NULL;",
            [("$id", collectorId)],
            r => (r.GetInt64(0), r.GetString(1)),
            cancellationToken);
        return witnessed is { } w
            && (ledger.Sequence < w.Sequence
                || (ledger.Sequence == w.Sequence && !string.Equals(ledger.Hash, w.Hash, StringComparison.Ordinal)));
    }

    private static async Task AddColumnIfMissingAsync(
        SqliteConnection connection,
        string table,
        string column,
        string definition,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand info = connection.CreateCommand();
        info.CommandText = $"SELECT 1 FROM pragma_table_info('{table}') WHERE name = $column;";
        info.Parameters.AddWithValue("$column", column);
        if (await info.ExecuteScalarAsync(cancellationToken) is not null)
        {
            return;
        }

        await ExecuteAsync(connection, $"ALTER TABLE {table} ADD COLUMN {column} {definition};", cancellationToken);
    }

    /// <summary>Records an operator action that is not a collector state change.</summary>
    public Task RecordAuditAsync(
        string action,
        string targetType,
        string targetId,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        string? justification = null) =>
        InTransactionAsync((conn, tx) => InsertAuditAsync(
            conn, tx, action, targetId, actorObjectId, actorName, now, cancellationToken,
            targetType, justification: justification), cancellationToken);

    public const string SystemActorId = "bower.background-jobs";
    public const string SystemActorName = "Bower background jobs";

    private static async Task<IReadOnlyList<OutputReport>> ReadOutputsAsync(
        SqliteConnection connection,
        string collectorId,
        CancellationToken cancellationToken) =>
        await QueryListAsync(
            connection, null, "SELECT * FROM collector_outputs WHERE collector_id = $id ORDER BY output_id;",
            [("$id", collectorId)], MapOutput, cancellationToken);

    private static async Task ReplaceReportsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string collectorId,
        IReadOnlyList<SourceReport> sources,
        IReadOnlyList<OutputReport> outputs,
        CancellationToken cancellationToken)
    {
        await CommandAsync(
            connection,
            transaction,
            "DELETE FROM collector_sources WHERE collector_id = $id;",
            [("$id", collectorId)],
            cancellationToken);
        foreach (SourceReport source in sources)
        {
            await CommandAsync(
                connection,
                transaction,
                """
                INSERT INTO collector_sources (
                    collector_id, source_id, type, status, lag_seconds, last_event_at)
                VALUES ($collector, $id, $type, $status, $lag, $last);
                """,
                [
                    ("$collector", collectorId),
                    ("$id", source.Id),
                    ("$type", source.Type),
                    ("$status", source.Status),
                    ("$lag", source.LagSeconds),
                    ("$last", source.LastEventAt is null ? null : Format(source.LastEventAt.Value))
                ],
                cancellationToken);
        }

        await CommandAsync(
            connection,
            transaction,
            "DELETE FROM collector_outputs WHERE collector_id = $id;",
            [("$id", collectorId)],
            cancellationToken);
        foreach (OutputReport output in outputs)
        {
            await CommandAsync(
                connection,
                transaction,
                """
                INSERT INTO collector_outputs (
                    collector_id, output_id, type, status, last_acknowledged_at, last_error_code)
                VALUES ($collector, $id, $type, $status, $last, $error);
                """,
                [
                    ("$collector", collectorId),
                    ("$id", output.Id),
                    ("$type", output.Type),
                    ("$status", output.Status),
                    ("$last", output.LastAcknowledgedAt is null
                        ? null
                        : Format(output.LastAcknowledgedAt.Value)),
                    ("$error", output.LastErrorCode)
                ],
                cancellationToken);
        }
    }

    private static void ValidateRegistration(CollectorRegistration registration)
    {
        if (!ValidText(registration.CollectorId, 128) ||
            !ValidText(registration.MachineName, 256) ||
            !ValidText(registration.Environment, 128) ||
            !ValidText(registration.Version, 128) ||
            !ValidText(registration.ConfigurationHash, 256) ||
            !ValidText(registration.PolicyHash, 256) ||
            !ValidReports(registration.Sources, registration.Outputs))
        {
            throw new ArgumentException("Collector registration is invalid.", nameof(registration));
        }
    }

    public const long MaximumReportedCount = 1_000_000_000_000;

    private static bool ValidText(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl)
        && !HttpDurableIngestClient.HasUnpairedSurrogate(value);

    private static bool ValidReports(IReadOnlyList<SourceReport>? sources, IReadOnlyList<OutputReport>? outputs) =>
        sources is { Count: <= 250 } && outputs is { Count: <= 50 }
        && sources.All(source => source is not null && ValidText(source.Id, 128)
            && ValidText(source.Type, 128) && ValidText(source.Status, 64)
            && source.LagSeconds is not (< 0 or > MaximumReportedCount))
        && outputs.All(output => output is not null && ValidText(output.Id, 128)
            && ValidText(output.Type, 128) && ValidText(output.Status, 64)
            && (output.LastErrorCode is null || ValidText(output.LastErrorCode, 128)))
        && sources.Select(source => source.Id).Distinct(StringComparer.Ordinal).Count() == sources.Count
        && outputs.Select(output => output.Id).Distinct(StringComparer.Ordinal).Count() == outputs.Count;

    private static async Task InsertAuditAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string action,
        string targetId,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken,
        string targetType = "collector",
        string? initiatedByObjectId = null,
        string? initiatedByName = null,
        string? justification = null)
    {
        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO management_audit (
                id, action, target_type, target_id, actor_object_id, actor_name, occurred_at,
                initiated_by_object_id, initiated_by_name, justification)
            VALUES ($id, $action, $target_type, $target, $actor, $name, $occurred, $initiated_by, $initiated_name, $justification);
            """,
            [
                ("$id", Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)),
                ("$action", action),
                ("$target_type", targetType),
                ("$target", targetId),
                ("$actor", actorObjectId),
                ("$name", actorName),
                ("$occurred", Format(now)),
                ("$initiated_by", initiatedByObjectId),
                ("$initiated_name", initiatedByName),
                ("$justification", justification)
            ],
            cancellationToken);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        SqliteConnection connection = new(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await ExecuteAsync(
            connection,
            "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;",
            cancellationToken);
        return connection;
    }

    private static async Task ExecuteAsync(
        SqliteConnection connection,
        string sql,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<int> CommandAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        IReadOnlyList<(string Name, object? Value)> parameters,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach ((string name, object? value) in parameters)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static Task<int> CommandAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        CancellationToken cancellationToken) =>
        CommandAsync(connection, transaction, sql, [], cancellationToken);

    private static async Task<string?> ScalarAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        (string Name, object? Value) parameter,
        CancellationToken cancellationToken) =>
        await ScalarAsync(connection, transaction, sql, [parameter], cancellationToken);

    private static async Task<string?> ScalarAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sql,
        (string Name, object? Value) first,
        (string Name, object? Value) second,
        CancellationToken cancellationToken) =>
        await ScalarAsync(connection, transaction, sql, [first, second], cancellationToken);

    private static async Task<string?> ScalarAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string sql,
        IReadOnlyList<(string Name, object? Value)> parameters,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach ((string name, object? value) in parameters)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        object? scalarResult = await command.ExecuteScalarAsync(cancellationToken);
        return scalarResult is null or DBNull
            ? null
            : Convert.ToString(scalarResult, CultureInfo.InvariantCulture);
    }

    private static string Format(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    private static DateTimeOffset Parse(string value) =>
        DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

    private async Task<T> InTransactionAsync<T>(
        Func<SqliteConnection, SqliteTransaction, Task<T>> action,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        T result = await action(connection, transaction);
        await transaction.CommitAsync(cancellationToken);
        return result;
    }

    private async Task InTransactionAsync(
        Func<SqliteConnection, SqliteTransaction, Task> action,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        await action(connection, transaction);
        await transaction.CommitAsync(cancellationToken);
    }

    private async Task<List<T>> QueryListAsync<T>(
        string sql,
        IReadOnlyList<(string Name, object? Value)> parameters,
        Func<SqliteDataReader, T> map,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        return await QueryListAsync(connection, null, sql, parameters, map, cancellationToken);
    }

    private static async Task<List<T>> QueryListAsync<T>(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string sql,
        IReadOnlyList<(string Name, object? Value)> parameters,
        Func<SqliteDataReader, T> map,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach ((string name, object? value) in parameters)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        List<T> items = [];
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            items.Add(map(reader));
        }

        return items;
    }

    private async Task<T?> QueryFirstOrDefaultAsync<T>(
        string sql,
        IReadOnlyList<(string Name, object? Value)> parameters,
        Func<SqliteDataReader, T> map,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        return await QueryFirstOrDefaultAsync(connection, null, sql, parameters, map, cancellationToken);
    }

    private static async Task<T?> QueryFirstOrDefaultAsync<T>(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string sql,
        IReadOnlyList<(string Name, object? Value)> parameters,
        Func<SqliteDataReader, T> map,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach ((string name, object? value) in parameters)
        {
            command.Parameters.AddWithValue(name, value ?? DBNull.Value);
        }

        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? map(reader) : default;
    }
}

internal static class SqliteDataReaderExtensions
{
    public static string Str(this SqliteDataReader r, string col) => r.GetString(r.GetOrdinal(col));

    public static string? NullStr(this SqliteDataReader r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? null : r.GetString(i);
    }

    public static int Int(this SqliteDataReader r, string col) => r.GetInt32(r.GetOrdinal(col));

    public static int? NullInt(this SqliteDataReader r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? null : r.GetInt32(i);
    }

    public static long Long(this SqliteDataReader r, string col) => r.GetInt64(r.GetOrdinal(col));

    public static long? NullLong(this SqliteDataReader r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? null : r.GetInt64(i);
    }

    public static bool Bool(this SqliteDataReader r, string col) => r.GetInt64(r.GetOrdinal(col)) != 0;

    public static DateTimeOffset Date(this SqliteDataReader r, string col) =>
        DateTimeOffset.Parse(r.GetString(r.GetOrdinal(col)), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);

    public static DateTimeOffset? NullDate(this SqliteDataReader r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i)
            ? null
            : DateTimeOffset.Parse(r.GetString(i), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
    }
}

/// <summary>A recorded heartbeat: the collector record, commands to deliver and acknowledged result ids.</summary>
public sealed record HeartbeatExchange(
    CollectorRecord Record,
    IReadOnlyList<SignedCollectorCommand> Commands,
    IReadOnlyList<string> AcknowledgedResults);

public sealed class CollectorIdentityConflictException(string collectorId)
    : InvalidOperationException($"Collector '{collectorId}' is bound to another identity.");

public sealed class CollectorStateException(string collectorId, string state)
    : InvalidOperationException($"Collector '{collectorId}' cannot perform this operation while {state}.");
