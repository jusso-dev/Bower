using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

namespace Bower.Management.Api;

/// <summary>
/// Audited alert mutes and outbound notification deduplication state.
/// Every mute and unmute writes an audit row in the same SQLite transaction.
/// </summary>
public sealed partial class ManagementStore
{
    public const int MinimumMuteMinutes = 15;
    public const int MaximumMuteMinutes = 43_200; // 30 days
    public const int DefaultMuteMinutes = 240; // 4 hours
    private const string AlertMuteTargetType = "alert-mute";

    private static Task InitializeAlertsAsync(SqliteConnection connection, CancellationToken cancellationToken) =>
        ExecuteAsync(
            connection,
            """
            CREATE TABLE IF NOT EXISTS alert_mutes (
                id TEXT PRIMARY KEY,
                condition_id TEXT NOT NULL,
                collector_id TEXT NULL,
                reason TEXT NOT NULL,
                muted_by_object_id TEXT NOT NULL,
                muted_by_name TEXT NOT NULL,
                muted_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                unmuted_at TEXT NULL,
                unmuted_by_object_id TEXT NULL,
                unmuted_by_name TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_alert_mutes_active
                ON alert_mutes(condition_id, expires_at);

            CREATE TABLE IF NOT EXISTS alert_notification_state (
                dedup_key TEXT PRIMARY KEY,
                condition_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                last_sent_at TEXT NOT NULL,
                resolved_at TEXT NULL,
                send_count INTEGER NOT NULL DEFAULT 1
            );
            """,
            cancellationToken);

    public async Task<AlertMuteRecord> MuteAlertAsync(
        string conditionId,
        string? collectorId,
        int durationMinutes,
        string? reason,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        if (!AlertCatalogue.IsKnownCondition(conditionId))
        {
            throw new ArgumentException("Unknown alert condition.", nameof(conditionId));
        }

        if (durationMinutes is < MinimumMuteMinutes or > MaximumMuteMinutes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(durationMinutes),
                $"Mute duration must be between {MinimumMuteMinutes} and {MaximumMuteMinutes} minutes.");
        }

        string trimmedReason = RequireText(reason, nameof(reason));
        string? trimmedCollector = string.IsNullOrWhiteSpace(collectorId) ? null : collectorId.Trim();
        if (trimmedCollector is { Length: > 128 }
            || (trimmedCollector is not null && (trimmedCollector.Any(char.IsControl) || HttpDurableIngestClient.HasUnpairedSurrogate(trimmedCollector))))
        {
            throw new ArgumentException("Collector id must be at most 128 valid non-control characters.", nameof(collectorId));
        }

        string id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        DateTimeOffset expiresAt = now.AddMinutes(durationMinutes);

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO alert_mutes (
                id, condition_id, collector_id, reason,
                muted_by_object_id, muted_by_name, muted_at, expires_at)
            VALUES ($id, $condition, $collector, $reason, $actor, $actor_name, $now, $expires);
            """,
            [
                ("$id", id),
                ("$condition", conditionId),
                ("$collector", trimmedCollector),
                ("$reason", trimmedReason),
                ("$actor", actorObjectId),
                ("$actor_name", actorName),
                ("$now", Format(now)),
                ("$expires", Format(expiresAt))
            ],
            cancellationToken);

        await InsertAuditAsync(
            connection,
            transaction,
            "alert.muted",
            trimmedCollector is null ? conditionId : $"{conditionId}:{trimmedCollector}",
            actorObjectId,
            actorName,
            now,
            cancellationToken,
            AlertMuteTargetType);

        await transaction.CommitAsync(cancellationToken);
        return new AlertMuteRecord(
            id, conditionId, trimmedCollector, trimmedReason, actorObjectId, actorName, now, expiresAt, null, null);
    }

    internal async Task<AlertMuteRecord?> UnmuteAlertAsync(
        string id,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        AlertMuteRecord? existing = await ReadAlertMuteAsync(connection, transaction, id, cancellationToken);
        if (existing is null)
        {
            return null;
        }

        if (existing.UnmutedAt is null)
        {
            await CommandAsync(
                connection,
                transaction,
                """
                UPDATE alert_mutes
                SET unmuted_at = $now,
                    unmuted_by_object_id = $actor,
                    unmuted_by_name = $actor_name
                WHERE id = $id;
                """,
                [
                    ("$now", Format(now)),
                    ("$actor", actorObjectId),
                    ("$actor_name", actorName),
                    ("$id", id)
                ],
                cancellationToken);

            await InsertAuditAsync(
                connection,
                transaction,
                "alert.unmuted",
                existing.CollectorId is null ? existing.ConditionId : $"{existing.ConditionId}:{existing.CollectorId}",
                actorObjectId,
                actorName,
                now,
                cancellationToken,
                AlertMuteTargetType);
        }

        await transaction.CommitAsync(cancellationToken);
        return existing with { UnmutedAt = existing.UnmutedAt ?? now, UnmutedByName = existing.UnmutedByName ?? actorName };
    }

    internal Task<List<AlertMuteRecord>> ListActiveMutesAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        QueryListAsync(
            "SELECT * FROM alert_mutes WHERE unmuted_at IS NULL AND expires_at > $now ORDER BY muted_at DESC;",
            [("$now", Format(now))],
            MapAlertMute,
            cancellationToken);

    internal async Task<bool> ShouldSendAlertNotificationAsync(
        string dedupKey,
        TimeSpan dedupWindow,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        (DateTimeOffset LastSent, bool Resolved)? state = await QueryFirstOrDefaultAsync<(DateTimeOffset, bool)?>(
            "SELECT last_sent_at, resolved_at FROM alert_notification_state WHERE dedup_key = $key;",
            [("$key", dedupKey)],
            r => (Parse(r.GetString(0)), !r.IsDBNull(1)),
            cancellationToken);
        return state is not { } row || row.Resolved || now - row.LastSent >= dedupWindow;
    }

    internal Task RecordAlertNotificationSentAsync(
        string dedupKey,
        string conditionId,
        string severity,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        InTransactionAsync(async (connection, transaction) =>
        {
            await CommandAsync(
                connection,
                transaction,
                """
                INSERT INTO alert_notification_state (dedup_key, condition_id, severity, last_sent_at, resolved_at, send_count)
                VALUES ($key, $condition, $severity, $now, NULL, 1)
                ON CONFLICT(dedup_key) DO UPDATE SET
                    severity = excluded.severity,
                    last_sent_at = excluded.last_sent_at,
                    resolved_at = NULL,
                    send_count = alert_notification_state.send_count + 1;
                """,
                [("$key", dedupKey), ("$condition", conditionId), ("$severity", severity), ("$now", Format(now))],
                cancellationToken);
            await InsertAuditAsync(
                connection, transaction, "alert.notification-sent", dedupKey, "system",
                "Bower Alert Notifier", now, cancellationToken, "alert-notification");
        }, cancellationToken);

    internal Task ResolveClearedAlertNotificationsAsync(
        IReadOnlySet<string> activeDedupKeys,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        InTransactionAsync(async (connection, transaction) =>
        {
            List<string> openKeys = await QueryListAsync(
                connection, transaction,
                "SELECT dedup_key FROM alert_notification_state WHERE resolved_at IS NULL;",
                [], r => r.GetString(0), cancellationToken);
            foreach (string key in openKeys)
            {
                if (!activeDedupKeys.Contains(key))
                {
                    await CommandAsync(
                        connection, transaction,
                        "UPDATE alert_notification_state SET resolved_at = $now WHERE dedup_key = $key;",
                        [("$now", Format(now)), ("$key", key)],
                        cancellationToken);
                }
            }
        }, cancellationToken);

    private static Task<AlertMuteRecord?> ReadAlertMuteAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string id,
        CancellationToken cancellationToken) =>
        QueryFirstOrDefaultAsync(
            connection, transaction, "SELECT * FROM alert_mutes WHERE id = $id;", [("$id", id)], MapAlertMute, cancellationToken);

    private static AlertMuteRecord MapAlertMute(SqliteDataReader reader) =>
        new(
            reader.Str("id"),
            reader.Str("condition_id"),
            reader.NullStr("collector_id"),
            reader.Str("reason"),
            reader.Str("muted_by_object_id"),
            reader.Str("muted_by_name"),
            reader.Date("muted_at"),
            reader.Date("expires_at"),
            reader.NullDate("unmuted_at"),
            reader.NullStr("unmuted_by_name"));
}
