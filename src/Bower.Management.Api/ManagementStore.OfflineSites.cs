using Bower.Evidence;
using Microsoft.Data.Sqlite;

namespace Bower.Management.Api;

/// <summary>Thrown when an offline site import bundle breaks sequence or hash-chain continuity.</summary>
public sealed class OfflineBundleChainException(string message) : InvalidOperationException(message);

public sealed partial class ManagementStore
{
    public async Task<IReadOnlySet<string>> OfflineSiteCollectorsAsync(CancellationToken cancellationToken) =>
        (await QueryListAsync("SELECT id FROM collectors WHERE is_offline_site = 1;", [], r => r.GetString(0), cancellationToken))
            .ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// Records a verified metadata-only offline site status report from an air-gapped export
    /// bundle. Enforces monotonic bundle sequence and hash-chain continuity (rejecting replay
    /// or skipped bundles), checks ledger witness regression, marks the collector as an offline
    /// site, and writes an audit row. Never receives or stores event payloads.
    /// </summary>
    public async Task<CollectorRecord> ImportOfflineSiteReportAsync(
        OfflineSiteReportDocument report,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (string.IsNullOrWhiteSpace(report.CollectorId)
            || report.BundleSequence < 1
            || report.LedgerSequence < 0
            || report.EventCount < 0
            || report.QueueDepth < 0
            || report.DeadLettered < 0
            || !IsSafeOfflineField(report.BundleId, required: true)
            || !IsSafeOfflineField(report.CollectorId, required: true, maxLength: 128)
            || !IsSafeOfflineField(report.MachineName, required: true)
            || !IsSafeOfflineField(report.Environment, required: true, maxLength: 128)
            || !IsSafeOfflineField(report.Version, required: true, maxLength: 64)
            || !IsSafeOfflineField(report.PolicyHash, required: true)
            || !IsSafeOfflineField(report.PrivacyProfileHash, required: true)
            || !IsSafeOfflineField(report.PreviousBundleHash, required: false)
            || !IsSafeOfflineField(report.BundleHash, required: true)
            || !IsSafeOfflineField(report.LedgerHeadHash, required: true)
            || !IsSafeOfflineField(report.ExportedAt, required: true, maxLength: 64))
        {
            throw new ArgumentException("Offline report contains invalid metadata, negative counts or unsupported characters.");
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        long? lastSequence = null;
        string? lastHash = null;
        await using (SqliteCommand check = connection.CreateCommand())
        {
            check.Transaction = transaction;
            check.CommandText = "SELECT is_offline_site, status, last_bundle_sequence, last_bundle_hash FROM collectors WHERE id = $id;";
            check.Parameters.AddWithValue("$id", report.CollectorId);
            await using SqliteDataReader reader = await check.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                bool isOfflineSite = reader.GetInt64(0) != 0;
                string existingStatus = reader.GetString(1);
                if (!isOfflineSite)
                {
                    throw new OfflineBundleChainException(
                        $"Collector '{report.CollectorId}' is registered as an online collector and cannot be updated by offline import.");
                }

                if (existingStatus is "Suspended" or "Revoked" or "Rejected")
                {
                    throw new OfflineBundleChainException(
                        $"Offline collector '{report.CollectorId}' is {existingStatus} and cannot be reactivated by bundle import.");
                }

                if (!reader.IsDBNull(2)) lastSequence = reader.GetInt64(2);
                if (!reader.IsDBNull(3)) lastHash = reader.GetString(3);
            }
        }

        if (lastSequence is { } existingSeq)
        {
            if (report.BundleSequence <= existingSeq)
            {
                throw new OfflineBundleChainException(
                    $"Bundle sequence {report.BundleSequence} is not newer than already-imported sequence {existingSeq}.");
            }

            if (report.BundleSequence != existingSeq + 1)
            {
                throw new OfflineBundleChainException(
                    $"Bundle sequence gap: expected {existingSeq + 1}, received {report.BundleSequence}.");
            }

            if (lastHash is not null && !string.Equals(report.PreviousBundleHash, lastHash, StringComparison.Ordinal))
            {
                throw new OfflineBundleChainException(
                    "Bundle previousBundleHash does not match the last imported bundle hash.");
            }
        }

        LedgerReport ledger = new(report.LedgerSequence, report.LedgerHeadHash);
        string deliveryStatus = "healthy";
        if (await LedgerRegressedAsync(connection, transaction, report.CollectorId, ledger, cancellationToken))
        {
            deliveryStatus = "ledger-regression";
            await InsertAuditAsync(
                connection, transaction, "collector.ledger-regression", report.CollectorId,
                actorObjectId, actorName, now, cancellationToken);
        }

        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO collectors (
                id, machine_name, environment, version, status, principal_object_id,
                first_seen_at, last_seen_at, configuration_hash, policy_hash,
                queue_depth, delivery_status, dead_lettered, reported_privacy_profile_hash,
                ledger_sequence, ledger_hash, is_offline_site, last_bundle_sequence, last_bundle_hash)
            VALUES (
                $id, $machine, $environment, $version, 'Active', $principal,
                $now, $now, 'air-gapped', $policy,
                $queue, $delivery, $dlq, $privacy,
                $ledger_seq, $ledger_hash, 1, $bundle_seq, $bundle_hash)
            ON CONFLICT(id) DO UPDATE SET
                machine_name = excluded.machine_name,
                environment = excluded.environment,
                version = excluded.version,
                status = 'Active',
                last_seen_at = excluded.last_seen_at,
                policy_hash = excluded.policy_hash,
                queue_depth = excluded.queue_depth,
                delivery_status = excluded.delivery_status,
                dead_lettered = excluded.dead_lettered,
                reported_privacy_profile_hash = excluded.reported_privacy_profile_hash,
                ledger_sequence = CASE WHEN excluded.delivery_status = 'ledger-regression' THEN collectors.ledger_sequence ELSE excluded.ledger_sequence END,
                ledger_hash = CASE WHEN excluded.delivery_status = 'ledger-regression' THEN collectors.ledger_hash ELSE excluded.ledger_hash END,
                is_offline_site = 1,
                last_bundle_sequence = excluded.last_bundle_sequence,
                last_bundle_hash = excluded.last_bundle_hash;
            """,
            [
                ("$id", report.CollectorId),
                ("$machine", report.MachineName),
                ("$environment", report.Environment),
                ("$version", report.Version),
                ("$principal", $"offline:{report.CollectorId}"),
                ("$now", Format(now)),
                ("$policy", report.PolicyHash),
                ("$queue", report.QueueDepth),
                ("$delivery", deliveryStatus),
                ("$dlq", report.DeadLettered),
                ("$privacy", report.PrivacyProfileHash),
                ("$ledger_seq", report.LedgerSequence),
                ("$ledger_hash", report.LedgerHeadHash),
                ("$bundle_seq", report.BundleSequence),
                ("$bundle_hash", report.BundleHash)
            ],
            cancellationToken);

        await InsertAuditAsync(
            connection,
            transaction,
            "fleet.offline-bundle-imported",
            report.CollectorId,
            actorObjectId,
            actorName,
            now,
            cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return (await GetAsync(report.CollectorId, cancellationToken))!;
    }

    private static bool IsSafeOfflineField(string? value, bool required, int maxLength = 256)
    {
        if (string.IsNullOrEmpty(value))
        {
            return !required;
        }

        if ((required && string.IsNullOrWhiteSpace(value)) || value.Length > maxLength)
        {
            return false;
        }

        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsControl(current))
            {
                return false;
            }

            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return false;
                }

                index++;
            }
            else if (char.IsLowSurrogate(current))
            {
                return false;
            }
        }

        return true;
    }
}
