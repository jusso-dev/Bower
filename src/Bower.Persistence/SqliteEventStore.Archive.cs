using System.Text.Json;
using Bower.Abstractions;
using Microsoft.Data.Sqlite;

namespace Bower.Persistence;

public sealed partial class SqliteEventStore
{
    /// <summary>
    /// Stored events and dead-letter purge evidence records with their ledger entries, in
    /// ledger order, after <paramref name="afterSequence"/>. Purged event entries have no
    /// payload and are skipped, so a gap in the returned sequences means events were purged
    /// before they were archived.
    /// </summary>
    public async Task<IReadOnlyList<LedgerEvent>> ReadLedgerEventsAsync(
        long afterSequence,
        int maximumCount,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(afterSequence);
        if (maximumCount is < 1 or > 100_000)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumCount));
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        // Include dead-letter purge evidence rows so QueueArchive maintains a contiguous
        // sequence across dead-letter retention purges without creating an un-archivable gap.
        command.CommandText =
            """
            SELECT sequence, event_id, payload, received_at, chain_hash,
                   purged_count, oldest_received_at, newest_received_at, reason_counts_json
            FROM (
                SELECT l.sequence, l.event_id, e.payload AS payload, l.received_at, l.chain_hash,
                       NULL AS purged_count, NULL AS oldest_received_at, NULL AS newest_received_at, NULL AS reason_counts_json
                FROM queue_ledger l
                JOIN queue_events_v5 e ON e.enqueue_sequence = l.sequence AND e.event_id = l.event_id
                WHERE l.sequence > $after AND l.purged_at IS NULL
                UNION ALL
                SELECT p.ledger_sequence AS sequence,
                       'dead-letter-purge:' || p.ledger_sequence AS event_id,
                       NULL AS payload,
                       p.purged_at AS received_at,
                       p.chain_hash AS chain_hash,
                       p.purged_count, p.oldest_received_at, p.newest_received_at, p.reason_counts_json
                FROM queue_dead_letter_purges p
                WHERE p.ledger_sequence > $after
            )
            ORDER BY sequence ASC
            LIMIT $maximum;
            """;
        command.Parameters.AddWithValue("$after", afterSequence);
        command.Parameters.AddWithValue("$maximum", maximumCount);

        List<LedgerEvent> rows = [];
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            long sequence = reader.GetInt64(0);
            string eventId = reader.GetString(1);
            string receivedAt = reader.GetString(3);
            string chainHash = reader.GetString(4);
            string payload;
            if (!reader.IsDBNull(2))
            {
                payload = reader.GetString(2);
            }
            else
            {
                SortedDictionary<string, int> reasons = JsonSerializer.Deserialize(
                    reader.GetString(8),
                    DeadLetterEvidenceJsonContext.Default.SortedDictionaryStringInt32) ?? [];
                payload = JsonSerializer.Serialize(
                    new DeadLetterPurgeLedgerPayload(
                        "dead_letter_purge",
                        receivedAt,
                        reader.GetInt32(5),
                        reader.GetString(6),
                        reader.GetString(7),
                        reasons),
                    DeadLetterEvidenceJsonContext.Default.DeadLetterPurgeLedgerPayload);
            }

            rows.Add(new LedgerEvent(sequence, eventId, payload, receivedAt, chainHash));
        }

        return rows;
    }

    /// <summary>
    /// Chain hash recorded at <paramref name="sequence"/>: a ledger entry, the end of a
    /// compacted retention segment or the anchor; the genesis hash for 0. Null when the
    /// ledger no longer holds that boundary.
    /// </summary>
    public async Task<string?> GetLedgerHashAtAsync(long sequence, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(sequence);
        if (sequence == 0)
        {
            return QueueLedger.GenesisHash();
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT chain_hash FROM queue_ledger WHERE sequence = $sequence
            UNION ALL SELECT chain_hash FROM queue_ledger_segments WHERE end_sequence = $sequence
            UNION ALL SELECT chain_hash FROM queue_ledger_anchor WHERE sequence = $sequence
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$sequence", sequence);
        return await command.ExecuteScalarAsync(cancellationToken) as string;
    }

    /// <summary>
    /// Ledger sequences of the events the archive-bounded
    /// <see cref="PurgeDeliveredAsync(DateTimeOffset, int, long, CancellationToken)"/> would
    /// remove next with the same arguments (same filter, order and limit).
    /// </summary>
    public async Task<IReadOnlyList<long>> ReadPurgeCandidateSequencesAsync(
        DateTimeOffset deliveredBefore,
        int maximumCount,
        long archivedThroughSequence,
        CancellationToken cancellationToken = default)
    {
        if (maximumCount is < 1 or > 100_000)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumCount));
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT enqueue_sequence
            FROM queue_events_v5
            WHERE state = $delivered
              AND acknowledgement IS NOT NULL
              AND delivered_at IS NOT NULL
              AND delivered_at < $delivered_before
              AND enqueue_sequence <= $archived_through
            ORDER BY delivered_at ASC
            LIMIT $maximum_count;
            """;
        command.Parameters.AddWithValue("$archived_through", archivedThroughSequence);
        command.Parameters.AddWithValue("$delivered", (int)QueueState.Delivered);
        command.Parameters.AddWithValue(
            "$delivered_before",
            deliveredBefore.ToUniversalTime().ToString(TimestampFormat, System.Globalization.CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$maximum_count", maximumCount);
        List<long> sequences = [];
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            sequences.Add(reader.GetInt64(0));
        }

        return sequences;
    }

    /// <summary>
    /// Highest chain hash boundary the ledger records at or below
    /// <paramref name="sequence"/> (entry, compacted segment end or anchor); null when none.
    /// Every sequence above it and up to <paramref name="sequence"/> has been purged.
    /// </summary>
    public async Task<LedgerHead?> GetLedgerBoundaryAtOrBelowAsync(long sequence, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(sequence);
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT sequence, chain_hash FROM (
                SELECT * FROM (SELECT sequence, chain_hash FROM queue_ledger
                    WHERE sequence <= $sequence ORDER BY sequence DESC LIMIT 1)
                UNION ALL SELECT * FROM (SELECT end_sequence, chain_hash FROM queue_ledger_segments
                    WHERE end_sequence <= $sequence ORDER BY end_sequence DESC LIMIT 1)
                UNION ALL SELECT sequence, chain_hash FROM queue_ledger_anchor WHERE sequence <= $sequence
            ) ORDER BY sequence DESC LIMIT 1;
            """;
        command.Parameters.AddWithValue("$sequence", sequence);
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) && !reader.IsDBNull(1)
            ? new LedgerHead(reader.GetInt64(0), reader.GetString(1))
            : null;
    }
}

/// <param name="ReceivedAt">Received time exactly as hashed into the ledger.</param>
public sealed record LedgerEvent(
    long Sequence,
    string EventId,
    string Payload,
    string ReceivedAt,
    string ChainHash);
