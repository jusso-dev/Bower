using System.Text;
using Bower.Abstractions;
using Bower.Persistence;
using Bower.UnitTests.PropertyTesting;
using Xunit;

namespace Bower.UnitTests.Properties;

/// <summary>
/// Stateful model-based property test for <see cref="SqliteEventStore"/> mined from queue bug fixes:
/// d27ada7 (transactional outstanding_payload_bytes accounting), 52a1351 (idempotent enqueue,
/// atomic verify, lease-fenced batched settlement), 562c3e6 (batch enqueue), 7b26f4f (undelivered-only
/// capacity &amp; retention purge), 39dcabc (capacity percentage clamp), e6f42d1 (duplicate replay).
/// </summary>
public sealed class SqliteQueueModelPropertyTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private enum OpKind
    {
        EnqueueNew,
        EnqueueDuplicate,
        Lease,
        AckCurrent,
        AckStale,
        RetryCurrent,
        DeadLetterCurrent,
        ReplayDeadLetters,
        PurgeDelivered,
        AdvanceClock,
        VerifyLedger
    }

    private sealed record QueueCmd(OpKind Kind, int Arg);

    private sealed class RowModel
    {
        public required string EventId { get; init; }
        public required string Fingerprint { get; init; }
        public required string Payload { get; init; }
        public required int PayloadBytes { get; init; }
        public QueueState State { get; set; }
        public string? ActiveToken { get; set; }
        public List<string> StaleTokens { get; } = [];
        public DateTimeOffset? LeaseUntil { get; set; }
        public DateTimeOffset? NextAttemptAt { get; set; }
        public DateTimeOffset? DeliveredAt { get; set; }
    }

    private sealed class QueueModel
    {
        public FakeClock Clock { get; } = new(TestEvents.Now);
        public Dictionary<string, RowModel> Rows { get; } = new(StringComparer.Ordinal);
        public int NextId { get; set; } = 1;
    }

    [Fact]
    public async Task SqliteEventStore_MatchesReferenceModelUnderRandomCommandsAndStaleLeaseFencing()
    {
        await Property.ModelAsync<QueueModel, SqliteEventStore, QueueCmd>(
            create: async () =>
            {
                SqliteTemporaryDirectory dir = new();
                QueueModel model = new();
                SqliteEventStore store = new(Path.Combine(dir.Path, "queue.db"), 1024 * 1024, model.Clock);
                await store.InitializeAsync(Cancellation);
                return (model, store, () =>
                {
                    dir.Dispose();
                    return ValueTask.CompletedTask;
                }
                );
            },
            nextCommand: (r, model) =>
            {
                OpKind kind = r.Pick<OpKind>(
                [
                    OpKind.EnqueueNew, OpKind.EnqueueNew, OpKind.EnqueueDuplicate,
                    OpKind.Lease, OpKind.Lease, OpKind.AckCurrent, OpKind.AckStale,
                    OpKind.RetryCurrent, OpKind.DeadLetterCurrent, OpKind.ReplayDeadLetters,
                    OpKind.PurgeDelivered, OpKind.AdvanceClock, OpKind.VerifyLedger
                ]);
                return new QueueCmd(kind, r.NextInt(1, 5));
            },
            executeAndAssert: async (model, store, cmd, cov) =>
            {
                switch (cmd.Kind)
                {
                    case OpKind.EnqueueNew:
                        {
                            string id = $"evt-{model.NextId++}";
                            string payload = $$"""{"eventId":"{{id}}","n":{{cmd.Arg}}}""";
                            string fp = $"sha256:fp-{id}";
                            EnqueueResult res = await store.EnqueueAsync(new QueuedEvent(id, fp, payload, model.Clock.UtcNow), Cancellation);
                            Assert.True(res.Enqueued);
                            Assert.False(res.Duplicate);
                            model.Rows[id] = new RowModel
                            {
                                EventId = id,
                                Fingerprint = fp,
                                Payload = payload,
                                PayloadBytes = Encoding.UTF8.GetByteCount(payload),
                                State = QueueState.Queued
                            };
                            cov.Hit("enqueue-new");
                            break;
                        }

                    case OpKind.EnqueueDuplicate when model.Rows.Count > 0:
                        {
                            RowModel existing = model.Rows.Values.ElementAt(cmd.Arg % model.Rows.Count);
                            EnqueueResult res = await store.EnqueueAsync(
                                new QueuedEvent(existing.EventId, existing.Fingerprint, existing.Payload, model.Clock.UtcNow),
                                Cancellation);
                            Assert.False(res.Enqueued);
                            Assert.True(res.Duplicate);
                            cov.Hit("enqueue-dup");
                            break;
                        }

                    case OpKind.Lease:
                        {
                            TimeSpan leaseDuration = TimeSpan.FromSeconds(10);
                            IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(cmd.Arg, leaseDuration, Cancellation);
                            foreach (QueuedEvent item in leased)
                            {
                                Assert.True(model.Rows.TryGetValue(item.EventId, out RowModel? row));
                                Assert.True(row.State is QueueState.Queued or QueueState.Retrying or QueueState.Uploading);
                                if (row.State == QueueState.Uploading)
                                {
                                    Assert.True(row.LeaseUntil <= model.Clock.UtcNow);
                                    if (row.ActiveToken is not null)
                                    {
                                        row.StaleTokens.Add(row.ActiveToken);
                                    }
                                }

                                row.State = QueueState.Uploading;
                                row.ActiveToken = item.LeaseToken;
                                row.LeaseUntil = model.Clock.UtcNow.Add(leaseDuration);
                                row.NextAttemptAt = null;
                            }

                            if (leased.Count > 0)
                            {
                                cov.Hit("lease");
                            }

                            break;
                        }

                    case OpKind.AckCurrent:
                        {
                            RowModel? target = model.Rows.Values.FirstOrDefault(r => r.State == QueueState.Uploading && r.ActiveToken is not null);
                            if (target is null)
                            {
                                break;
                            }

                            IReadOnlyList<string> notLeased = await store.MarkDeliveredBatchAsync(
                                [new DeliverySettlement(target.EventId, "ack-ok")],
                                new Dictionary<string, string> { [target.EventId] = target.ActiveToken! },
                                Cancellation);
                            Assert.Empty(notLeased);
                            target.State = QueueState.Delivered;
                            target.StaleTokens.Add(target.ActiveToken!);
                            target.ActiveToken = null;
                            target.LeaseUntil = null;
                            target.DeliveredAt = model.Clock.UtcNow;
                            cov.Hit("ack");
                            break;
                        }

                    case OpKind.AckStale:
                        {
                            RowModel? target = model.Rows.Values.FirstOrDefault(r => r.StaleTokens.Count > 0);
                            if (target is null)
                            {
                                break;
                            }

                            string stale = target.StaleTokens[0];
                            IReadOnlyList<string> notLeased = await store.MarkDeliveredBatchAsync(
                                [new DeliverySettlement(target.EventId, "stale-ack")],
                                new Dictionary<string, string> { [target.EventId] = stale },
                                Cancellation);
                            // Stale token MUST be fenced and rejected.
                            Assert.Contains(target.EventId, notLeased);
                            cov.Hit("ack-stale-fenced");
                            break;
                        }

                    case OpKind.RetryCurrent:
                        {
                            RowModel? target = model.Rows.Values.FirstOrDefault(r => r.State == QueueState.Uploading && r.ActiveToken is not null);
                            if (target is null)
                            {
                                break;
                            }

                            DateTimeOffset retryAt = model.Clock.UtcNow.AddSeconds(5);
                            await store.MarkRetryingAsync(target.EventId, "transient-error", retryAt, target.ActiveToken, Cancellation);
                            target.State = QueueState.Retrying;
                            target.StaleTokens.Add(target.ActiveToken!);
                            target.ActiveToken = null;
                            target.LeaseUntil = null;
                            target.NextAttemptAt = retryAt;
                            cov.Hit("retry");
                            break;
                        }

                    case OpKind.DeadLetterCurrent:
                        {
                            RowModel? target = model.Rows.Values.FirstOrDefault(r => r.State == QueueState.Uploading && r.ActiveToken is not null);
                            if (target is null)
                            {
                                break;
                            }

                            await store.MarkDeadLetteredAsync(target.EventId, "poison", target.ActiveToken, Cancellation);
                            target.State = QueueState.DeadLettered;
                            target.StaleTokens.Add(target.ActiveToken!);
                            target.ActiveToken = null;
                            target.LeaseUntil = null;
                            cov.Hit("dead-letter");
                            break;
                        }

                    case OpKind.ReplayDeadLetters:
                        {
                            int replayed = await store.ReplayDeadLetteredAsync("poison", null, 10, Cancellation);
                            List<RowModel> dlqs = model.Rows.Values.Where(r => r.State == QueueState.DeadLettered).Take(10).ToList();
                            Assert.Equal(dlqs.Count, replayed);
                            foreach (RowModel row in dlqs)
                            {
                                row.State = QueueState.Queued;
                            }

                            if (replayed > 0)
                            {
                                cov.Hit("replay-dlq");
                            }

                            break;
                        }

                    case OpKind.PurgeDelivered:
                        {
                            DateTimeOffset cutoff = model.Clock.UtcNow;
                            int purged = await store.PurgeDeliveredAsync(cutoff, 100, Cancellation);
                            List<string> expectedIds = model.Rows.Values
                                .Where(r => r.State == QueueState.Delivered && r.DeliveredAt < cutoff)
                                .Select(r => r.EventId)
                                .ToList();
                            Assert.Equal(expectedIds.Count, purged);
                            foreach (string id in expectedIds)
                            {
                                model.Rows.Remove(id);
                            }

                            if (purged > 0)
                            {
                                cov.Hit("purge");
                            }

                            break;
                        }

                    case OpKind.AdvanceClock:
                        {
                            model.Clock.Advance(TimeSpan.FromSeconds(15));
                            cov.Hit("clock");
                            break;
                        }

                    case OpKind.VerifyLedger:
                        {
                            LedgerVerification ledger = await store.VerifyLedgerAsync(Cancellation);
                            Assert.True(ledger.Intact);
                            cov.Hit("verify-ledger");
                            break;
                        }
                }

                // Step-level accounting invariants must hold after EVERY command.
                QueueSnapshot snap = await store.GetSnapshotAsync(Cancellation);
                long expectedUndeliveredBytes = model.Rows.Values
                    .Where(r => r.State != QueueState.Delivered)
                    .Sum(r => (long)r.PayloadBytes);
                Assert.Equal(expectedUndeliveredBytes, snap.UndeliveredBytes);
                Assert.Equal(model.Rows.Values.Count(r => r.State == QueueState.Queued), snap.Queued);
                Assert.Equal(model.Rows.Values.Count(r => r.State == QueueState.Uploading), snap.Uploading);
                Assert.Equal(model.Rows.Values.Count(r => r.State == QueueState.Retrying), snap.Retrying);
                Assert.Equal(model.Rows.Values.Count(r => r.State == QueueState.Delivered), snap.Delivered);
                Assert.Equal(model.Rows.Values.Count(r => r.State == QueueState.DeadLettered), snap.DeadLettered);
            },
            seeds: 12,
            steps: 30,
            verifyCoverage: c =>
            {
                c.RequireAtLeast("enqueue-new", 20);
                c.RequireAtLeast("lease", 10);
                c.RequireAtLeast("ack", 5);
                c.RequireAtLeast("ack-stale-fenced", 3);
                c.RequireAtLeast("verify-ledger", 5);
            });
    }
}
