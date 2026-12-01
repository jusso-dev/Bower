using Bower.Abstractions;
using Bower.Persistence;
using Microsoft.Data.Sqlite;

namespace Bower.UnitTests;

public sealed class QueueCapacityAccountingTests
{
    [Fact]
    public async Task ReadinessWaitsUntilThePreviouslyRefusedPayloadFits()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 1_048_576);
        await store.InitializeAsync(token);
        QueuedEvent large = new("large", "fp1", new string('a', 1_000_000), DateTimeOffset.UtcNow);
        QueuedEvent next = new("next", "fp2", new string('b', 50_000), DateTimeOffset.UtcNow);
        await store.EnqueueAsync(large, token);
        await Assert.ThrowsAsync<QueueCapacityExceededException>(() => store.EnqueueAsync(next, token));
        Assert.False(await store.HasIntakeCapacityAsync(token));
        var leased = Assert.Single(await store.LeaseAsync(1, TimeSpan.FromMinutes(1), token));
        await store.MarkDeliveredAsync(leased.EventId, "ack", leased.LeaseToken, token);
        Assert.True(await store.HasIntakeCapacityAsync(token));
        await store.EnqueueAsync(next, token);
    }

    [Fact]
    public async Task RebuildsOldOrDamagedCounterAndTracksWriterRollbackAndSettlement()
    {
        CancellationToken token = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        string path = Path.Combine(directory.Path, "queue.db");
        SqliteEventStore store = new(path, 1_048_576);
        await store.InitializeAsync(token);
        await store.EnqueueAsync(new QueuedEvent("first", "fp", """{"x":"é"}""", DateTimeOffset.UtcNow), token);
        await using SqliteConnection connection = new($"Data Source={path}");
        await connection.OpenAsync(token);

        async Task Execute(string sql)
        {
            await using SqliteCommand command = connection.CreateCommand();
            command.CommandText = sql;
            await command.ExecuteNonQueryAsync(token);
        }
        async Task<long> Total()
        {
            await using SqliteCommand command = connection.CreateCommand();
            command.CommandText = "SELECT undelivered_bytes FROM queue_capacity WHERE id=1;";
            return (long)(await command.ExecuteScalarAsync(token))!;
        }

        await Execute("DROP TRIGGER queue_capacity_insert; DROP TRIGGER queue_capacity_change; DROP TRIGGER queue_capacity_remove; DROP TABLE queue_capacity;");
        await store.InitializeAsync(token);
        Assert.Equal(10, await Total());
        await Execute("UPDATE queue_capacity SET undelivered_bytes=42;");
        await store.InitializeAsync(token);
        Assert.Equal(10, await Total());
        await using (QueueEnqueueBatch batch = await store.BeginEnqueueBatchAsync(token))
        {
            batch.Join();
            batch.BeginRecord();
            await store.EnqueueAsync(new QueuedEvent("second", "fp2", "{}", DateTimeOffset.UtcNow), token);
            batch.EndRecord(false);
            Assert.True(await batch.CommitAsync(token));
        }
        Assert.Equal(10, await Total());
        var leased = Assert.Single(await store.LeaseAsync(1, TimeSpan.FromMinutes(1), token));
        await store.MarkDeadLetteredAsync(leased.EventId, "test", leased.LeaseToken, token);
        Assert.Equal(10, await Total());
        await store.ReplayDeadLetteredAsync(null, ["first"], 1, token);
        leased = Assert.Single(await store.LeaseAsync(1, TimeSpan.FromMinutes(1), token));
        await store.MarkDeliveredAsync(leased.EventId, "ack", leased.LeaseToken, token);
        Assert.Equal(0, await Total());
        await store.PurgeDeliveredAsync(DateTimeOffset.UtcNow.AddDays(1), 1, token);
        Assert.Equal(0, await Total());
    }
}
