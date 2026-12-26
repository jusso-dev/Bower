using System.Diagnostics;
using Bower.Abstractions;
using Bower.Core;
using Bower.Output.AmaSpool;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction;
using Bower.Redaction.Privacy;
using Microsoft.Data.Sqlite;

// Lightweight throughput smoke benchmark (no BenchmarkDotNet dependency).
// Run: dotnet run --project tests/Bower.Benchmarks -c Release

const int iterations = 5_000;
const string cleanEvent =
    """
    {
      "schemaVersion": "1.0.0",
      "eventId": "evt-1",
      "eventType": "authentication_success",
      "eventCategory": "authentication",
      "eventAction": "login",
      "eventResult": "success",
      "application": { "name": "demo", "environment": "dev" },
      "actor": { "userId": "u-1", "username": "demo.user" },
      "timeGenerated": "2026-01-01T00:00:00Z",
      "message": "user signed in from office network"
    }
    """;

const string dirtyEvent =
    """
    {
      "schemaVersion": "1.0.0",
      "eventId": "evt-2",
      "eventType": "authentication_failure",
      "eventCategory": "authentication",
      "eventAction": "login",
      "eventResult": "failure",
      "application": { "name": "demo", "environment": "dev" },
      "timeGenerated": "2026-01-01T00:00:00Z",
      "tfn": "100000001",
      "email": "alice@example.test",
      "pan": "4111111111111111",
      "awsKey": "AKIAIOSFODNN7EXAMPLE",
      "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signature",
      "note": "contact +61 412 345 678 and abn 51 824 753 556",
      "change": { "field": "password", "previousValue": "ordinary-before", "newValue": "ordinary-after" },
      "request": { "path": "https://user:ordinary-url@example.test/login?state=ordinary-query#ordinary-fragment" }
    }
    """;

PrivacyEngine engine = new();

const string permissionEvent =
    """
    {"eventType":"gcp_cloud_audit","change":{"field":"permission_direction","newValue":"mixed"},
     "attributes":{"cloud.permissionChanges":{"mode":"delta","target":"projects/example","entries":[
       {"member":"allUsers","permission":"roles/viewer","direction":"grant","conditionPresent":false},
       {"member":"user:alice@example.test","permission":"roles/owner","direction":"revoke","conditionPresent":true}]}}}
    """;

const string auPhoneNationalEvent =
    """
    {"schemaVersion":"1.0.0","eventId":"evt-au-1","eventType":"authentication_failure","note":"callback 02 5550 0100"}
    """;

const string auPhoneParenthesisedEvent =
    """
    {"schemaVersion":"1.0.0","eventId":"evt-au-2","eventType":"authentication_failure","note":"callback (02) 5550 0101"}
    """;

const string auPhoneInternationalEvent =
    """
    {"schemaVersion":"1.0.0","eventId":"evt-au-3","eventType":"authentication_failure","note":"callback +61 2 5550 0102"}
    """;

const string auPhoneBenignNumericEvent =
    """
    {"schemaVersion":"1.0.0","eventId":"evt-au-4","eventType":"authentication_failure","note":"order ORD-10042 short 02 555 010 ref 102 5550 0100"}
    """;

// Warmup
for (int i = 0; i < 200; i++)
{
    _ = engine.RedactJson(cleanEvent);
    _ = engine.RedactJson(dirtyEvent);
    _ = engine.RedactJson(permissionEvent);
    _ = engine.RedactJson(auPhoneNationalEvent);
    _ = engine.RedactJson(auPhoneParenthesisedEvent);
    _ = engine.RedactJson(auPhoneInternationalEvent);
    _ = engine.RedactJson(auPhoneBenignNumericEvent);
}

static (double opsPerSec, double meanUs) Measure(PrivacyEngine engine, string payload, int iterations)
{
    Stopwatch sw = Stopwatch.StartNew();
    for (int i = 0; i < iterations; i++)
    {
        PrivacyScanResult result = engine.RedactJson(payload);
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(result.FailureCode);
        }
    }

    sw.Stop();
    double ops = iterations / sw.Elapsed.TotalSeconds;
    double meanUs = sw.Elapsed.TotalMicroseconds / iterations;
    return (ops, meanUs);
}

// Wide event: many short fields, the common shape of cloud audit records.
System.Text.StringBuilder wide = new("{\"schemaVersion\":\"1.0.0\",\"eventId\":\"evt-3\"");
for (int i = 0; i < 200; i++)
{
    wide.Append(System.Globalization.CultureInfo.InvariantCulture, $",\"field_{i}\":\"value number {i} from resource arn:aws:iam::123456789012:role/r{i}\"");
}

string wideEvent = wide.Append('}').ToString();

// Dense value: one large field carrying thousands of findings (bounded by the 1 MiB limit).
System.Text.StringBuilder dense = new("{\"eventId\":\"evt-4\",\"note\":\"");
for (int i = 0; i < 20_000; i++)
{
    dense.Append(System.Globalization.CultureInfo.InvariantCulture, $"u{i}@ex.io ");
}

string denseEvent = dense.Append("\"}").ToString();

// Licence value: driver-licence context with thousands of state-bucketed tokens.
System.Text.StringBuilder licences = new("{\"eventId\":\"evt-5\",\"note\":\"driver licence");
for (int i = 0; i < 5_000; i++)
{
    licences.Append(System.Globalization.CultureInfo.InvariantCulture, $" AB{100_000 + i} {10_000_000 + i}");
}

string licenceEvent = licences.Append("\"}").ToString();

// Identifier value: 22,000 UUID tokens, each followed by a TFN (containment check per match).
string identifierEvent = "{\"eventId\":\"evt-6\",\"note\":\"" +
    string.Concat(Enumerable.Repeat("abcdefab-cdef-abcd-efab-cdefabcdefab 123456782 ", 22_000)) + "\"}";

(double cleanOps, double cleanUs) = Measure(engine, cleanEvent, iterations);
(double dirtyOps, double dirtyUs) = Measure(engine, dirtyEvent, iterations);
(double permissionOps, double permissionUs) = Measure(engine, permissionEvent, iterations);
(double auNationalOps, double auNationalUs) = Measure(engine, auPhoneNationalEvent, iterations);
(double auParenOps, double auParenUs) = Measure(engine, auPhoneParenthesisedEvent, iterations);
(double auIntlOps, double auIntlUs) = Measure(engine, auPhoneInternationalEvent, iterations);
(double auBenignOps, double auBenignUs) = Measure(engine, auPhoneBenignNumericEvent, iterations);
(double wideOps, double wideUs) = Measure(engine, wideEvent, 500);
(double denseOps, double denseUs) = Measure(engine, denseEvent, 3);
(double licenceOps, double licenceUs) = Measure(engine, licenceEvent, 20);
(double identifierOps, double identifierUs) = Measure(engine, identifierEvent, 3);
// Privacy profile with 32 custom detectors (the maximum), half whole-word, a third
// case-insensitive, on the clean, dirty and wide events.
System.Text.StringBuilder customProfile = new(
    "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: bench\n  version: 1.0.0\ncustomDetectors:\n");
for (int i = 0; i < 32; i++)
{
    customProfile.Append(
        System.Globalization.CultureInfo.InvariantCulture,
        $"  - id: custom.rule-{i}\n    pattern: 'R{i:D2}-[A-Z0-9]{{4,8}}'\n    wholeWord: {(i % 2 == 0 ? "true" : "false")}\n    ignoreCase: {(i % 3 == 0 ? "true" : "false")}\n    action: mask\n    tests:\n      match: [R{i:D2}-ABCD]\n");
}

PrivacyEngine customEngine = new(PrivacyProfileLoader.Load(customProfile.ToString()).Policy);
for (int i = 0; i < 200; i++)
{
    _ = customEngine.RedactJson(cleanEvent);
    _ = customEngine.RedactJson(dirtyEvent);
}

(double customCleanOps, double customCleanUs) = Measure(customEngine, cleanEvent, iterations);
(double customDirtyOps, double customDirtyUs) = Measure(customEngine, dirtyEvent, iterations);
(double customWideOps, double customWideUs) = Measure(customEngine, wideEvent, 500);

long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
for (int i = 0; i < 1_000; i++)
{
    _ = engine.RedactJson(cleanEvent);
}

long cleanAllocated = (GC.GetAllocatedBytesForCurrentThread() - allocatedBefore) / 1_000;

Console.WriteLine("Bower PrivacyEngine micro-benchmark");
Console.WriteLine($"  iterations: {iterations}");
Console.WriteLine($"  clean event: {cleanOps:F0} ops/s  mean {cleanUs:F1} µs  alloc {cleanAllocated} B/op");
Console.WriteLine($"  dirty event: {dirtyOps:F0} ops/s  mean {dirtyUs:F1} µs");
Console.WriteLine($"  cloud permission event: {permissionOps:F0} ops/s  mean {permissionUs:F1} µs");
Console.WriteLine($"  au phone national:      {auNationalOps:F0} ops/s  mean {auNationalUs:F1} µs");
Console.WriteLine($"  au phone parenthesised: {auParenOps:F0} ops/s  mean {auParenUs:F1} µs");
Console.WriteLine($"  au phone international: {auIntlOps:F0} ops/s  mean {auIntlUs:F1} µs");
Console.WriteLine($"  au phone benign digits: {auBenignOps:F0} ops/s  mean {auBenignUs:F1} µs");
Console.WriteLine($"  wide event (200 fields): {wideOps:F0} ops/s  mean {wideUs:F1} µs");
Console.WriteLine($"  dense value (20k emails, {denseEvent.Length / 1024} KiB): mean {denseUs / 1000:F1} ms");
Console.WriteLine($"  licence value (10k licence tokens, {licenceEvent.Length / 1024} KiB): mean {licenceUs / 1000:F1} ms");
Console.WriteLine($"  identifier value (22k UUIDs + TFNs, {identifierEvent.Length / 1024} KiB): mean {identifierUs / 1000:F1} ms");
Console.WriteLine($"  detectors:   {engine.Detectors.Count}");
Console.WriteLine($"  32 custom detectors, clean event: {customCleanOps:F0} ops/s  mean {customCleanUs:F1} µs");
Console.WriteLine($"  32 custom detectors, dirty event: {customDirtyOps:F0} ops/s  mean {customDirtyUs:F1} µs");
Console.WriteLine($"  32 custom detectors, wide event:  {customWideOps:F0} ops/s  mean {customWideUs:F1} µs");

// Queue settlement: one transaction per acknowledged event vs one per delivery batch.
const int settleBatch = 500;
string queueRoot = Path.Combine(Path.GetTempPath(), $"bower-bench-{Guid.NewGuid():N}");
Directory.CreateDirectory(queueRoot);
try
{
    SqliteEventStore store = new(Path.Combine(queueRoot, "queue.db"), 1L << 30);
    await store.InitializeAsync();
    string payload = "{\"eventId\":\"x\",\"note\":\"" + new string('p', 1_000) + "\"}";
    int nextId = 0;

    async Task<IReadOnlyList<QueuedEvent>> EnqueueAndLeaseAsync(int count)
    {
        for (int i = 0; i < count; i++)
        {
            string id = $"evt-{nextId++}";
            await store.EnqueueAsync(new QueuedEvent(id, $"sha256:{id}", payload, DateTimeOffset.UtcNow));
        }

        return await store.LeaseAsync(count, TimeSpan.FromMinutes(5));
    }

    double perEventEnqueueMs = 0;
    double groupCommitEnqueueMs = 0;
    double perEventMs = 0;
    double batchMs = 0;
    const int rounds = 3;
    for (int round = 0; round < rounds; round++)
    {
        Stopwatch enqueueSingle = Stopwatch.StartNew();
        IReadOnlyList<QueuedEvent> ids = await EnqueueAndLeaseAsync(settleBatch);
        enqueueSingle.Stop();
        perEventEnqueueMs += enqueueSingle.Elapsed.TotalMilliseconds;

        Stopwatch perEvent = Stopwatch.StartNew();
        foreach (QueuedEvent item in ids)
        {
            await store.MarkDeliveredAsync(item.EventId, "bench", item.LeaseToken);
        }

        perEventMs += perEvent.Elapsed.TotalMilliseconds;

        Stopwatch enqueueBatchWatch = Stopwatch.StartNew();
        await using (QueueEnqueueBatch group = await store.BeginEnqueueBatchAsync())
        {
            group.Join();
            for (int i = 0; i < settleBatch; i++)
            {
                string id = $"evt-{nextId++}";
                await store.EnqueueAsync(new QueuedEvent(id, $"sha256:{id}", payload, DateTimeOffset.UtcNow));
            }

            if (!await group.CommitAsync())
            {
                throw new InvalidOperationException("benchmark group-commit enqueue failed");
            }
        }

        ids = await store.LeaseAsync(settleBatch, TimeSpan.FromMinutes(5));
        enqueueBatchWatch.Stop();
        groupCommitEnqueueMs += enqueueBatchWatch.Elapsed.TotalMilliseconds;

        Stopwatch batch = Stopwatch.StartNew();
        await store.MarkDeliveredBatchAsync(ids.Select(item => item.EventId).ToArray(), "bench", ids.ToDictionary(item => item.EventId, item => item.LeaseToken!));
        batchMs += batch.Elapsed.TotalMilliseconds;
    }

    // Enqueue cost with a deep backlog, with and without the capacity covering index.
    const int backlog = 20_000;
    for (int i = 0; i < backlog; i++)
    {
        string id = $"backlog-{i}";
        await store.EnqueueAsync(new QueuedEvent(id, $"sha256:{id}", payload, DateTimeOffset.UtcNow));
    }

    async Task<double> MeasureEnqueueMsAsync(string prefix)
    {
        Stopwatch watch = Stopwatch.StartNew();
        for (int i = 0; i < 200; i++)
        {
            string id = $"{prefix}-{i}";
            await store.EnqueueAsync(new QueuedEvent(id, $"sha256:{id}", payload, DateTimeOffset.UtcNow));
        }

        return watch.Elapsed.TotalMilliseconds / 200;
    }

    double indexedMs = await MeasureEnqueueMsAsync("indexed");
    await using (SqliteConnection raw = new($"Data Source={Path.Combine(queueRoot, "queue.db")};Pooling=False"))
    {
        await raw.OpenAsync();
        await using SqliteCommand drop = raw.CreateCommand();
        drop.CommandText = "DROP INDEX ix_queue_events_state_bytes;";
        await drop.ExecuteNonQueryAsync();
    }

    double unindexedMs = await MeasureEnqueueMsAsync("unindexed");
    SqliteConnection.ClearAllPools();

    Console.WriteLine("Bower queue micro-benchmark");
    Console.WriteLine($"  enqueue+lease {settleBatch} events, per-event:    {perEventEnqueueMs / rounds:F1} ms");
    Console.WriteLine($"  enqueue+lease {settleBatch} events, group-commit: {groupCommitEnqueueMs / rounds:F1} ms");
    Console.WriteLine($"  settle {settleBatch} acknowledged events, per-event: {perEventMs / rounds:F1} ms");
    Console.WriteLine($"  settle {settleBatch} acknowledged events, batched:   {batchMs / rounds:F1} ms");
    Console.WriteLine($"  enqueue with {backlog} backlog, capacity index:    {indexedMs * 1000:F0} µs/op");
    Console.WriteLine($"  enqueue with {backlog} backlog, no capacity index: {unindexedMs * 1000:F0} µs/op");
}
finally
{
    Directory.Delete(queueRoot, recursive: true);
}

// AMA spool: 5,000 x ~1 KiB records, current options vs the previous write-through file.
string spoolRoot = Path.Combine(Path.GetTempPath(), $"bower-spool-{Guid.NewGuid():N}");
try
{
    QueuedEvent[] spoolEvents =
    [
        .. Enumerable.Range(0, 5_000).Select(i => new QueuedEvent(
            $"spool-{i}",
            $"sha256:spool-{i}",
            "{\"eventId\":\"spool-" + i + "\",\"note\":\"" + new string('s', 1_000) + "\"}",
            DateTimeOffset.UtcNow))
    ];
    AmaSpoolOutput spool = new(new AmaSpoolOptions
    {
        Id = "bench",
        CollectorId = "bench",
        StreamName = "Custom-Bower",
        ActiveDirectory = Path.Combine(spoolRoot, "active"),
        ReadyDirectory = Path.Combine(spoolRoot, "ready")
    });
    Stopwatch current = Stopwatch.StartNew();
    await spool.DeliverAsync(spoolEvents);
    double currentMs = current.Elapsed.TotalMilliseconds;

    // Replica of the previous file options (WriteThrough, default buffer) for comparison.
    Stopwatch previous = Stopwatch.StartNew();
    FileStreamOptions writeThrough = new()
    {
        Access = FileAccess.Write,
        Mode = FileMode.CreateNew,
        Share = FileShare.None,
        Options = FileOptions.Asynchronous | FileOptions.WriteThrough
    };
    await using (FileStream stream = new(Path.Combine(spoolRoot, "previous.tmp"), writeThrough))
    await using (StreamWriter writer = new(stream, new System.Text.UTF8Encoding(false), leaveOpen: true))
    {
        writer.NewLine = "\n";
        foreach (QueuedEvent item in spoolEvents)
        {
            await writer.WriteLineAsync(item.Payload.AsMemory());
        }

        await writer.FlushAsync();
        stream.Flush(true);
    }

    double previousMs = previous.Elapsed.TotalMilliseconds;
    Console.WriteLine("Bower AMA spool micro-benchmark (5,000 x 1 KiB records)");
    Console.WriteLine($"  current (buffered, one fsync):  {currentMs:F1} ms");
    Console.WriteLine($"  previous (write-through):       {previousMs:F1} ms");
}
finally
{
    Directory.Delete(spoolRoot, recursive: true);
}

// Tap impact on ingest: the same accepted event through redaction, policy and an in-memory
// queue, with no tap, with an idle tap and with two stalled sessions (buffers full).
{
    DeterministicPolicyEvaluator policies = new(PolicyLoader.LoadDirectory(Path.Combine("policies", "default")));
    JsonEventRedactor redactor = new();
    CollectorIdentity identity = new("bench", "0.1.0", "bench", "sha256:bench");
    string candidate = $$$"""
        {"schemaVersion":"1.0.0","eventId":"tap-bench","eventOriginalId":"tap-bench","timeGenerated":"{{{DateTimeOffset.UtcNow:O}}}",
         "eventCategory":"authentication","eventType":"authentication_failure","eventAction":"authentication.attempt",
         "eventResult":"failure","application":{"name":"bench","environment":"test"},"actor":{"username":"bench.user"},
         "source":{"ipAddress":"192.0.2.10"},"attributes":{"dbPassword":"never-tapped"}}
        """;

    async Task<double> MeasureIngestUsAsync(EventTap? tap)
    {
        const int count = 5_000;
        Stopwatch watch = Stopwatch.StartNew();
        for (int i = 0; i < count; i++)
        {
            SecurityEventProcessor processor = new(redactor, policies, new RequestEventBuffer(), TimeProvider.System, tap: tap);
            ProcessingResult result = await processor.ProcessAsync(candidate, identity);
            if (!result.Queued)
            {
                throw new InvalidOperationException("benchmark event was not accepted");
            }
        }

        return watch.Elapsed.TotalMicroseconds / count;
    }

    _ = await MeasureIngestUsAsync(null);
    double withoutTap = await MeasureIngestUsAsync(null);
    EventTap idle = new(new EventTapOptions(), TimeProvider.System);
    double idleTap = await MeasureIngestUsAsync(idle);
    EventTap busy = new(new EventTapOptions { MaximumEventsPerSecond = 1000, MaximumEvents = 10_000 }, TimeProvider.System);
    using EventTapSession first = busy.TryOpen(new EventTapRequest("bench", TapPoint.Redacted, null, null, 10_000, TimeSpan.FromMinutes(5), 1))!;
    using EventTapSession second = busy.TryOpen(new EventTapRequest("bench", TapPoint.Redacted, null, null, 10_000, TimeSpan.FromMinutes(5), 1))!;
    double stalledTap = await MeasureIngestUsAsync(busy);
    EventTapSnapshot snapshot = busy.Snapshot();
    Console.WriteLine("Bower tap impact on ingest (5,000 accepted events)");
    Console.WriteLine($"  no tap:                    {withoutTap:F1} µs/event");
    Console.WriteLine($"  tap, no session:           {idleTap:F1} µs/event");
    Console.WriteLine($"  tap, 2 stalled sessions:   {stalledTap:F1} µs/event  (buffered {first.Reader.Count}+{second.Reader.Count}, dropped {snapshot.FramesDropped}, rate limited {snapshot.FramesRateLimited})");
}
