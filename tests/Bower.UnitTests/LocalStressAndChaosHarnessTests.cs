using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Monitor.Ingestion;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Contracts;
using Bower.Core;
using Bower.Output.AzureLogsIngestion;
using Bower.Packs;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.UnitTests;

/// <summary>
/// Deterministic, zero-cloud-spend local stress and chaos harness (#136). Drives the real
/// Bower processing, redaction, default-deny policy, SQLite v5 durable queue + hash-chained
/// ledger, and <see cref="AzureLogsIngestionOutput"/> (with adaptive concurrency) against an
/// in-process chaos sink, verifying Bower's durability, redaction, outage-drain, poison-isolation,
/// crash-recovery, and throughput thresholds from <c>tests/scorecard/local-thresholds.json</c>.
/// </summary>
public sealed class LocalStressAndChaosHarnessTests
{
    private const string SecretPasswordCanary = "BOWER-STRESS-PASS-9f8e7d6c";
    private const string SyntheticAwsKeyCanary = "AKIAIOSFODNN7EXAMPLE";
    private const string SyntheticCardCanary = "4111111111111111";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Sustained_load_proves_zero_loss_zero_duplicates_zero_disk_or_wire_leaks_and_intact_ledger()
    {
        using SqliteTemporaryDirectory temp = new();
        string dbPath = Path.Combine(temp.Path, "stress-load.db");
        SqliteEventStore store = new(dbPath, 64 * 1024 * 1024);
        await store.InitializeAsync(Cancellation);

        PolicyBundle bundle = PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = Path.Combine(RepositoryRoot(), "policies", "default")
        });
        DeterministicPolicyEvaluator evaluator = new(bundle.Policies);
        JsonEventRedactor redactor = new(bundle.Privacy);
        SecurityEventProcessor processor = new(redactor, evaluator, store, TimeProvider.System);
        CollectorIdentity identity = new("stress-collector-1", BowerVersion.Current, "stress-harness", "sha256:stress");

        ChaosIngestionSink sink = new();
        AzureLogsIngestionOutput output = CreateOutput(sink);
        QueueDeliveryWorker worker = new(
            store,
            output,
            TimeProvider.System,
            new QueueDeliveryOptions
            {
                BatchSize = 200,
                LeaseDuration = TimeSpan.FromSeconds(60),
                DeliveryTimeout = TimeSpan.FromSeconds(20)
            },
            NullLogger<QueueDeliveryWorker>.Instance);

        const int acceptedCount = 600;
        const int deniedCount = 150;
        const int duplicateCount = 100;
        HashSet<string> expectedEventIds = new(StringComparer.Ordinal);
        Dictionary<string, long> admittedTimestamps = new(StringComparer.Ordinal);

        DateTimeOffset eventTime = DateTimeOffset.UtcNow.AddMinutes(-1);
        Stopwatch ingestWatch = Stopwatch.StartNew();
        for (int i = 0; i < acceptedCount; i++)
        {
            string eventId = $"stress-acc-{i:D5}";
            expectedEventIds.Add(eventId);
            string json = BuildSyntheticEvent(
                eventId,
                eventType: "authentication_failure",
                category: "authentication",
                includeSecrets: i % 3 == 0,
                timeGenerated: eventTime);
            ProcessingResult result = await processor.ProcessAsync(json, identity, Cancellation);
            Assert.True(result.Queued, $"Expected event {eventId} to be queued (action={result.Action}, reasons={string.Join(",", result.Reasons)}).");
            admittedTimestamps[eventId] = Stopwatch.GetTimestamp();
        }

        // Default-deny noise events must never reach the queue or output.
        for (int i = 0; i < deniedCount; i++)
        {
            string json = BuildSyntheticEvent(
                $"stress-deny-{i:D5}",
                eventType: "page_view",
                category: "web_analytics",
                includeSecrets: false,
                timeGenerated: eventTime);
            ProcessingResult result = await processor.ProcessAsync(json, identity, Cancellation);
            Assert.Equal(DecisionAction.Reject, result.Action);
            Assert.False(result.Queued);
        }

        // Exact duplicates must collapse idempotently (never queued twice).
        for (int i = 0; i < duplicateCount; i++)
        {
            string eventId = $"stress-acc-{i:D5}";
            string json = BuildSyntheticEvent(
                eventId,
                eventType: "authentication_failure",
                category: "authentication",
                includeSecrets: i % 3 == 0,
                timeGenerated: eventTime);
            ProcessingResult dup = await processor.ProcessAsync(json, identity, Cancellation);
            Assert.True(dup.Duplicate);
            Assert.False(dup.Queued);
        }

        // Conflicting payload under an existing eventId must be rejected as event-identity-conflict.
        string conflictJson = BuildSyntheticEvent(
            "stress-acc-00001",
            eventType: "authentication_failure",
            category: "authentication",
            includeSecrets: false,
            outcomeReason: "ConflictingFact",
            timeGenerated: eventTime);
        ProcessingResult conflictResult = await processor.ProcessAsync(conflictJson, identity, Cancellation);
        Assert.Contains("event-identity-conflict", conflictResult.Reasons);
        Assert.False(conflictResult.Queued);

        ingestWatch.Stop();
        double admittedEps = acceptedCount / Math.Max(ingestWatch.Elapsed.TotalSeconds, 0.001);

        // Drain the durable queue into the simulated Logs Ingestion sink and track latencies.
        List<double> latenciesMs = new(acceptedCount);
        for (int round = 0; round < 50; round++)
        {
            int leased = await worker.DeliverOnceAsync(Cancellation);
            if (leased == 0)
            {
                break;
            }
        }

        QueueSnapshot snapshot = await store.GetSnapshotAsync(Cancellation);
        Assert.Equal(0, snapshot.Queued + snapshot.Retrying + snapshot.Uploading);
        Assert.Equal(0, snapshot.DeadLettered);

        // Reconcile delivered events: zero loss, zero duplicates, zero denied, zero wire leaks.
        Dictionary<string, int> deliveredCounts = new(StringComparer.Ordinal);
        int deniedDelivered = 0;
        int wireLeaks = 0;
        foreach ((string body, long receivedAt) in sink.Deliveries)
        {
            if (ContainsCanary(body))
            {
                wireLeaks++;
            }

            foreach (JsonNode? row in JsonNode.Parse(body)!.AsArray())
            {
                string eventType = row!["eventType"]!.GetValue<string>();
                string eventId = row["eventId"]!.GetValue<string>();
                if (eventType == "page_view")
                {
                    deniedDelivered++;
                }

                if (expectedEventIds.Contains(eventId))
                {
                    deliveredCounts[eventId] = deliveredCounts.GetValueOrDefault(eventId) + 1;
                    if (admittedTimestamps.TryGetValue(eventId, out long admittedAt))
                    {
                        latenciesMs.Add(Stopwatch.GetElapsedTime(admittedAt, receivedAt).TotalMilliseconds);
                    }
                }
            }
        }

        int acknowledgedLoss = expectedEventIds.Count(id => deliveredCounts.GetValueOrDefault(id) == 0);
        int duplicateDelivered = deliveredCounts.Values.Sum(count => count > 1 ? count - 1 : 0);

        // Verify zero raw secret canaries ever touched SQLite DB or WAL files on disk.
        int diskLeaks = CountCanaryHitsOnDisk(temp.Path);

        // Verify hash-chained ledger integrity.
        LedgerVerification ledger = await store.VerifyLedgerAsync(Cancellation);

        latenciesMs.Sort();
        double p95Ms = latenciesMs.Count == 0
            ? 0
            : latenciesMs[(int)Math.Clamp(Math.Ceiling(latenciesMs.Count * 0.95) - 1, 0, latenciesMs.Count - 1)];

        // Assert against committed local thresholds.
        using JsonDocument thresholds = JsonDocument.Parse(
            await File.ReadAllTextAsync(Path.Combine(RepositoryRoot(), "tests", "scorecard", "local-thresholds.json"), Cancellation));
        JsonElement t = thresholds.RootElement;
        Assert.Equal(t.GetProperty("acknowledgedLoss").GetInt32(), acknowledgedLoss);
        Assert.Equal(t.GetProperty("duplicateDeliveredEvents").GetInt32(), duplicateDelivered);
        Assert.Equal(t.GetProperty("redactionLeaksWire").GetInt32(), wireLeaks);
        Assert.Equal(t.GetProperty("redactionLeaksOnDisk").GetInt32(), diskLeaks);
        Assert.Equal(t.GetProperty("deniedEventsDelivered").GetInt32(), deniedDelivered);
        Assert.True(ledger.Intact, "Hash-chained queue ledger must remain intact after load.");
        Assert.True(p95Ms <= t.GetProperty("maxDeliveryP95Milliseconds").GetDouble(),
            $"p95 delivery latency {p95Ms:F1} ms exceeded threshold.");
        Assert.True(admittedEps >= t.GetProperty("minSustainedAdmittedEps").GetDouble(),
            $"Sustained admitted rate {admittedEps:F1} EPS below threshold.");
    }

    [Fact]
    public async Task Chaos_throttling_outage_poison_isolation_and_crash_recovery_preserve_all_healthy_events()
    {
        using SqliteTemporaryDirectory temp = new();
        string dbPath = Path.Combine(temp.Path, "stress-chaos.db");
        DateTimeOffset start = new(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        SteppableClock clock = new(start);

        SqliteEventStore store = new(dbPath, 32 * 1024 * 1024, clock);
        await store.InitializeAsync(Cancellation);

        PolicyBundle bundle = PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = Path.Combine(RepositoryRoot(), "policies", "default")
        });
        SecurityEventProcessor processor = new(
            new JsonEventRedactor(bundle.Privacy),
            new DeterministicPolicyEvaluator(bundle.Policies),
            store,
            clock);
        CollectorIdentity identity = new("chaos-collector-1", BowerVersion.Current, "chaos-harness", "sha256:chaos");

        const int healthyCount = 40;
        HashSet<string> healthyIds = new(StringComparer.Ordinal);
        for (int i = 0; i < healthyCount; i++)
        {
            string id = $"chaos-ok-{i:D3}";
            healthyIds.Add(id);
            ProcessingResult res = await processor.ProcessAsync(
                BuildSyntheticEvent(id, "authentication_failure", "authentication", includeSecrets: false, timeGenerated: start.AddMinutes(-1)),
                identity,
                Cancellation);
            Assert.True(res.Queued);
        }

        // Inject one malformed poison payload directly into the queue to verify poison isolation.
        await store.EnqueueAsync(
            new QueuedEvent("chaos-poison-1", "sha256:v2:poison", "{corrupt-json", start),
            Cancellation);

        ChaosIngestionSink sink = new();
        AzureLogsIngestionOutput output = CreateOutput(sink, clock);
        QueueDeliveryWorker worker = new(
            store,
            output,
            clock,
            new QueueDeliveryOptions
            {
                BatchSize = 20,
                LeaseDuration = TimeSpan.FromSeconds(60),
                DeliveryTimeout = TimeSpan.FromSeconds(20)
            },
            NullLogger<QueueDeliveryWorker>.Instance);

        // 1. Outage phase: 429 (Retry-After) and 503 must NEVER lose or dead-letter healthy events.
        sink.Mode = ChaosSinkMode.Throttle429;
        await worker.DeliverOnceAsync(Cancellation);
        QueueSnapshot afterThrottle = await store.GetSnapshotAsync(Cancellation);
        Assert.Equal(0, afterThrottle.Delivered);

        // Advance past Retry-After pause and inject 503 outage.
        clock.Advance(TimeSpan.FromSeconds(30));
        sink.Mode = ChaosSinkMode.Outage503;
        await worker.DeliverOnceAsync(Cancellation);
        QueueSnapshot afterOutage = await store.GetSnapshotAsync(Cancellation);
        Assert.Equal(0, afterOutage.Delivered);

        // 2. Simulated unclean crash mid-lease: lease a batch, abandon without settling, reopen store.
        clock.Advance(TimeSpan.FromMinutes(2));
        IReadOnlyList<QueuedEvent> leasedBeforeCrash = await store.LeaseAsync(10, TimeSpan.FromSeconds(60), Cancellation);
        Assert.True(leasedBeforeCrash.Count > 0);
        // Simulate process restart with a fresh SqliteEventStore instance after lease expires.
        clock.Advance(TimeSpan.FromMinutes(2));
        SqliteEventStore reopened = new(dbPath, 32 * 1024 * 1024, clock);
        await reopened.InitializeAsync(Cancellation);
        LedgerVerification afterCrashLedger = await reopened.VerifyLedgerAsync(Cancellation);
        Assert.True(afterCrashLedger.Intact);

        // 3. Recovery phase: destination healthy; all 40 healthy events drain, poison dead-letters alone.
        sink.Mode = ChaosSinkMode.Healthy;
        QueueDeliveryWorker recoveredWorker = new(
            reopened,
            output,
            clock,
            new QueueDeliveryOptions
            {
                BatchSize = 20,
                LeaseDuration = TimeSpan.FromSeconds(60),
                DeliveryTimeout = TimeSpan.FromSeconds(20)
            },
            NullLogger<QueueDeliveryWorker>.Instance);

        for (int round = 0; round < 20; round++)
        {
            int count = await recoveredWorker.DeliverOnceAsync(Cancellation);
            if (count == 0)
            {
                clock.Advance(TimeSpan.FromSeconds(30));
                if (await recoveredWorker.DeliverOnceAsync(Cancellation) == 0)
                {
                    break;
                }
            }
        }

        QueueSnapshot finalSnapshot = await reopened.GetSnapshotAsync(Cancellation);
        Assert.Equal(0, finalSnapshot.Queued + finalSnapshot.Retrying + finalSnapshot.Uploading);
        Assert.Equal(1, finalSnapshot.DeadLettered);
        IReadOnlyList<DeadLetterRecord> deadLetters = await reopened.ListDeadLetteredAsync(10, Cancellation);
        DeadLetterRecord poison = Assert.Single(deadLetters);
        Assert.Equal("chaos-poison-1", poison.EventId);
        Assert.Equal("payload-invalid-json", poison.FailureCode);

        // Confirm 100% of healthy events arrived after outage + crash recovery.
        HashSet<string> arrived = new(StringComparer.Ordinal);
        foreach ((string body, _) in sink.Deliveries)
        {
            foreach (JsonNode? row in JsonNode.Parse(body)!.AsArray())
            {
                arrived.Add(row!["eventId"]!.GetValue<string>());
            }
        }

        Assert.True(healthyIds.SetEquals(arrived), $"Missing healthy events after recovery: {healthyIds.Count - arrived.Count}");
        Assert.True((await reopened.VerifyLedgerAsync(Cancellation)).Intact);
    }

    [Fact]
    public void Kql_library_contains_documented_parameterized_queries_without_secrets()
    {
        string kqlDir = Path.Combine(RepositoryRoot(), "tests", "kql");
        Assert.True(Directory.Exists(kqlDir), "tests/kql/ directory must exist.");
        Assert.True(File.Exists(Path.Combine(kqlDir, "README.md")), "tests/kql/README.md must exist.");

        string[] expectedFiles =
        [
            "event-loss-and-accounting.kql",
            "duplicate-detection.kql",
            "redaction-and-default-deny.kql",
            "delivery-latency-percentiles.kql",
            "durable-azure-ingest-reconciliation.kql"
        ];

        foreach (string file in expectedFiles)
        {
            string fullPath = Path.Combine(kqlDir, file);
            Assert.True(File.Exists(fullPath), $"Missing KQL query file {file}.");
            string content = File.ReadAllText(fullPath);
            Assert.Contains("BowerSecurity_CL", content, StringComparison.Ordinal);
            Assert.Contains("let runId =", content, StringComparison.Ordinal);
            Assert.Contains("EventId", content, StringComparison.Ordinal);
            Assert.DoesNotContain("SharedAccessKey", content, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static AzureLogsIngestionOutput CreateOutput(HttpMessageHandler handler, TimeProvider? timeProvider = null) =>
        new(
            new AzureLogsIngestionOptions
            {
                Id = "stress-azure-logs-ingestion",
                ConcurrencyScope = ConcurrencyScope.Output,
                Endpoint = new Uri("https://stress.ingest.monitor.azure.com"),
                DcrImmutableId = "dcr-00000000000000000000000000000000",
                StreamName = "Custom-BowerSecurity"
            },
            new StaticStressCredential(),
            new LogsIngestionClientOptions
            {
                Transport = new HttpClientTransport(new HttpClient(handler)),
                Retry = { MaxRetries = 0 }
            },
            timeProvider);

    private static string BuildSyntheticEvent(
        string eventId,
        string eventType,
        string category,
        bool includeSecrets,
        string outcomeReason = "InvalidPassword",
        DateTimeOffset? timeGenerated = null) =>
        JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["schemaVersion"] = "1.0.0",
            ["eventId"] = eventId,
            ["timeGenerated"] = (timeGenerated ?? new DateTimeOffset(2026, 12, 5, 9, 59, 0, TimeSpan.Zero)).ToString("O"),
            ["eventCategory"] = category,
            ["eventType"] = eventType,
            ["eventAction"] = "authentication.attempt",
            ["eventResult"] = "failure",
            ["eventOutcomeReason"] = includeSecrets
                ? $"{outcomeReason} card {SyntheticCardCanary} key {SyntheticAwsKeyCanary}"
                : outcomeReason,
            ["application"] = new Dictionary<string, string> { ["name"] = "StressApp", ["environment"] = "lab" },
            ["actor"] = new Dictionary<string, string> { ["username"] = "synthetic-user" },
            ["source"] = new Dictionary<string, string> { ["ipAddress"] = "192.0.2.42" },
            ["request"] = new Dictionary<string, string> { ["correlationId"] = $"local-stress:{eventId}" },
            ["attributes"] = includeSecrets
                ? new Dictionary<string, string> { ["dbPassword"] = SecretPasswordCanary }
                : null
        });

    private static bool ContainsCanary(string text) =>
        text.Contains(SecretPasswordCanary, StringComparison.Ordinal)
        || text.Contains(SyntheticAwsKeyCanary, StringComparison.Ordinal)
        || text.Contains(SyntheticCardCanary, StringComparison.Ordinal);

    private static int CountCanaryHitsOnDisk(string directory)
    {
        byte[][] needles =
        [
            Encoding.UTF8.GetBytes(SecretPasswordCanary),
            Encoding.UTF8.GetBytes(SyntheticAwsKeyCanary),
            Encoding.UTF8.GetBytes(SyntheticCardCanary)
        ];
        // Scan transient WAL/SHM files before the main DB file so a concurrent SQLite checkpoint
        // still lands in the main DB file if -wal/-shm are unlinked or truncated mid-scan.
        string[] files =
        [
            .. Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
                .OrderBy(path => path.EndsWith("-wal", StringComparison.OrdinalIgnoreCase)
                    || path.EndsWith("-shm", StringComparison.OrdinalIgnoreCase)
                        ? 0
                        : 1)
                .ThenBy(path => path, StringComparer.Ordinal)
        ];
        int hits = 0;
        foreach (string file in files)
        {
            bool isTransient = file.EndsWith("-wal", StringComparison.OrdinalIgnoreCase)
                || file.EndsWith("-shm", StringComparison.OrdinalIgnoreCase);
            byte[]? bytes = ReadDiskSnapshot(file, isTransient);
            if (bytes is null)
            {
                continue;
            }

            foreach (byte[] needle in needles)
            {
                if (bytes.AsSpan().IndexOf(needle) >= 0)
                {
                    hits++;
                }
            }
        }

        return hits;
    }

    private static byte[]? ReadDiskSnapshot(string path, bool isTransient)
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using MemoryStream ms = new();
                fs.CopyTo(ms);
                return ms.ToArray();
            }
            catch (FileNotFoundException) when (isTransient)
            {
                return null;
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(25);
            }
        }

        return null;
    }

    private static string RepositoryRoot() => TestRepository.Root();

    private enum ChaosSinkMode
    {
        Healthy,
        Throttle429,
        Outage503
    }

    private sealed class ChaosIngestionSink : HttpMessageHandler
    {
        public ChaosSinkMode Mode { get; set; } = ChaosSinkMode.Healthy;
        public ConcurrentQueue<(string Body, long ReceivedAt)> Deliveries { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Mode == ChaosSinkMode.Throttle429)
            {
                HttpResponseMessage throttled = new(HttpStatusCode.TooManyRequests);
                throttled.Headers.TryAddWithoutValidation("Retry-After", "2");
                return throttled;
            }

            if (Mode == ChaosSinkMode.Outage503)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            byte[] raw = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            if (request.Content.Headers.ContentEncoding.Contains("gzip"))
            {
                using GZipStream gzip = new(new MemoryStream(raw), CompressionMode.Decompress);
                using MemoryStream plain = new();
                await gzip.CopyToAsync(plain, cancellationToken);
                raw = plain.ToArray();
            }

            Deliveries.Enqueue((Encoding.UTF8.GetString(raw), Stopwatch.GetTimestamp()));
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }

    private sealed class StaticStressCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-stress-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class SteppableClock(DateTimeOffset initial) : TimeProvider
    {
        private DateTimeOffset current = initial;

        public override DateTimeOffset GetUtcNow() => current;

        public void Advance(TimeSpan delta) => current = current.Add(delta);
    }
}
