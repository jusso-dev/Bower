using System.Collections.Concurrent;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Packs;
using Bower.Persistence;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.UnitTests;

public sealed class CollectorOperationalReliabilityTests
{
    [Fact]
    public async Task ConfigHotReload_DetectsKubernetesStyleSymlinkSwap_AndReloadsAutomatically()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        string policyDir = Path.Combine(directory.Path, "policies");
        string v1Dir = Path.Combine(policyDir, "..2026_12_28_01");
        string v2Dir = Path.Combine(policyDir, "..2026_12_28_02");
        Directory.CreateDirectory(v1Dir);
        Directory.CreateDirectory(v2Dir);

        string v1File = Path.Combine(v1Dir, "auth.yaml");
        string v2File = Path.Combine(v2Dir, "auth.yaml");
        string v1Yaml = PolicyYaml("1.0.0", "accept");
        string v2Yaml = PolicyYaml("2.0.0", "accept");
        Assert.Equal(v1Yaml.Length, v2Yaml.Length);

        await File.WriteAllTextAsync(v1File, v1Yaml, cancellation);
        await File.WriteAllTextAsync(v2File, v2Yaml, cancellation);
        // Pin identical timestamps and file sizes so only symlink-target resolution detects the swap.
        DateTime fixedUtc = new(2026, 12, 28, 1, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(v1File, fixedUtc);
        File.SetLastWriteTimeUtc(v2File, fixedUtc);

        string dataLink = Path.Combine(policyDir, "..data");
        Directory.CreateSymbolicLink(dataLink, "..2026_12_28_01");
        string policyLink = Path.Combine(policyDir, "auth.yaml");
        File.CreateSymbolicLink(policyLink, Path.Combine("..data", "auth.yaml"));

        CollectorSettings settings = new()
        {
            CollectorId = "symlink-reload-01",
            Environment = "test",
            ListenUrl = "http://127.0.0.1:4319",
            PolicyDirectory = policyDir,
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            OutputType = "none",
            IngestToken = "symlink-reload-test-token-0123456789abcdef",
            SingleTrustDomain = true,
            PolicyWatchEnabled = true,
            PolicyWatchDebounce = TimeSpan.FromMilliseconds(100)
        };

        await using WebApplication app = BuildCollector(settings);
        await CollectorApplication.InitializeAsync(app, cancellation);
        await app.StartAsync(cancellation);

        try
        {
            PolicyBundleHolder holder = app.Services.GetRequiredService<PolicyBundleHolder>();
            ConfigHotReloadService hotReload = app.Services.GetServices<IHostedService>()
                .OfType<ConfigHotReloadService>()
                .Single();

            string initialHash = holder.CurrentBundle.Hash;
            string beforeFingerprint = hotReload.CaptureWatchedFingerprint();

            // Swap ..data -> ..2026_12_28_02, mirroring kubelet ConfigMap updates.
            Directory.Delete(dataLink);
            Directory.CreateSymbolicLink(dataLink, "..2026_12_28_02");

            string afterFingerprint = hotReload.CaptureWatchedFingerprint();
            Assert.NotEqual(beforeFingerprint, afterFingerprint);

            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (string.Equals(holder.CurrentBundle.Hash, initialHash, StringComparison.Ordinal)
                && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(50, cancellation);
            }

            Assert.NotEqual(initialHash, holder.CurrentBundle.Hash);
            Assert.Equal("watch", holder.LastReload?.Trigger);
            Assert.Equal("reloaded", holder.LastReload?.Outcome);
        }
        finally
        {
            await app.StopAsync(cancellation);
        }
    }

    [Fact]
    public async Task QueueDeliveryWorker_PreservesShutdownGraceWindow_WhenCancellationArrivesMidSettlement()
    {
        CancellationToken testCancellation = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory directory = new();
        TimeProvider clock = TimeProvider.System;
        SqliteEventStore inner = new(Path.Combine(directory.Path, "queue.db"), 10 * 1024 * 1024, clock);
        await inner.InitializeAsync(testCancellation);
        await inner.EnqueueAsync(
            new QueuedEvent("evt-mid-shutdown-1", "sha256:evt-mid-shutdown-1", """{"eventId":"evt-mid-shutdown-1"}""", clock.GetUtcNow()),
            testCancellation);

        using CancellationTokenSource stopping = CancellationTokenSource.CreateLinkedTokenSource(testCancellation);
        MidSettlementShutdownStore store = new(inner, stopping);
        StaticOutput output = new();
        QueueDeliveryWorker worker = new(
            store,
            output,
            clock,
            new QueueDeliveryOptions { BusyDelay = TimeSpan.FromMilliseconds(10), SettlementAttempts = 3 },
            NullLogger<QueueDeliveryWorker>.Instance);

        int leased = await worker.DeliverOnceAsync(stopping.Token);
        Assert.Equal(1, leased);
        Assert.True(stopping.IsCancellationRequested);
        Assert.Equal(2, store.DeliveredBatchCalls);

        // Even though host cancellation fired during SQLITE_BUSY settlement, the grace window
        // allowed the retry to persist the acknowledgement so the event will not replay.
        QueueSnapshot snapshot = await inner.GetSnapshotAsync(testCancellation);
        Assert.Equal(1, snapshot.Delivered);
        Assert.Equal(0, snapshot.Uploading);
    }

    [Fact]
    public async Task SystemdWatchdogService_SendsStoppingExactlyOnce_OnShutdown()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        RecordingNotifier notifier = new();
        StubHostApplicationLifetime lifetime = new();
        SystemdWatchdogService service = new(
            new SystemdWatchdogOptions("/run/systemd/notify", TimeSpan.FromMinutes(5)),
            notifier,
            lifetime,
            TimeProvider.System);

        await service.StartAsync(cancellation);
        lifetime.SignalStarted();
        lifetime.SignalStopping();
        await service.StopAsync(cancellation);

        Assert.Contains("READY=1", notifier.States);
        Assert.Equal(1, notifier.States.Count(state => state == "STOPPING=1"));
    }

    [Fact]
    public void CrashRecovery_SweepTemporaryFiles_SkipsUnreadableDirectoryWithoutThrowing()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using SqliteTemporaryDirectory directory = new();
        string readableDir = Path.Combine(directory.Path, "readable");
        string unreadableDir = Path.Combine(directory.Path, "unreadable");
        Directory.CreateDirectory(readableDir);
        Directory.CreateDirectory(unreadableDir);

        DateTimeOffset now = new(2026, 12, 28, 4, 0, 0, TimeSpan.Zero);
        string staleTemp = Path.Combine(readableDir, ".collector-id.0123456789abcdef0123456789abcdef.tmp");
        File.WriteAllText(staleTemp, "stale");
        File.SetLastWriteTimeUtc(staleTemp, now.AddHours(-2).UtcDateTime);

        File.SetUnixFileMode(unreadableDir, UnixFileMode.None);
        try
        {
            int removed = CrashRecovery.SweepTemporaryFiles([unreadableDir, readableDir], now);
            Assert.Equal(1, removed);
            Assert.False(File.Exists(staleTemp));
        }
        finally
        {
            File.SetUnixFileMode(
                unreadableDir,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private static WebApplication BuildCollector(CollectorSettings settings) =>
        CollectorApplication.Build(
            settings,
            configure: builder => builder.WebHost.UseTestServer());

    private static string PolicyYaml(string version, string action) => $$"""
        apiVersion: bower.security/v1
        kind: TelemetryPolicy

        metadata:
          id: BWR-POL-AUTH-FAILURE
          name: Authentication failures
          version: {{version}}
          owner: Security Operations
          reviewDate: 2027-01-01

        match:
          eventCategories:
            - authentication
          eventTypes:
            - authentication_failure

        requirements:
          requiredFields:
            - timeGenerated
            - eventType
            - eventResult
            - application.name
          atLeastOne:
            - actor.userId
            - actor.username

        decision:
          action: {{action}}
          minimumValueScore: 70
          neverSample: true

        routing:
          profile: authentication
          destination: security-events
        """;

    private sealed class StaticOutput : IOutputAdapter
    {
        public string Id => "static";

        public Task<DeliveryResult> DeliverAsync(
            IReadOnlyList<QueuedEvent> events,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new DeliveryResult(events.Select(item => item.EventId).ToArray(), [], "ack-mid-shutdown"));
    }

    private sealed class MidSettlementShutdownStore(
        IDurableEventStore inner,
        CancellationTokenSource hostShutdown) : IDurableEventStore
    {
        public int DeliveredBatchCalls { get; private set; }

        public Task<IReadOnlyList<string>> MarkDeliveredBatchAsync(
            IReadOnlyList<string> eventIds,
            string acknowledgement,
            IReadOnlyDictionary<string, string>? leaseTokens,
            CancellationToken cancellationToken = default)
        {
            DeliveredBatchCalls++;
            if (DeliveredBatchCalls == 1)
            {
                // Host shutdown begins right as the first SQLite settlement attempt hits SQLITE_BUSY.
                hostShutdown.Cancel();
                throw new SqliteException("database is locked", 5);
            }

            Assert.False(cancellationToken.IsCancellationRequested);
            return inner.MarkDeliveredBatchAsync(eventIds, acknowledgement, leaseTokens, cancellationToken);
        }

        public Task InitializeAsync(CancellationToken cancellationToken = default) => inner.InitializeAsync(cancellationToken);
        public Task<EnqueueResult> EnqueueAsync(QueuedEvent candidate, CancellationToken cancellationToken = default) => inner.EnqueueAsync(candidate, cancellationToken);
        public Task<IReadOnlyList<QueuedEvent>> LeaseAsync(int maximumCount, TimeSpan leaseDuration, CancellationToken cancellationToken = default) => inner.LeaseAsync(maximumCount, leaseDuration, cancellationToken);
        public Task MarkDeliveredAsync(string eventId, string acknowledgement, string? leaseToken, CancellationToken cancellationToken = default) => inner.MarkDeliveredAsync(eventId, acknowledgement, leaseToken, cancellationToken);
        public Task MarkRetryingAsync(string eventId, string failureCode, DateTimeOffset retryAfter, string? leaseToken, CancellationToken cancellationToken = default) => inner.MarkRetryingAsync(eventId, failureCode, retryAfter, leaseToken, cancellationToken);
        public Task MarkDeadLetteredAsync(string eventId, string failureCode, string? leaseToken, CancellationToken cancellationToken = default) => inner.MarkDeadLetteredAsync(eventId, failureCode, leaseToken, cancellationToken);
        public Task<IReadOnlyList<string>> MarkFailedBatchAsync(IReadOnlyList<FailureSettlement> failures, CancellationToken cancellationToken = default) => inner.MarkFailedBatchAsync(failures, cancellationToken);
        public Task<QueueSnapshot> GetSnapshotAsync(CancellationToken cancellationToken = default) => inner.GetSnapshotAsync(cancellationToken);
        public Task<int> PurgeDeliveredAsync(DateTimeOffset deliveredBefore, int maximumCount, CancellationToken cancellationToken = default) => inner.PurgeDeliveredAsync(deliveredBefore, maximumCount, cancellationToken);
        public Task<int> PurgeDeliveredAsync(DateTimeOffset deliveredBefore, int maximumCount, long archivedThroughSequence, CancellationToken cancellationToken = default) => inner.PurgeDeliveredAsync(deliveredBefore, maximumCount, archivedThroughSequence, cancellationToken);
        public Task<int> CloseExpiredSuppressionWindowsAsync(DateTimeOffset now, Func<SuppressionWindow, QueuedEvent> createSummary, CancellationToken cancellationToken = default) => inner.CloseExpiredSuppressionWindowsAsync(now, createSummary, cancellationToken);
        public Task<IReadOnlyList<SourceActivity>> GetSourceActivityAsync(CancellationToken cancellationToken = default) => inner.GetSourceActivityAsync(cancellationToken);
        public Task UpsertSourceActivityAsync(IReadOnlyCollection<SourceActivity> activity, CancellationToken cancellationToken = default) => inner.UpsertSourceActivityAsync(activity, cancellationToken);
        public Task<IReadOnlyList<SourceMonitoring>> GetSourceMonitoringAsync(CancellationToken cancellationToken = default) => inner.GetSourceMonitoringAsync(cancellationToken);
        public Task<IReadOnlyList<SourceMonitoring>> StartSourceMonitoringAsync(IReadOnlyCollection<SourceMonitoring> expected, CancellationToken cancellationToken = default) => inner.StartSourceMonitoringAsync(expected, cancellationToken);
        public Task MaintainAsync(CancellationToken cancellationToken = default) => inner.MaintainAsync(cancellationToken);
        public Task<IReadOnlyList<DeadLetterRecord>> ListDeadLetteredAsync(int maximumCount, CancellationToken cancellationToken = default) => inner.ListDeadLetteredAsync(maximumCount, cancellationToken);
        public Task<int> ReplayDeadLetteredAsync(string? failureCodePrefix, IReadOnlyCollection<string>? eventIds, int maximumCount, CancellationToken cancellationToken = default) => inner.ReplayDeadLetteredAsync(failureCodePrefix, eventIds, maximumCount, cancellationToken);
        public Task<LedgerHead> GetLedgerHeadAsync(CancellationToken cancellationToken = default) => inner.GetLedgerHeadAsync(cancellationToken);
        public Task<LedgerVerification> VerifyLedgerAsync(CancellationToken cancellationToken = default) => inner.VerifyLedgerAsync(cancellationToken);
    }

    private sealed class RecordingNotifier : ISystemdNotifier
    {
        public ConcurrentQueue<string> States { get; } = new();

        public bool Notify(string state)
        {
            States.Enqueue(state);
            return true;
        }
    }

    private sealed class StubHostApplicationLifetime : IHostApplicationLifetime, IDisposable
    {
        private readonly CancellationTokenSource started = new();
        private readonly CancellationTokenSource stopping = new();
        private readonly CancellationTokenSource stopped = new();

        public CancellationToken ApplicationStarted => started.Token;
        public CancellationToken ApplicationStopping => stopping.Token;
        public CancellationToken ApplicationStopped => stopped.Token;

        public void SignalStarted() => started.Cancel();
        public void SignalStopping() => stopping.Cancel();
        public void StopApplication() => stopping.Cancel();

        public void Dispose()
        {
            started.Dispose();
            stopping.Dispose();
            stopped.Dispose();
        }
    }
}
