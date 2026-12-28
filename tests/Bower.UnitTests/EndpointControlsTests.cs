using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Core;
using Bower.Integrity;
using Bower.Jobs;
using Bower.Management.Api;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.UnitTests;

public sealed class EndpointControlsTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task ManagedProducerScopes_EnforceFourEyes_SignAndVerifyOnCollector()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory dir = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string keyPath = Path.Combine(dir.Path, "cmd.pem");
        await File.WriteAllTextAsync(keyPath, privatePem, ct);
        ManagementCommandSigner signer = ManagementCommandSigner.FromFile(keyPath);

        ManagementStore store = new(Path.Combine(dir.Path, "mgmt.db"));
        await store.InitializeAsync(ct);
        await RegisterActiveCollectorAsync(store, "edge-01", "production", "collector-oid-1", ct);

        ProducerScopeRecord created = await store.CreateProducerScopeAsync(
            new ProducerScopeRequest("production", "default", "checkout-api", "production", "Onboard checkout"),
            "author-1", "Alice", Now, ct);
        Assert.Equal("Pending", created.Status);

        // Four-eyes: author cannot approve their own request.
        await Assert.ThrowsAsync<SelfApprovalException>(() =>
            store.ReviewProducerScopeAsync(created.Id, true, "Self", "author-1", "Alice", Now, ct));

        ProducerScopeRecord? approved = await store.ReviewProducerScopeAsync(
            created.Id, true, "Approved by security", "approver-2", "Bob", Now.AddMinutes(1), ct);
        Assert.Equal("Approved", approved?.Status);

        // Onboarding kit contains copy-paste dev snippets and no secrets.
        ProducerScopeOnboardingKit? kit = await store.BuildProducerScopeOnboardingKitAsync(created.Id, ct);
        Assert.NotNull(kit);
        Assert.Contains("checkout-api", kit.DotNetSnippet, StringComparison.Ordinal);
        Assert.Contains("checkout-api", kit.CurlSnippet, StringComparison.Ordinal);

        // Signed deployment verifies on collector and updates ProducerAuthorizationHolder.
        SignedProducerScopeDeployment? deployment = await store.BuildSignedProducerScopeDeploymentAsync(
            "edge-01", "collector-oid-1", signer, Now.AddMinutes(2), ct);
        Assert.NotNull(deployment);
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(
            deployment, ManagementJsonContext.Default.SignedProducerScopeDeployment);

        VerifiedProducerScopeDeployment? verified = ManagedEndpointControlVerifier.VerifyProducerScopes(
            wire, "edge-01", [publicPem], Now.AddMinutes(3));
        Assert.NotNull(verified);
        Assert.Null(ManagedEndpointControlVerifier.VerifyProducerScopes(wire, "other-collector", [publicPem], Now.AddMinutes(3)));

        ManualTimeProvider scopeClock = new(Now);
        ProducerAuthorizationHolder holder = new(ProducerAuthorization.FromJson(null), scopeClock);
        using JsonDocument candidate = JsonDocument.Parse(
            """{"application":{"name":"checkout-api","environment":"production"}}""");
        Assert.False(holder.IsAuthorized("default", candidate.RootElement));

        holder.ApplyManagedScopes(verified.Authorization, verified.ScopesHash, verified.ExpiresAt);
        Assert.True(holder.IsAuthorized("default", candidate.RootElement));

        // Revocation removes scope from subsequent signed deployments.
        ProducerScopeRecord? revoked = await store.RevokeProducerScopeAsync(
            created.Id, "Decommissioned", "admin-3", "Admin", Now.AddMinutes(4), ct);
        Assert.Equal("Revoked", revoked?.Status);
        SignedProducerScopeDeployment? afterRevoke = await store.BuildSignedProducerScopeDeploymentAsync(
            "edge-01", "collector-oid-1", signer, Now.AddMinutes(5), ct);
        Assert.Empty(afterRevoke!.Scopes);
        scopeClock.Advance(TimeSpan.FromHours(23));
        holder.ApplyManagedScopes(verified.Authorization, verified.ScopesHash, verified.ExpiresAt.AddHours(1));
        scopeClock.Advance(TimeSpan.FromHours(1.5));
        Assert.True(holder.IsAuthorized("default", candidate.RootElement));
        scopeClock.Advance(TimeSpan.FromHours(1));
        Assert.False(holder.IsAuthorized("default", candidate.RootElement));
        Assert.Null(holder.ManagedScopesHash);
    }

    [Fact]
    public async Task ActiveCollectorCannotChangeEnvironmentOnRegistration()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory dir = new();
        ManagementStore store = new(Path.Combine(dir.Path, "management.db"));
        await store.InitializeAsync(ct);
        await RegisterActiveCollectorAsync(store, "edge", "staging", "principal", ct);
        var registration = new Bower.Management.Api.CollectorRegistration("edge", "host", "production", "1", "cfg", "pol", [], []);
        await Assert.ThrowsAsync<CollectorStateException>(() => store.RegisterAsync(registration, "principal", Now, ct));
        await Assert.ThrowsAsync<CollectorStateException>(() => store.RegisterAsync(registration, "principal", Now, ct));
        CollectorRecord collector = (await store.GetAsync("edge", ct))!;
        Assert.Equal("staging", collector.Environment);
        Assert.Equal("production", collector.ReportedEnvironment);
        Assert.Single(await store.ListAuditAsync(ct), entry => entry.Action == "collector.environment-change-denied");
        collector = await store.RegisterAsync(registration with { Environment = "staging" }, "principal", Now, ct);
        Assert.Null(collector.ReportedEnvironment);
    }

    [Fact]
    public async Task ManagedEndpointConfig_EnforcesFourEyes_SignsAndExportsAmaEnv()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory dir = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string keyPath = Path.Combine(dir.Path, "cmd.pem");
        await File.WriteAllTextAsync(keyPath, privatePem, ct);
        ManagementCommandSigner signer = ManagementCommandSigner.FromFile(keyPath);

        ManagementStore store = new(Path.Combine(dir.Path, "mgmt.db"));
        await store.InitializeAsync(ct);
        await RegisterActiveCollectorAsync(store, "edge-01", "production", "collector-oid-1", ct);

        CollectorEndpointConfigRecord created = await store.CreateEndpointConfigAsync(
            new CollectorEndpointConfigRequest(
                "production",
                "ama-syslog",
                "Switch prod Linux fleet to AMA syslog",
                AmaSyslogFacility: "local4",
                AmaSyslogMaxBytes: 7680,
                IngestRatePerMinute: 1200,
                IntakePaused: true),
            "op-1", "Operator", Now, ct);

        await Assert.ThrowsAsync<SelfApprovalException>(() =>
            store.ReviewEndpointConfigAsync(created.Id, true, "Self", "op-1", "Operator", Now, ct));

        CollectorEndpointConfigRecord? approved = await store.ReviewEndpointConfigAsync(
            created.Id, true, "LGTM", "approver-1", "Approver", Now.AddMinutes(1), ct);
        Assert.Equal("Approved", approved?.Status);

        CollectorEndpointConfigEnvPreview? env = await store.BuildEndpointConfigEnvPreviewAsync(created.Id, ct);
        Assert.NotNull(env);
        Assert.Contains("BOWER_OUTPUT=ama-syslog", env.EnvContent, StringComparison.Ordinal);
        Assert.Contains("BOWER_AMA_SYSLOG_FACILITY=local4", env.EnvContent, StringComparison.Ordinal);
        Assert.DoesNotContain("BOWER_INGEST_RATE_PER_MINUTE=", env.EnvContent, StringComparison.Ordinal);
        Assert.DoesNotContain("BOWER_MANAGEMENT_HEARTBEAT_SECONDS=", env.EnvContent, StringComparison.Ordinal);
        Assert.Contains("BOWER_INGEST_RATE_PER_SECOND=", env.EnvContent, StringComparison.Ordinal);

        await Assert.ThrowsAsync<ArgumentException>(() => store.CreateEndpointConfigAsync(
            new CollectorEndpointConfigRequest(
                "production",
                "ama-spool",
                "Test relative path",
                AmaSpoolPath: "relative/spool/path"),
            "op-1", "Operator", Now, ct));

        SignedCollectorEndpointConfig? signed = await store.BuildSignedEndpointConfigDeploymentAsync(
            "edge-01", "collector-oid-1", signer, Now.AddMinutes(2), ct);
        Assert.NotNull(signed);
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(
            signed, ManagementJsonContext.Default.SignedCollectorEndpointConfig);

        VerifiedEndpointConfig? verified = ManagedEndpointControlVerifier.VerifyEndpointConfig(
            wire, "edge-01", [publicPem], Now.AddMinutes(3));
        Assert.NotNull(verified);
        Assert.Equal("ama-syslog", verified.OutputMode);
        Assert.True(verified.IntakePaused);
    }

    [Fact]
    public async Task FleetBulkActions_IssueCommandsAndAssignPolicyAcrossEnvironment()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory dir = new();
        (string privatePem, _, _) = DetachedSigner.GenerateKeyPair();
        string keyPath = Path.Combine(dir.Path, "cmd.pem");
        await File.WriteAllTextAsync(keyPath, privatePem, ct);
        ManagementCommandSigner signer = ManagementCommandSigner.FromFile(keyPath);

        ManagementStore store = new(Path.Combine(dir.Path, "mgmt.db"));
        await store.InitializeAsync(ct);
        await RegisterActiveCollectorAsync(store, "edge-01", "production", "oid-1", ct,
            [CollectorCommandTypes.PauseIntake, CollectorCommandTypes.ResumeIntake]);
        await RegisterActiveCollectorAsync(store, "edge-02", "production", "oid-2", ct,
            [CollectorCommandTypes.RunCanary]);

        FleetBulkActionResult cmdResult = await store.BulkIssueCommandAsync(
            new FleetBulkCommandRequest(CollectorCommandTypes.PauseIntake, "Incident containment", Environment: "production"),
            signer, "admin-1", "Admin", Now, ct);
        Assert.Equal(2, cmdResult.Matched);
        Assert.Equal(1, cmdResult.Succeeded);
        Assert.Equal(1, cmdResult.Skipped);
        Assert.Contains(cmdResult.Results, r => r.CollectorId == "edge-01" && r.Outcome == "issued");
        Assert.Contains(cmdResult.Results, r => r.CollectorId == "edge-02" && r.Detail == "unsupported-capability");

        FleetBulkActionResult policyResult = await store.BulkAssignPolicyAsync(
            new FleetBulkPolicyRequest("sha256:newpolicy", "Rollout v2", Environment: "production"),
            "admin-1", "Admin", Now.AddMinutes(1), ct);
        Assert.Equal(2, policyResult.Succeeded);
        Assert.Equal("sha256:newpolicy", (await store.GetAsync("edge-01", ct))?.DesiredPolicyHash);
        Assert.Equal("sha256:newpolicy", (await store.GetAsync("edge-02", ct))?.DesiredPolicyHash);
    }

    [Fact]
    public async Task CollectorCommands_PauseResumeDrainAndReplayDeadLettersWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory dir = new();
        FakeClock clock = new(Now);
        SqliteEventStore store = new(Path.Combine(dir.Path, "queue.db"), 10 * 1024 * 1024, clock);
        await store.InitializeAsync(ct);

        await store.EnqueueAsync(new QueuedEvent("dlq-1", """{"eventId":"dlq-1"}""", "pol", Now.AddMinutes(-5)), ct);
        IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(1, TimeSpan.FromMinutes(1), ct);
        await store.MarkDeadLetteredAsync(leased[0].EventId, "transient-error", leased[0].LeaseToken, ct);
        Assert.Equal(1, (await store.GetSnapshotAsync(ct)).DeadLettered);

        CollectorIntakeGate gate = new(clock);
        ManagementCommandLedger ledger = new(Path.Combine(dir.Path, "cmds"), clock);
        ManagementCommandWorker worker = new(
            new ManagementCommandInbox(),
            ledger,
            new RecurringJobRegistry(),
            new SecurityEventProcessor(new JsonEventRedactor(), new DeterministicPolicyEvaluator([]), store, clock),
            new CollectorIdentity("edge-01", "1.0.1", "test", "cfg"),
            new CollectorSettings
            {
                ListenUrl = "http://127.0.0.1:4319",
                PolicyDirectory = dir.Path,
                CollectorId = "edge-01",
                QueuePath = Path.Combine(dir.Path, "queue.db")
            },
            clock,
            new NoopLifetime(),
            NullLogger<ManagementCommandWorker>.Instance,
            enrolment: null,
            intakeGate: gate,
            eventStore: store);

        Assert.False(gate.IsPaused);
        await worker.ExecuteOneAsync(Command("cmd-1", ManagementCommandTypes.PauseIntake), ct);
        Assert.True(gate.IsPaused);

        await worker.ExecuteOneAsync(Command("cmd-2", ManagementCommandTypes.ResumeIntake), ct);
        Assert.False(gate.IsPaused);

        await worker.ExecuteOneAsync(Command("cmd-3", ManagementCommandTypes.DrainQueue), ct);
        Assert.True(gate.IsPaused);

        await worker.ExecuteOneAsync(Command("cmd-4", ManagementCommandTypes.ReplayDeadLetters), ct);
        QueueSnapshot afterReplay = await store.GetSnapshotAsync(ct);
        Assert.Equal(0, afterReplay.DeadLettered);
        Assert.Equal(1, afterReplay.Queued);
    }

    [Fact]
    public void ManagedEndpointControlVerifier_FailsClosedOnEscapedLoneSurrogatesInPayloads()
    {
        (_, string publicPem, string keyId) = DetachedSigner.GenerateKeyPair();
        string issuedAt = ManagementCommandVerifier.FormatTimestamp(Now);
        string expiresAt = ManagementCommandVerifier.FormatTimestamp(Now.AddHours(1));

        string badScopesJson = $$"""
            {
              "kind": "{{ManagedEndpointControlVerifier.ProducerScopesKind}}",
              "collectorId": "edge-01",
              "environment": "production",
              "issuedAt": "{{issuedAt}}",
              "expiresAt": "{{expiresAt}}",
              "scopesHash": "sha256:0000",
              "scopes": [{"producer": "p\uD800"}],
              "signature": {"algorithm": "ECDSA-P256-SHA256", "keyId": "{{keyId}}", "value": "AAAA"}
            }
            """;
        Assert.Null(ManagedEndpointControlVerifier.VerifyProducerScopes(
            Encoding.UTF8.GetBytes(badScopesJson), "edge-01", [publicPem], Now.AddMinutes(1)));

        string badConfigJson = $$"""
            {
              "kind": "{{ManagedEndpointControlVerifier.EndpointConfigKind}}",
              "collectorId": "edge-01",
              "environment": "production",
              "configId": "cfg-1",
              "configHash": "sha256:0000",
              "outputMode": "ama-spool",
              "amaSpoolPath": "/var/spool/bad\uD800",
              "intakePaused": false,
              "issuedAt": "{{issuedAt}}",
              "expiresAt": "{{expiresAt}}",
              "signature": {"algorithm": "ECDSA-P256-SHA256", "keyId": "{{keyId}}", "value": "AAAA"}
            }
            """;
        Assert.Null(ManagedEndpointControlVerifier.VerifyEndpointConfig(
            Encoding.UTF8.GetBytes(badConfigJson), "edge-01", [publicPem], Now.AddMinutes(1)));
    }

    private static VerifiedManagementCommand Command(string id, string command) =>
        new(id, command, $"nonce-{id}", Now, Now.AddMinutes(15));

    private static async Task RegisterActiveCollectorAsync(
        ManagementStore store,
        string collectorId,
        string environment,
        string oid,
        CancellationToken ct,
        IReadOnlyList<string>? capabilities = null)
    {
        await store.RegisterAsync(
            new Bower.Management.Api.CollectorRegistration(collectorId, $"host-{collectorId}", environment, "1.0.1", "cfg", "pol", [], []),
            oid, Now.AddMinutes(-10), ct);
        await store.DecideAsync(
            collectorId, CollectorStatus.Approved, "approved", "Approved", "approver-1", "Approver", Now.AddMinutes(-9), ct);
        await store.ExchangeHeartbeatAsync(
            collectorId,
            new Bower.Management.Api.CollectorHeartbeat("1.0.1", "cfg", "pol", 0, "healthy", [], [], null, null, 0, SchemaVersion: 2, CommandCapabilities: capabilities),
            oid, Now.AddMinutes(-1), ct);
    }

    private sealed class FakeClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class NoopLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() { }
    }
}
