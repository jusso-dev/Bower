using System.IO.Compression;
using System.Text;
using Bower.Abstractions;
using Bower.Agent.Cloud.Gcp.Auth;
using Bower.Detection;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Management.Api;
using Bower.Output.AmaSpool;
using Bower.Packs;
using Bower.Persistence;
using Bower.Pipeline;
using Bower.PolicyEngine;
using Bower.Redaction;
using Bower.Redaction.Privacy;
using Bower.Source.SqlServer;

namespace Bower.UnitTests;

public sealed class SecurityHardeningTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public void PolicyLoader_RejectsYamlAliasAmplificationBomb()
    {
        StringBuilder sb = new();
        sb.AppendLine("apiVersion: bower.security/v1");
        sb.AppendLine("kind: TelemetryPolicy");
        sb.AppendLine("metadata:");
        sb.AppendLine("  id: BWR-POL-BOMB");
        sb.AppendLine("  name: Bomb");
        sb.AppendLine("  version: 1.0.0");
        sb.AppendLine("  owner: Test");
        sb.AppendLine("match:");
        sb.AppendLine("  eventTypes:");
        sb.Append("    - &big ");
        sb.AppendLine(new string('a', 4096));
        sb.AppendLine("requirements:");
        sb.AppendLine("  requiredFields:");
        for (int i = 0; i < 400; i++)
        {
            sb.AppendLine("    - *big");
        }
        sb.AppendLine("decision:");
        sb.AppendLine("  action: accept");
        sb.AppendLine("  minimumValueScore: 1");
        sb.AppendLine("  neverSample: true");

        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(sb.ToString(), "bomb.yaml"));
    }

    [Fact]
    public void PackArchive_RejectsOversizedUncompressedEntry()
    {
        using TemporaryDirectory directory = new();
        (_, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string archivePath = Path.Combine(directory.Path, "bomb.bowerpack");
        using (ZipArchive zip = ZipFile.Open(archivePath, ZipArchiveMode.Create))
        {
            ZipArchiveEntry manifest = zip.CreateEntry(PackArchive.ManifestEntry, CompressionLevel.SmallestSize);
            using Stream stream = manifest.Open();
            byte[] zeros = new byte[2 * 1024 * 1024]; // > 1 MiB MaximumFileBytes, compresses to ~2 KiB
            stream.Write(zeros);
        }

        Assert.Throws<PackVerificationException>(() => PackArchive.Load(archivePath, [publicPem]));
    }

    [Fact]
    public void GoogleOAuth_RejectsUntrustedUniverseDomainOverride()
    {
        GoogleCredentialFile tampered = new()
        {
            Type = "external_account",
            UniverseDomain = "attacker.example"
        };

        Assert.Throws<InvalidOperationException>(() => GoogleOAuth.UniverseDomain(tampered));
    }

    [Fact]
    public async Task OfflineSiteImport_CannotReactivateRevokedOrOnlineCollector()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        ManagementStore store = new(Path.Combine(directory.Path, "mgmt.db"));
        await store.InitializeAsync(ct);

        await store.RegisterAsync(
            new CollectorRegistration("edge-01", "host-1", "production", "1.0.1", "cfg", "pol", [], []),
            "entra-oid-1",
            Now,
            ct);
        await store.DecideAsync(
            "edge-01", CollectorStatus.Revoked, "rejected", "Not approved", "approver-1", "Approver", Now, ct);

        OfflineSiteReportDocument report = new(
            OfflineSiteReportDocument.CurrentKind,
            "bundle-1",
            "edge-01",
            "host-1",
            "production",
            "1.0.1",
            "pol",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            BundleSequence: 1,
            PreviousBundleHash: string.Empty,
            BundleHash: "sha256:def",
            LedgerSequence: 1,
            LedgerHeadHash: "sha256:abc",
            EventCount: 0,
            QueueDepth: 0,
            DeadLettered: 0,
            ExportedAt: Now.ToString("O"));

        await Assert.ThrowsAsync<OfflineBundleChainException>(() =>
            store.ImportOfflineSiteReportAsync(report, "op-1", "Operator", Now, ct));
    }

    [Fact]
    public async Task UnboundEnrolmentToken_CannotDisplaceLiveEnrolledCollector()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        ManagementStore store = new(Path.Combine(directory.Path, "mgmt.db"));
        await store.InitializeAsync(ct);

        IssuedEnrolmentToken firstToken = await store.CreateEnrolmentTokenAsync(
            new EnrolmentTokenRequest("production", "Initial", "edge-01", 24),
            "admin-1", "Admin", Now, ct);
        (_, string pub1, string cred1) = DetachedSigner.GenerateKeyPair();
        EnrolmentResult first = await store.EnrolAsync(
            new CollectorEnrolmentRequest(firstToken.Token, "edge-01", "host-1", "production", "1.0.1", "cfg", "pol", pub1),
            cred1, pub1, Now, ct);
        Assert.Null(first.Refusal);
        await store.DecideAsync(
            "edge-01", CollectorStatus.Approved, "approved", "Approved", "approver-1", "Approver", Now, ct);

        // Create an unbound environment-scoped token and try to enrol over the live collector.
        IssuedEnrolmentToken unbound = await store.CreateEnrolmentTokenAsync(
            new EnrolmentTokenRequest("production", "Fleet batch", null, 24),
            "admin-1", "Admin", Now, ct);
        (_, string pub2, string cred2) = DetachedSigner.GenerateKeyPair();
        EnrolmentResult second = await store.EnrolAsync(
            new CollectorEnrolmentRequest(unbound.Token, "edge-01", "rogue", "production", "1.0.1", "cfg", "pol", pub2),
            cred2, pub2, Now.AddMinutes(1), ct);

        Assert.Equal(EnrolmentRefusals.CollectorNotEnrollable, second.Refusal);
        CollectorRecord? stillApproved = await store.GetAsync("edge-01", ct);
        Assert.Equal(CollectorStatus.Approved, stillApproved?.Status);
    }

    [Fact]
    public async Task HomeAsync_HonorsCollectorScopedAlertMutes()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        ManagementStore store = new(Path.Combine(directory.Path, "mgmt.db"));
        await store.InitializeAsync(ct);

        await store.RegisterAsync(
            new CollectorRegistration("edge-01", "host-1", "production", "1.0.1", "cfg", "pol", [], []),
            "entra-oid-1",
            Now.AddHours(-2),
            ct);
        await store.DecideAsync(
            "edge-01", CollectorStatus.Approved, "approved", "Approved", "approver-1", "Approver", Now.AddHours(-2), ct);
        await store.ExchangeHeartbeatAsync(
            "edge-01",
            new CollectorHeartbeat("1.0.1", "cfg", "pol", 0, "healthy", [], [], null, null, 0),
            "entra-oid-1",
            Now.AddHours(-2),
            ct);

        // Collector is now offline (> 15 min since last heartbeat). Mute it for this collector only.
        _ = await store.MuteAlertAsync(
            "offline", "edge-01", 60, "Maintenance window", "op-1", "Operator", Now, ct);

        HomeRecord home = await store.HomeAsync(Now, ct);
        HomeAttention offline = Assert.Single(home.Attention, item => item.Id == "offline");
        Assert.True(offline.Muted);
        Assert.Equal("Maintenance window", offline.MuteReason);
    }

    [Fact]
    public async Task QueueArchive_ContinuesAcrossDeadLetterRetentionPurge()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        FakeClock clock = new(Now);
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 10 * 1024 * 1024, clock);
        await store.InitializeAsync(ct);
        QueueArchive archive = new(Path.Combine(directory.Path, "archive"), "edge-01", clock);

        // Enqueue and dead-letter event 1, archive it, purge expired dead letter, then enqueue event 2.
        await store.EnqueueAsync(new QueuedEvent("evt-1", """{"eventId":"evt-1"}""", "pol", Now.AddDays(-10)), ct);
        IReadOnlyList<QueuedEvent> leased = await store.LeaseAsync(1, TimeSpan.FromMinutes(1), ct);
        await store.MarkDeadLetteredAsync(leased[0].EventId, "permanent", leased[0].LeaseToken, ct);

        ArchiveRunResult run1 = await archive.ArchiveAsync(store, ct);
        Assert.Equal(1, run1.Events);

        ArchiveCoverage coverage1 = await archive.VerifyCoverageAsync(store, ct);
        Assert.True(coverage1.Verified);

        DeadLetterPurgeEvidence? purged = await store.PurgeExpiredDeadLettersAsync(
            Now.AddDays(-1), 100, Now, coverage1.ThroughSequence, ct);
        Assert.NotNull(purged);

        await store.EnqueueAsync(new QueuedEvent("evt-2", """{"eventId":"evt-2"}""", "pol", Now.AddMinutes(1)), ct);

        // Archiving must succeed across the dead-letter-purge ledger entry without throwing.
        ArchiveRunResult run2 = await archive.ArchiveAsync(store, ct);
        Assert.Equal(2, run2.Events); // dead-letter-purge evidence + evt-2

        ArchiveVerification verified = await archive.VerifyAsync(cancellationToken: ct);
        Assert.True(verified.Intact, verified.BreakReason);
    }

    [Fact]
    public void PackDetectionRedactor_CachesEngineAndEvaluatesRepeatedEventIds()
    {
        DetectionRule rule = SigmaRuleLoader.LoadYaml(
            """
            id: BWR-DET-CACHE-001
            title: Auth failure test
            version: 1.0.0
            level: high
            detection:
              selection:
                eventType: authentication_failure
              condition: selection
            """,
            "cache-rule.yaml");
        LoadedPolicy policy = PolicyLoader.LoadYaml(
            """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-CACHE
              name: Cache Test
              version: 1.0.0
              owner: Test
            match:
              eventTypes:
                - authentication_failure
            requirements:
              requiredFields:
                - eventType
            decision:
              action: accept
              minimumValueScore: 0
              neverSample: true
            """,
            "policy.yaml");
        PackDetectionRedactor redactor = new(
            new JsonEventRedactor(),
            new DeterministicPolicyEvaluator([policy]),
            [rule]);
        string eventJson = System.Text.Json.JsonSerializer.Serialize(
            new Bower.Contracts.SecurityEventEnvelope
            {
                SchemaVersion = Bower.Contracts.SecurityEventEnvelope.CurrentSchemaVersion,
                EventId = "0194f000-0000-7000-8000-000000000001",
                TimeGenerated = Now,
                EventCategory = Bower.Contracts.SecurityEventCategories.Authentication,
                EventType = Bower.Contracts.SecurityEventTypes.AuthenticationFailure,
                EventAction = "authentication.attempt",
                EventResult = Bower.Contracts.EventResult.Failure,
                Application = new Bower.Contracts.ApplicationContext { Name = "auth-api", Environment = "production" }
            },
            Bower.Contracts.BowerJson.Envelope);

        RedactionResult first = redactor.Redact(eventJson);
        RedactionResult second = redactor.Redact(eventJson);

        Assert.True(first.Succeeded);
        Assert.True(second.Succeeded);
        Assert.Contains("BWR-DET-CACHE-001", first.RedactedJson, StringComparison.Ordinal);
        Assert.Contains("BWR-DET-CACHE-001", second.RedactedJson, StringComparison.Ordinal);
    }

    [Fact]
    public void YamlLoaders_RejectDeeplyNestedYamlAndPolicyLoaderAcceptsUtf8Bom()
    {
        string deeplyNested = new string('[', 80) + "1" + new string(']', 80);

        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(deeplyNested, "deep.yaml"));
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(deeplyNested));
        Assert.Throws<YamlDotNet.Core.YamlException>(() => PipelineDocument.ParseYaml(deeplyNested));

        LoadedPolicy bomPolicy = PolicyLoader.LoadYaml(
            "\uFEFF" +
            """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-BOM-DIRECT
              name: BOM Direct
              version: 1.0.0
              owner: Test
            match:
              eventTypes:
                - authentication_failure
            requirements:
              requiredFields:
                - eventType
            decision:
              action: accept
              minimumValueScore: 0
              neverSample: true
            """,
            "bom.yaml");
        Assert.Equal("BWR-POL-BOM-DIRECT", bomPolicy.Policy.Metadata.Id);
    }

    [Fact]
    public void AmaSpoolAndSqlServerOptions_RejectNulPathsOversizedFilesAndControlSourceId()
    {
        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => new AmaSpoolOutput(new AmaSpoolOptions
        {
            Id = "ama",
            CollectorId = "edge-01",
            StreamName = "Custom-BowerSecurity",
            ActiveDirectory = Path.Combine(directory.Path, "active\0bad"),
            ReadyDirectory = Path.Combine(directory.Path, "ready")
        }));

        Assert.Throws<ArgumentOutOfRangeException>(() => new AmaSpoolOutput(new AmaSpoolOptions
        {
            Id = "ama",
            CollectorId = "edge-01",
            StreamName = "Custom-BowerSecurity",
            ActiveDirectory = Path.Combine(directory.Path, "active"),
            ReadyDirectory = Path.Combine(directory.Path, "ready"),
            MaximumFileBytes = 2L * 1024 * 1024 * 1024
        }));

        SqlServerSourceOptions badSql = new()
        {
            SourceId = "sql\r\nbad",
            ConnectionString = "Server=localhost;Database=Audit;ApplicationIntent=ReadOnly;",
            Table = "SecurityAudit"
        };
        Assert.Throws<ArgumentException>(() => badSql.Validate());
    }

    private sealed class FakeClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
