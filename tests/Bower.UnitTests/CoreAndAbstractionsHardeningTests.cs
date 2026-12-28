using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Core;

namespace Bower.UnitTests;

public sealed class CoreAndAbstractionsHardeningTests
{
    [Fact]
    public void HttpGuardHelpers_ReadRetryAfter_ClampsHugeDeltaWithoutOverflow()
    {
        DateTimeOffset nearMax = new(9999, 12, 31, 23, 50, 0, TimeSpan.Zero);
        TimeSpan maxDelay = TimeSpan.FromMinutes(5);

        // Max valid RetryConditionHeaderValue delta (int.MaxValue seconds) near DateTimeOffset.MaxValue
        // previously threw ArgumentOutOfRangeException from now.Add(delta).
        RetryConditionHeaderValue huge = new(TimeSpan.FromSeconds(int.MaxValue));
        DateTimeOffset? clamped = HttpGuardHelpers.ReadRetryAfter(huge, nearMax, maxDelay);
        Assert.Equal(nearMax.Add(maxDelay), clamped);

        DateTimeOffset now = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
        Assert.Null(HttpGuardHelpers.ReadRetryAfter(new RetryConditionHeaderValue(TimeSpan.Zero), now, maxDelay));
        Assert.Null(HttpGuardHelpers.ReadRetryAfter(new RetryConditionHeaderValue(now.AddSeconds(-5)), now, maxDelay));
        Assert.Equal(now.AddSeconds(30), HttpGuardHelpers.ReadRetryAfter(new RetryConditionHeaderValue(TimeSpan.FromSeconds(30)), now, maxDelay));
        Assert.Throws<ArgumentOutOfRangeException>(() => HttpGuardHelpers.ReadRetryAfter(huge, now, TimeSpan.FromSeconds(-1)));
    }

    [Fact]
    public async Task HttpGuardHelpers_ReadBoundedAndReadCaBundle_ValidateArgumentsAndBounds()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using MemoryStream stream = new([1, 2, 3]);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => HttpGuardHelpers.ReadBoundedAsync(stream, -1, cancellation));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => HttpGuardHelpers.ReadBoundedAsync(stream, 10, cancellation, bufferSize: 0));

        using TemporaryDirectory directory = new();
        string hugeBundle = Path.Combine(directory.Path, "huge-ca.pem");
        File.WriteAllBytes(hugeBundle, new byte[1_100_000]);
        InvalidOperationException hugeError = Assert.Throws<InvalidOperationException>(
            () => HttpGuardHelpers.ReadCaBundle(hugeBundle, "TEST_CA_BUNDLE"));
        Assert.Contains("TEST_CA_BUNDLE", hugeError.Message, StringComparison.Ordinal);

        // Non-self-signed intermediate must be rejected when requireSelfSignedRoots is true.
        using RSA rootKey = RSA.Create(2048);
        CertificateRequest rootReq = new("CN=Root CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 rootCert = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        using RSA interKey = RSA.Create(2048);
        CertificateRequest interReq = new("CN=Intermediate CA", interKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 interCert = interReq.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(15), [1, 2, 3, 4]);

        string interPath = Path.Combine(directory.Path, "intermediate.pem");
        File.WriteAllText(interPath, interCert.ExportCertificatePem());
        InvalidOperationException interError = Assert.Throws<InvalidOperationException>(
            () => HttpGuardHelpers.ReadCaBundle(interPath, "TEST_ROOT_CA", requireSelfSignedRoots: true));
        Assert.Contains("self-signed root CA", interError.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void EventTap_ValidatesOptionsAtConstruction()
    {
        FakeClock clock = new(TestEvents.Now);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumSessions = -1 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumEventsPerSecond = 0 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumEvents = 0 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumEventBytes = -1 }, clock));
        Assert.Throws<ArgumentOutOfRangeException>(() => new EventTap(new EventTapOptions { MaximumDuration = TimeSpan.Zero }, clock));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(70000)]
    public void ProducerAuthorization_RejectsOutOfRangeConfigPortsAndOversizedFiles(int badPort)
    {
        string json = $$"""
            [
              {
                "producer": "svc-1",
                "application": { "name": "portal", "environment": "prod" },
                "source": { "port": {{badPort}} }
              }
            ]
            """;
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(json));

        using TemporaryDirectory directory = new();
        string bigScopes = Path.Combine(directory.Path, "scopes.json");
        File.WriteAllBytes(bigScopes, new byte[ProducerAuthorization.MaximumScopesBytes + 1024]);
        Assert.Throws<FormatException>(() => new ProducerAuthorization(bigScopes));
    }

    [Fact]
    public void SourceExpectationsLoader_RejectsOversizedFileDuringStreamingRead()
    {
        using TemporaryDirectory directory = new();
        string bigExpectations = Path.Combine(directory.Path, "expectations.json");
        File.WriteAllBytes(bigExpectations, new byte[300 * 1024]);

        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.LoadFile(bigExpectations));
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(new string(' ', 300 * 1024)));

        string bomExpectations = "\uFEFF" + """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SourceExpectations",
              "sources": [
                { "application": "payroll", "environment": "production", "maximumSilenceMinutes": 30 }
              ]
            }
            """;
        Assert.Single(SourceExpectationsLoader.Parse(bomExpectations).Sources);

        string controlExpectations = """
            {
              "apiVersion": "bower.security/v1",
              "kind": "SourceExpectations",
              "sources": [
                { "application": "pay\u0000roll", "environment": "production", "maximumSilenceMinutes": 30 }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(controlExpectations));
    }

    [Fact]
    public void ProducerAuthorization_RejectsControlCharactersInProducerId()
    {
        string controlProducer = """
            [
              {
                "producer": "svc\u00001",
                "application": { "name": "portal", "environment": "prod" }
              }
            ]
            """;
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(controlProducer));
    }

    [Fact]
    public void PipelineTelemetry_IgnoresUnknownSourcesInMarkChangedAndValidatesBusiestMaximum()
    {
        FakeClock clock = new(TestEvents.Now);
        PipelineTelemetry telemetry = new(clock);
        telemetry.MarkChanged([new SourceActivity("unknown-app", "prod", TestEvents.Now, 1)]);

        Assert.Empty(telemetry.TakeChangedSources());
        Assert.Throws<ArgumentOutOfRangeException>(() => telemetry.BusiestSources(-1));
    }

    [Fact]
    public async Task CoreAndPersistence_HardenDuplicateJsonKeysBomManifestsSurrogatesAndTimeoutClamping()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // SourceExpectationsLoader rejects duplicate keys, unpaired UTF-16 surrogates, and >128-char names.
        const string dupExpectations = """
            {
              "apiVersion": "bower.security/v1",
              "apiVersion": "bower.security/v1",
              "kind": "SourceExpectations",
              "sources": [
                { "application": "payroll", "environment": "production", "maximumSilenceMinutes": 30 }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(dupExpectations));
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse("{\"apiVersion\":\"\uD800\"}"));
        string longNameExpectations = $$"""
            {
              "apiVersion": "bower.security/v1",
              "kind": "SourceExpectations",
              "sources": [
                { "application": "{{new string('a', 129)}}", "environment": "production", "maximumSilenceMinutes": 30 }
              ]
            }
            """;
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(longNameExpectations));

        // ProducerAuthorization.FromJson wraps unpaired UTF-16 surrogates into FormatException cleanly.
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson("[{\"producer\":\"\uD800\"}]"));

        // SecurityEventProcessor handles unpaired UTF-16 surrogates (including archive-replay markers) without throwing.
        Assert.Null(SecurityEventProcessor.ArchiveReplayOrigin("{\"labels\":{\"bowerReplay\":\"archive\",\"bowerReplayCollectorId\":\"\uD800\"}}"));
        FakeClock clock = new(TestEvents.Now);
        SecurityEventProcessor processor = new(
            new Bower.Redaction.JsonEventRedactor(),
            new Bower.PolicyEngine.DeterministicPolicyEvaluator([]),
            new RequestEventBuffer(),
            clock);
        ProcessingResult surrogateResult = await processor.ProcessAsync(
            "{\"labels\":{\"bowerReplay\":\"archive\"},\"eventId\":\"\uD800\"}",
            new CollectorIdentity("col-1", "1.0.0", "test", "sha256:cfg"),
            ct);
        Assert.Equal(DecisionAction.Quarantine, surrogateResult.Action);

        // ReplayContent handles unpaired UTF-16 surrogates safely without throwing ArgumentException.
        string surrogatePayload = "{\"eventId\":\"\uD800\"}";
        string hash = Bower.Persistence.ReplayContent.ComputeHash(surrogatePayload);
        Assert.StartsWith(Bower.Persistence.ReplayContent.ExactHashPrefix, hash, StringComparison.Ordinal);
        string keyedHash = Bower.Persistence.ReplayContent.ComputeRotationSafeHash(
            surrogatePayload, surrogatePayload, "evt-1", new byte[32]);
        Assert.StartsWith(Bower.Persistence.ReplayContent.KeyedHashPrefix, keyedHash, StringComparison.Ordinal);

        // QueueBackup accepts UTF-8 BOM manifest, rejects duplicate-key manifests, and clamps huge busyTimeout.
        using TemporaryDirectory temp = new();
        string dbPath = Path.Combine(temp.Path, "queue.db");
        Bower.Persistence.SqliteEventStore store = new(dbPath, 16 * 1_048_576, clock);
        await store.InitializeAsync(ct);

        string backupPath = Path.Combine(temp.Path, "queue.backup.db");
        Bower.Persistence.QueueBackupManifest manifest = await Bower.Persistence.QueueBackup.CreateAsync(
            dbPath,
            backupPath,
            "col-1",
            clock,
            busyTimeout: TimeSpan.FromDays(30),
            cancellationToken: ct);
        Assert.Equal("col-1", manifest.CollectorId);

        string manifestPath = backupPath + Bower.Persistence.QueueBackup.ManifestSuffix;
        string manifestJson = File.ReadAllText(manifestPath);
        string bomManifestPath = Path.Combine(temp.Path, "bom.manifest.json");
        File.WriteAllText(bomManifestPath, "\uFEFF" + manifestJson);
        Bower.Persistence.QueueBackupManifest bomRead = await Bower.Persistence.QueueBackup.ReadManifestAsync(bomManifestPath, ct);
        Assert.Equal("col-1", bomRead.CollectorId);

        string dupManifestPath = Path.Combine(temp.Path, "dup.manifest.json");
        File.WriteAllText(dupManifestPath, manifestJson.Insert(1, "\"apiVersion\":\"bower.security/v1\","));
        await Assert.ThrowsAsync<InvalidDataException>(() => Bower.Persistence.QueueBackup.ReadManifestAsync(dupManifestPath, ct));

        // QueueArchive rejects duplicate-key manifests and handles UTF-8 BOM manifests cleanly.
        string archiveDir = Path.Combine(temp.Path, "archive");
        await store.EnqueueAsync(new QueuedEvent("evt-arch-1", "fp-arch-1", """{"eventId":"evt-arch-1"}""", TestEvents.Now), ct);
        Bower.Persistence.QueueArchive archive = new(archiveDir, "col-1", clock);
        await archive.ArchiveAsync(store, ct);
        string archManifestPath = Directory.EnumerateFiles(archiveDir, "segment-*.manifest.json").Single();
        string archManifestJson = File.ReadAllText(archManifestPath);

        File.WriteAllText(archManifestPath, "\uFEFF" + archManifestJson);
        Assert.True((await archive.VerifyAsync(cancellationToken: ct)).Intact);

        File.WriteAllText(archManifestPath, archManifestJson.Insert(1, "\"apiVersion\":\"bower.security/v1\","));
        Bower.Persistence.ArchiveVerification broken = await archive.VerifyAsync(cancellationToken: ct);
        Assert.False(broken.Intact);
        Assert.Equal("manifest-invalid", broken.BreakReason);
    }

    [Fact]
    public async Task SecurityEventProcessor_TreatsNonCallerRedactionCancellationAsRedactionFailure()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        FakeClock clock = new(TestEvents.Now);
        RequestEventBuffer buffer = new();
        NonCallerCancellingRedactor redactor = new();
        SecurityEventProcessor processor = new(
            redactor,
            new Bower.PolicyEngine.DeterministicPolicyEvaluator([]),
            buffer,
            clock);

        string validEventJson = JsonSerializer.Serialize(
            TestEvents.AuthenticationFailure(TestEvents.Now, "evt-redact-cancel"),
            BowerJson.Options);
        ProcessingResult result = await processor.ProcessAsync(
            validEventJson,
            new CollectorIdentity("col-1", "1.0.0", "test", "sha256:cfg"),
            ct);

        Assert.True(redactor.Called);
        Assert.Equal(DecisionAction.Quarantine, result.Action);
        Assert.Equal(ProcessingStage.Redaction, result.Stage);
        Assert.False(result.Queued);
        Assert.Empty(buffer.Events);
    }

    [Fact]
    public void SqliteEventStore_ReadStrings_RejectsRawAndEscapedUnpairedSurrogatesAsInvalidData()
    {
        string rawSurrogate = $"[\"bad{'\uD800'}\"]";
        Assert.Throws<InvalidDataException>(() => Bower.Persistence.SqliteEventStore.ReadStrings(rawSurrogate));
        Assert.Throws<InvalidDataException>(() => Bower.Persistence.SqliteEventStore.ReadStrings("""["bad\uD800"]"""));
        Assert.Equal(["ok"], Bower.Persistence.SqliteEventStore.ReadStrings("""["ok"]"""));
    }

    [Fact]
    public async Task EventTap_EnforcesSessionLimitUnderConcurrentPublishers()
    {
        FakeClock clock = new(TestEvents.Now);
        EventTap tap = new(new EventTapOptions { MaximumEventsPerSecond = 10_000, MaximumEvents = 100 }, clock);
        const int limit = 15;
        using EventTapSession session = tap.TryOpen(new EventTapRequest(
            "op",
            TapPoint.Redacted,
            null,
            null,
            limit,
            TimeSpan.FromSeconds(60),
            1))!;

        ProcessingResult accepted = new(
            DecisionAction.Accept,
            "evt-1",
            Queued: true,
            Duplicate: false,
            Reasons: [],
            PolicyDecision: null);

        using Barrier barrier = new(8);
        Task[] workers = Enumerable.Range(0, 8)
            .Select(_ => Task.Run(() =>
            {
                barrier.SignalAndWait();
                for (int index = 0; index < 200; index++)
                {
                    tap.Publish(accepted, null, """{"eventId":"evt-1"}""");
                }
            }, TestContext.Current.CancellationToken))
            .ToArray();

        await Task.WhenAll(workers);
        Assert.Equal(limit, session.Reader.Count);
        Assert.Equal(0, session.Dropped);
        Assert.Equal(0, session.RateLimited);
    }

    [Fact]
    public void HttpGuardHelpers_ProducerAuthorization_AndSourceExpectations_EnforcePathBomAndSurrogateRules()
    {
        const string loneHigh = "\uD800";
        const string loneLow = "\uDC00";

        // Valid surrogate pair passes; lone surrogates and control chars fail.
        Assert.False(HttpGuardHelpers.ContainsUnpairedSurrogate("ok-\U0001F512"));
        Assert.False(HttpGuardHelpers.ContainsControlOrUnpairedSurrogate("ok-\U0001F512"));
        Assert.True(HttpGuardHelpers.ContainsUnpairedSurrogate($"bad{loneHigh}"));
        Assert.True(HttpGuardHelpers.ContainsUnpairedSurrogate($"bad{loneLow}"));
        Assert.True(HttpGuardHelpers.ContainsControlOrUnpairedSurrogate("bad\u0007path"));

        // ReadBoundedFileBytes rejects control chars and unpaired surrogates in paths.
        Assert.Throws<ArgumentException>(() => HttpGuardHelpers.ReadBoundedFileBytes($"bad{loneHigh}.pem", 1024));
        Assert.Throws<ArgumentException>(() => HttpGuardHelpers.ReadBoundedFileBytes("bad\0.pem", 1024));

        // ReadCaBundle fails closed with InvalidOperationException naming the setting on bad paths.
        InvalidOperationException caError = Assert.Throws<InvalidOperationException>(
            () => HttpGuardHelpers.ReadCaBundle($"bad{loneHigh}.pem", "BOWER_TEST_CA"));
        Assert.Contains("BOWER_TEST_CA", caError.Message, StringComparison.Ordinal);

        // ProducerAuthorization.FromJson accepts UTF-8 BOM and treats BOM + whitespace as default deny.
        ProducerAuthorization bomBlank = ProducerAuthorization.FromJson("\uFEFF   ");
        Assert.Equal(0, bomBlank.ScopeCount);

        const string validScopes = """[{"producer":"edge-1","application":{"name":"billing","environment":"prod"}}]""";
        ProducerAuthorization bomValid = ProducerAuthorization.FromJson("\uFEFF" + validScopes);
        Assert.Equal(1, bomValid.ScopeCount);

        // ProducerAuthorization.FromJson rejects JSON-escaped lone surrogates and control characters.
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(
            """[{"producer":"edge-\uD800","application":{"name":"billing","environment":"prod"}}]"""));
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(
            """[{"producer":"edge-1","application":{"name":"bill\uD800ing","environment":"prod"}}]"""));
        Assert.Throws<FormatException>(() => ProducerAuthorization.FromJson(
            """[{"producer":"edge-1","application":{"name":"billing","environment":"prod"},"source":{"hostname":"host\u0007"}}]"""));

        // SourceExpectationsLoader.Parse rejects raw and JSON-escaped unpaired surrogates.
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(
            $"{{\"apiVersion\":\"bower.security/v1\",\"kind\":\"SourceExpectations\",\"sources\":[{{\"application\":\"app{loneHigh}\",\"environment\":\"prod\",\"maximumSilenceMinutes\":5}}]}}"));
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(
            """{"apiVersion":"bower.security/v1","kind":"SourceExpectations","sources":[{"application":"app\uD800","environment":"prod","maximumSilenceMinutes":5}]}"""));
    }

    private sealed class NonCallerCancellingRedactor : IEventRedactor
    {
        public bool Called { get; private set; }

        public RedactionResult Redact(string rawEventJson)
        {
            Called = true;
            throw new OperationCanceledException("Simulated internal redactor cancellation.");
        }

        public RedactionResult Redact(string rawEventJson, RedactionContext context)
        {
            Called = true;
            throw new OperationCanceledException("Simulated internal redactor cancellation.");
        }
    }
}
