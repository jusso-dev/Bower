using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Core;
using Bower.Dcr;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction;
using Bower.Source.File;
using Bower.Source.SqlServer;

namespace Bower.UnitTests;

public sealed class CorePersistenceAndPreflightHardeningTests
{
    [Fact]
    public async Task SecurityEventProcessor_EscapedLoneSurrogateInReplayLabelOrCustomRedactorOutput_QuarantinesCleanly()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 10 * 1024 * 1024, clock);
        await store.InitializeAsync(cancellation);

        string valid = JsonSerializer.Serialize(
            TestEvents.AuthenticationFailure(clock.UtcNow) with { EventId = "evt-valid-1" },
            BowerJson.Envelope);
        string replaySurrogate = valid[..^1] + ",\"labels\":{\"bowerReplay\":\"archive\",\"bowerReplayCollectorId\":\"\\uD800\"}}";

        SecurityEventProcessor defaultProcessor = new(
            new JsonEventRedactor(),
            new DeterministicPolicyEvaluator([TestEvents.AuthenticationPolicy()]),
            store,
            clock);
        CollectorIdentity collector = new("collector-1", "0.1.0", "test", "sha256:cfg");

        ProcessingResult replayResult = await defaultProcessor.ProcessAsync(replaySurrogate, collector, cancellation);
        Assert.Equal(DecisionAction.Quarantine, replayResult.Action);
        Assert.False(replayResult.Queued);

        SecurityEventProcessor brokenRedactorProcessor = new(
            new SurrogateReturningRedactor(),
            new DeterministicPolicyEvaluator([TestEvents.AuthenticationPolicy()]),
            store,
            clock);

        ProcessingResult damagedResult = await brokenRedactorProcessor.ProcessAsync(valid, collector, cancellation);
        Assert.Equal(DecisionAction.Quarantine, damagedResult.Action);
        Assert.Contains(ProcessingResult.RedactionUnavailable, damagedResult.Reasons);
        Assert.False(damagedResult.Queued);
    }

    [Fact]
    public void SourceExpectationsLoader_SurrogateBomAndInvalidUtf8_HandledSafely()
    {
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.Parse(
            """{"apiVersion":"bower.security/v1","kind":"SourceExpectations","sources":[{"application":"\uD800","environment":"prod","maximumSilenceMinutes":60}]}"""));

        using TemporaryDirectory directory = new();
        string validJson =
            """{"apiVersion":"bower.security/v1","kind":"SourceExpectations","sources":[{"application":"billing","environment":"prod","maximumSilenceMinutes":60}]}""";
        string padded = validJson + new string(' ', 262_144 - Encoding.UTF8.GetByteCount(validJson));
        string bomPath = Path.Combine(directory.Path, "expectations-bom.json");
        File.WriteAllBytes(bomPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(padded)]);

        SourceExpectations loaded = SourceExpectationsLoader.LoadFile(bomPath);
        Assert.Single(loaded.Sources);

        string invalidUtf8Path = Path.Combine(directory.Path, "expectations-invalid.json");
        File.WriteAllBytes(invalidUtf8Path, [0xFF, 0xFE, 0xFD]);
        Assert.Throws<InvalidDataException>(() => SourceExpectationsLoader.LoadFile(invalidUtf8Path));
    }

    [Fact]
    public void ReplayContent_EscapedLoneSurrogateJson_FallsBackWithoutThrowing()
    {
        const string payload = """{"schemaVersion":"1.0","eventType":"auth_failure","eventOriginalId":"\uD800"}""";
        byte[] key = Enumerable.Repeat((byte)0x42, 32).ToArray();

        string exactHash = ReplayContent.ComputeHash(payload);
        string keyedHash = ReplayContent.ComputeRotationSafeHash(payload, payload, "evt-1", key);

        Assert.StartsWith(ReplayContent.ExactHashPrefix, exactHash, StringComparison.Ordinal);
        Assert.StartsWith(ReplayContent.KeyedHashPrefix, keyedHash, StringComparison.Ordinal);
    }

    [Fact]
    public async Task QueueBackupAndArchive_EscapedLoneSurrogateManifest_ThrowsInvalidDataException()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();

        string backupManifest = Path.Combine(directory.Path, "backup.manifest.json");
        await File.WriteAllTextAsync(
            backupManifest,
            """{"apiVersion":"bower.security/v1","kind":"BowerQueueBackup","schemaVersion":5,"databaseFile":"\uD800","databaseBytes":10,"databaseSha256":"sha256:00"}""",
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            cancellation);

        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(backupManifest, cancellation));

        string archiveDir = Path.Combine(directory.Path, "archive");
        Directory.CreateDirectory(archiveDir);
        string archiveManifest = Path.Combine(archiveDir, "segment-0001.manifest.json");
        await File.WriteAllTextAsync(
            archiveManifest,
            """{"apiVersion":"bower.security/v1","kind":"BowerArchiveSegment","segmentFile":"\uD800","segmentSha256":"sha256:00","firstSequence":1,"lastSequence":1,"eventCount":1,"previousChainHash":"a","lastChainHash":"b"}""",
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            cancellation);

        QueueArchive archive = new(archiveDir, "collector-1");
        Assert.Throws<InvalidDataException>(() => archive.ArchivedThroughSequence());
    }

    [Fact]
    public void FileTailOptionsAndCursor_SurrogateAndExactBomConfig_HandledSafely()
    {
        Assert.Null(FileTailCursor.Deserialize("""{"schemaVersion":2,"fingerprint":"\uD800","offset":0}"""));
        Assert.False(FileTailCursor.IsOtherSchema("""{"schemaVersion":"\uD800"}"""));

        Assert.Throws<InvalidDataException>(() => FileTailSourceConfigurationLoader.Parse(
            """{"apiVersion":"bower.security/v1","kind":"FileTailSource","allowedRoots":["/var/log/app"],"inputs":[{"id":"\uD800","path":"/var/log/app/security.log","route":{"pack":"linux-syslog-security","parser":0}}]}"""));

        using TemporaryDirectory directory = new();
        string rootDir = Path.Combine(directory.Path, "logs");
        Directory.CreateDirectory(rootDir);
        string logFile = Path.Combine(rootDir, "security.log");
        string escapedRoot = JsonEncodedText.Encode(rootDir).ToString();
        string escapedLog = JsonEncodedText.Encode(logFile).ToString();

        string validJson =
            $$$"""{"apiVersion":"bower.security/v1","kind":"FileTailSource","allowedRoots":["{{{escapedRoot}}}"],"inputs":[{"id":"app-log","path":"{{{escapedLog}}}","route":{"pack":"linux-syslog-security","parser":0}}]}""";
        string padded = validJson + new string(' ', 262_144 - Encoding.UTF8.GetByteCount(validJson));
        string configPath = Path.Combine(directory.Path, "file-tail-bom.json");
        File.WriteAllBytes(configPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(padded)]);

        FileTailSourceConfiguration loaded = FileTailSourceConfigurationLoader.LoadFile(configPath);
        Assert.Single(loaded.Inputs);
    }

    [Fact]
    public void SqlServerSourceAdapter_EscapedLoneSurrogateCursor_ThrowsInvalidSourceCursorException()
    {
        SqlServerSourceOptions options = new()
        {
            SourceId = "sql-audit-1",
            ConnectionString = "Server=localhost;Database=AuditDb;Encrypt=True;TrustServerCertificate=False;ApplicationIntent=ReadOnly;",
            Table = "SecurityAudit"
        };
        SqlServerSourceAdapter adapter = new(options, new FileTailSourceTests.MemoryCursors());

        Assert.Throws<InvalidSourceCursorException>(
            () => adapter.DeserializeCursor("""{"schemaVersion":3,"kind":"\uD800","sequence":1}"""));
    }

    [Fact]
    public void PolicyEvaluator_EscapedLoneSurrogateAttribute_EvaluatesWithoutThrowing()
    {
        LoadedPolicy baseLoaded = TestEvents.AuthenticationPolicy();
        LoadedPolicy policy = baseLoaded with
        {
            Policy = baseLoaded.Policy with
            {
                Requirements = baseLoaded.Policy.Requirements with
                {
                    RequiredFields = [.. baseLoaded.Policy.Requirements.RequiredFields, "attributes.custom"]
                }
            }
        };

        using JsonDocument doc = JsonDocument.Parse("""{"custom":"\uD800"}""");
        SecurityEventEnvelope envelope = TestEvents.AuthenticationFailure(TestEvents.Now) with
        {
            Attributes = new Dictionary<string, JsonElement>(StringComparer.Ordinal)
            {
                ["custom"] = doc.RootElement.GetProperty("custom").Clone()
            }
        };

        DeterministicPolicyEvaluator evaluator = new([policy]);
        PolicyDecision decision = evaluator.Evaluate(envelope);

        Assert.Equal(DecisionAction.Quarantine, decision.Action);
    }

    [Fact]
    public void IngestionPreflight_EscapedLoneSurrogatePropertyNameAndTimestamp_HandledSafely()
    {
        byte[] badPropertyName = Encoding.UTF8.GetBytes("""{"\uD800":"value","timeGenerated":"2026-12-27T12:00:00Z"}""");
        Assert.Throws<JsonException>(() => IngestionPreflight.Check(badPropertyName, SentinelSchema.Default));

        byte[] badTimestamp = Encoding.UTF8.GetBytes("""{"timeGenerated":"\uD800"}""");
        IReadOnlyList<PreflightIssue> issues = IngestionPreflight.Check(badTimestamp, SentinelSchema.Default);
        Assert.Contains(issues, issue => issue.Code == "type-mismatch" && issue.Field == "timeGenerated");
    }

    [Fact]
    public async Task ReplayContentBomNormalization_BackupManifestMetadata_AndCursorStoreValidation_WorkCorrectly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. ReplayContent strips optional UTF-8 BOM before canonicalisation so BOM-prefixed JSON matches identically.
        const string plain = """{"schemaVersion":"1.0","eventType":"auth_failure","actor":{"username":"alice"},"collector":{"id":"c1"}}""";
        const string reorderedWithBom = "\uFEFF" + """{"collector":{"id":"c2"},"actor":{"username":"alice"},"eventType":"auth_failure","schemaVersion":"1.0"}""";
        Assert.True(ReplayContent.Equivalent(plain, reorderedWithBom));
        Assert.Equal(ReplayContent.ComputeHash(plain), ReplayContent.ComputeHash(reorderedWithBom));

        byte[] key = Enumerable.Repeat((byte)0x33, 32).ToArray();
        string redacted = """{"schemaVersion":"1.0","eventType":"auth_failure","actor":{"username":"hmac-sha256:k1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}""";
        Assert.Equal(
            ReplayContent.ComputeRotationSafeHash(redacted, plain, "evt-bom", key),
            ReplayContent.ComputeRotationSafeHash("\uFEFF" + redacted, "\uFEFF" + plain, "evt-bom", key));

        // 2. QueueBackup.ReadManifestAsync rejects control or unpaired surrogate chars in hash/integrity fields.
        using TemporaryDirectory directory = new();
        string badShaManifest = Path.Combine(directory.Path, "bad-sha.manifest.json");
        await File.WriteAllTextAsync(
            badShaManifest,
            """{"apiVersion":"bower.security/v1","kind":"BowerQueueBackup","schemaVersion":5,"databaseFile":"q.db","databaseBytes":10,"databaseSha256":"abc\u0007","counts":{"queued":0,"uploading":0,"retrying":0,"delivered":0,"deadLettered":0},"ledgerHash":"ok","ledgerIntact":true,"integrityOk":true,"integrityCheck":"ok"}""",
            new UTF8Encoding(false),
            ct);
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(badShaManifest, ct));

        string badIntegrityManifest = Path.Combine(directory.Path, "bad-integrity.manifest.json");
        await File.WriteAllTextAsync(
            badIntegrityManifest,
            """{"apiVersion":"bower.security/v1","kind":"BowerQueueBackup","schemaVersion":5,"databaseFile":"q.db","databaseBytes":10,"databaseSha256":"sha256:abc","counts":{"queued":0,"uploading":0,"retrying":0,"delivered":0,"deadLettered":0},"ledgerHash":"ok","ledgerIntact":true,"integrityOk":true,"integrityCheck":"ok\uD800"}""",
            new UTF8Encoding(false),
            ct);
        await Assert.ThrowsAsync<InvalidDataException>(() => QueueBackup.ReadManifestAsync(badIntegrityManifest, ct));

        // 3. EfSourceCursorStore and QueueEnqueueBatch reject control/surrogate source IDs and unpaired-surrogate cursor values.
        string dbPath = Path.Combine(directory.Path, "cursor-validation.db");
        SqliteEventStore store = new(dbPath, 16 * 1_048_576, new FakeClock(TestEvents.Now));
        await store.InitializeAsync(ct);
        EfSourceCursorStore cursors = new(dbPath);
        await cursors.InitializeAsync(ct);

        await Assert.ThrowsAsync<ArgumentException>(() => cursors.ReadAsync("bad\nsource", ct));
        await Assert.ThrowsAsync<ArgumentException>(() => cursors.ReadAsync("bad\uD800source", ct));
        await Assert.ThrowsAsync<ArgumentException>(() => cursors.TryAdvanceAsync("ok-source", 0, "bad\uDC00cursor", TestEvents.Now, ct));
        Assert.True(await cursors.TryAdvanceAsync("ok-source", 0, "<Bookmark>\n  <Item/>\n</Bookmark>", TestEvents.Now, ct));

        await using QueueEnqueueBatch batch = await store.BeginEnqueueBatchAsync(ct);
        await Assert.ThrowsAsync<ArgumentException>(() => batch.CommitWithCursorAsync(cursors, "bad\rsource", 0, "cursor", TestEvents.Now, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => batch.CommitWithCursorAsync(cursors, "ok-source-2", 0, "bad\uD800cursor", TestEvents.Now, ct));
    }

    private sealed class SurrogateReturningRedactor : IEventRedactor
    {
        public RedactionResult Redact(string json)
        {
            string damaged = json[..^1] + ",\"eventOutcomeReason\":\"\\uD800\"}";
            return new RedactionResult(true, damaged, [], [], null);
        }

        public RedactionResult Redact(string json, RedactionContext context) => Redact(json);
    }
}
