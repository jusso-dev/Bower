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
