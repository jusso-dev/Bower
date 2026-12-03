using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Core;
using Bower.Integrity;
using Bower.Persistence;
using Bower.PolicyEngine;
using Bower.Redaction;
using Bower.Redaction.Detectors;
using Bower.Redaction.Privacy;
using Bower.Source.Docker;
using Bower.Source.Syslog;
using Xunit;

namespace Bower.UnitTests;

public sealed class InvariantCounterexampleRegressionTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public void PolicyEvaluator_NullApplication_QuarantinesInsteadOfThrowingNullReference()
    {
        SecurityEventEnvelope envelope = JsonSerializer.Deserialize(
            """
            {
              "schemaVersion": "1.0.0",
              "eventId": "evt-null-app",
              "timeGenerated": "2026-01-01T00:00:00Z",
              "eventCategory": "authentication",
              "eventType": "authentication_failure",
              "eventAction": "login",
              "eventResult": "failure",
              "application": null
            }
            """,
            BowerJson.Envelope)!;

        LoadedPolicy policy = PolicyLoader.LoadYaml(
            """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: require-app
              version: 1.0.0
              name: Require application fields
            match:
              eventTypes: [authentication_failure]
            requirements:
              requiredFields: [application.name, application.environment]
              recommendedFields: [application.tenantId]
            decision:
              action: redact-and-accept
              minimumValueScore: 0
            """,
            "require-app.yaml");

        DeterministicPolicyEvaluator evaluator = new([policy]);
        PolicyDecision decision = evaluator.Evaluate(envelope);

        Assert.Equal(DecisionAction.Quarantine, decision.Action);
    }

    [Fact]
    public void PrivacyEngine_ZeroLengthCustomDetectorMatch_CannotCorruptOrLeakOverlappingSecret()
    {
        ISensitiveDetector[] detectors =
        [
            new FixedSpanDetector("test.zero", "custom", 2, 0),
            new FixedSpanDetector("test.secret", "secret", 2, 6),
        ];

        PrivacyPolicy policy = PrivacyPolicy.CreateDefault();
        PrivacyEngine engine = new(policy, detectors);

        PrivacyTextResult result = engine.RedactText("01SECRET89");

        Assert.True(result.Succeeded);
        Assert.DoesNotContain("SECRET", result.RedactedText);
        Assert.DoesNotContain("[redac", result.RedactedText);
    }

    [Fact]
    public void PrivacyEngine_PostRedactionExpansionPastLimit_FailsAsInvalidInputNotEventIdRedacted()
    {
        // Spread emails across 60 fields so each stays under MaximumFieldLength (32 KiB)
        // after Sha256 expansion while the combined JSON exceeds 1 MiB.
        Dictionary<string, object> doc = new() { ["eventId"] = "evt-expand" };
        string chunk = string.Join(' ', Enumerable.Repeat("a@b.co", 350));
        for (int i = 0; i < 60; i++)
        {
            doc[$"f{i}"] = chunk;
        }

        string payload = JsonSerializer.Serialize(doc);
        Assert.True(Encoding.UTF8.GetByteCount(payload) < PrivacyEngine.MaximumPayloadBytes);

        PrivacyPolicy defaults = PrivacyPolicy.CreateDefault();
        Dictionary<string, PrivacyAction> actions = new(defaults.DetectorActions, StringComparer.Ordinal)
        {
            [DetectorIds.Email] = PrivacyAction.Sha256
        };
        PrivacyPolicy policy = new() { DetectorActions = actions };
        PrivacyEngine engine = new(policy);

        PrivacyScanResult result = engine.RedactJson(payload);

        Assert.False(result.Succeeded);
        Assert.Equal(RedactionFailureOrigin.InvalidInput, result.FailureOrigin);
        Assert.Equal("redacted-payload-too-large", result.FailureCode);
    }

    [Fact]
    public void PrivacyEngine_SafeUrl_RedactsQueryInsideArrayElement()
    {
        PrivacyEngine engine = new();
        PrivacyScanResult result = engine.RedactJson(
            """{"eventId":"evt-url-arr","url":["/reset?token=supersecret123","https://user:pass@example.test/p?k=v#frag"]}""");

        Assert.True(result.Succeeded);
        Assert.DoesNotContain("supersecret123", result.RedactedJson);
        Assert.DoesNotContain("pass@", result.RedactedJson);
        Assert.DoesNotContain("k=v", result.RedactedJson);
        Assert.DoesNotContain("#frag", result.RedactedJson);
    }

    [Fact]
    public void PrivacyEngine_HmacFieldRule_WhitespaceOnlyValueDoesNotFailClosedAsOperational()
    {
        PrivacyPolicy policy = new()
        {
            HmacKey = new byte[32],
            FieldRules = [new PrivacyFieldRule("actor.username", PrivacyAction.Hmac)]
        };
        PrivacyEngine engine = new(policy);

        PrivacyScanResult result = engine.RedactJson(
            """{"eventId":"evt-ws","actor":{"username":"   "}}""");

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void CustomPatternTranslator_NestedEmptyGroups_CannotBypassComplexityCap()
    {
        CustomPatternTranslation translated = CustomPatternTranslator.Translate("(((){1000}){1000})a", ignoreCase: false);

        Assert.True(translated.Complexity > CustomPatternTranslator.MaximumComplexity);
    }

    [Fact]
    public void BuiltInDetectors_MatchStandardE164PhonesDockerAuthAndNegativeGps()
    {
        PrivacyEngine engine = new();

        PrivacyTextResult phone = engine.RedactText("call +442079460958 or +14155552671");
        Assert.True(phone.Succeeded);
        Assert.DoesNotContain("442079460958", phone.RedactedText);
        Assert.DoesNotContain("14155552671", phone.RedactedText);

        PrivacyTextResult docker = engine.RedactText("""{"auths": {"https://index.docker.io/v1/": {"auth": "dXNlcjpwYXNzMTIzNDU2Nzg5MA=="}}}""");
        Assert.True(docker.Succeeded);
        Assert.DoesNotContain("dXNlcjpwYXNzMTIzNDU2Nzg5MA==", docker.RedactedText);

        PrivacyPolicy gpsPolicy = new()
        {
            EnabledOptInDetectors = new HashSet<string>(StringComparer.Ordinal) { DetectorIds.Gps },
            DetectorActions = new Dictionary<string, PrivacyAction>(StringComparer.Ordinal)
            {
                [DetectorIds.Gps] = PrivacyAction.Replace
            }
        };
        PrivacyEngine gpsEngine = new(gpsPolicy);
        PrivacyTextResult gps = gpsEngine.RedactText("location -33.8688, 151.2093 sydney");
        Assert.True(gps.Succeeded);
        Assert.Contains(gps.Findings, f => f.DetectorId == DetectorIds.Gps);
        Assert.DoesNotContain("-33", gps.RedactedText);
    }

    [Fact]
    public void DetachedSigner_NullSignatureValue_ReturnsFalseWithoutThrowing()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pem = ecdsa.ExportSubjectPublicKeyInfoPem();
        DetachedSignature malformed = new(DetachedSignature.EcdsaP256Sha256, DetachedSigner.KeyId(ecdsa), null!);

        Assert.False(DetachedSigner.Verify("hello"u8, malformed, [pem]));
    }

    [Fact]
    public async Task SecurityEventProcessor_NulInEventId_QuarantinesAtSchemaWithoutThrowing()
    {
        using TemporaryDirectory directory = new();
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 1024 * 1024, new FakeClock(TestEvents.Now));
        await store.InitializeAsync(Cancellation);

        LoadedPolicy policy = PolicyLoader.LoadYaml(
            """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: allow-auth
              version: 1.0.0
              name: Allow auth
            match:
              eventTypes: [authentication_failure]
            requirements:
              requiredFields: [eventId]
            decision:
              action: redact-and-accept
              minimumValueScore: 0
            """,
            "allow-auth.yaml");

        SecurityEventProcessor processor = new(
            new PrivacyEngine(),
            new DeterministicPolicyEvaluator([policy]),
            store,
            new FakeClock(TestEvents.Now));

        string json = JsonSerializer.Serialize(new
        {
            schemaVersion = "1.0.0",
            eventId = "evt\u00001",
            timeGenerated = TestEvents.Now,
            eventCategory = "authentication",
            eventType = "authentication_failure",
            eventAction = "login",
            eventResult = "failure",
            application = new { name = "app", environment = "prod" }
        });

        ProcessingResult result = await processor.ProcessAsync(
            json,
            new CollectorIdentity("c1", "1.0.0", "http", "sha256:cfg"),
            Cancellation);

        Assert.Equal(DecisionAction.Quarantine, result.Action);
        Assert.Equal(ProcessingStage.Validation, result.Stage);
    }

    [Fact]
    public void SyslogParser_Rfc3164NewYearsEveWrap_MapsSoonJanuaryToNextYear()
    {
        DateTimeOffset receivedAt = new(2026, 12, 31, 23, 59, 0, TimeSpan.Zero);
        byte[] frame = Encoding.UTF8.GetBytes("<34>Jan  1 00:00:30 host sshd[1]: Failed password");

        SyslogMessage parsed = SyslogParser.Parse(frame, receivedAt);

        Assert.Equal(new DateTimeOffset(2027, 1, 1, 0, 0, 30, TimeSpan.Zero), parsed.Timestamp);
    }

    [Fact]
    public async Task SyslogFrameReader_LargeMaximum_DoesNotOverflowOctetCount()
    {
        byte[] payload = Encoding.ASCII.GetBytes("2147483648 <34>1 - - - - - - hi");
        using MemoryStream stream = new(payload);
        SyslogFrameReader reader = new(stream, 65_536);

        SyslogFrameResult result = await reader.ReadFrameAsync(Cancellation);

        Assert.Equal(SyslogFailures.FrameTooLarge, result.Failure);
    }

    [Fact]
    public void DockerJsonLogReader_UnterminatedHugeLine_IsBoundedByBatchBudget()
    {
        using TemporaryDirectory directory = new();
        DockerContainer container = DockerFixture.Catalogued(directory);
        File.WriteAllBytes(container.LogPath, Enumerable.Repeat((byte)'A', 1_200_000).ToArray());

        DockerLogReaderOptions options = new()
        {
            MaximumLineBytes = 1_024,
            MaximumBytesPerBatch = 8_192,
            MaximumRecordsPerBatch = 16
        };
        DockerLogBatch batch = DockerJsonLogReader.Read(container, cursor: null, options);

        Assert.Empty(batch.Records);
        Assert.Equal(0, batch.Cursor.Offset);
    }

    [Fact]
    public async Task EfSourceCursorStore_MaxVersionOverflow_ThrowsInsteadOfWrappingNegative()
    {
        using SqliteTemporaryDirectory directory = new();
        string dbPath = Path.Combine(directory.Path, "cursors.db");
        EfSourceCursorStore store = new(dbPath);
        await store.InitializeAsync(Cancellation);
        Assert.True(await store.TryAdvanceAsync("src-1", 0, "v0", TestEvents.Now, Cancellation));

        await using (Microsoft.Data.Sqlite.SqliteConnection connection = new($"Data Source={dbPath}"))
        {
            await connection.OpenAsync(Cancellation);
            await using Microsoft.Data.Sqlite.SqliteCommand cmd = connection.CreateCommand();
            cmd.CommandText = """UPDATE "source_cursors" SET "Version" = $max WHERE "SourceId" = 'src-1';""";
            cmd.Parameters.AddWithValue("$max", long.MaxValue);
            await cmd.ExecuteNonQueryAsync(Cancellation);
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.TryAdvanceAsync("src-1", long.MaxValue, "v1", TestEvents.Now, Cancellation));
    }

    private sealed class FixedSpanDetector(string id, string category, int start, int length) : ISensitiveDetector
    {
        public string Id => id;
        public string Category => category;

        public void Detect(ReadOnlySpan<char> text, string path, ICollection<DetectionMatch> matches)
        {
            if (start + length <= text.Length)
            {
                matches.Add(new DetectionMatch(Id, Category, start, length, Validated: true));
            }
        }
    }
}
