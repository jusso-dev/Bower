using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Collector;
using Bower.Collector.Relay;
using Bower.Contracts;
using Bower.Detection;
using Bower.Evidence;
using Bower.Forwarding;
using Bower.Integrity;
using Bower.Packs;
using Bower.Persistence;
using Bower.Pipeline;
using Bower.Pipeline.Transforms;
using Bower.PolicyEngine;
using Bower.Redaction.Privacy;
using Xunit;

namespace Bower.UnitTests;

public sealed class PacksPipelineAndRelayHardeningTests
{
    [Fact]
    public async Task RelayIntake_And_ManagementCommandVerifier_HandleEscapedLoneSurrogates()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        (RelayIntake intake, _) = await RelayUnitTests.IntakeAsync(directory, ct);

        // Escaped lone surrogates in wrapper keys, collectorId, eventId or fingerprint return 400 malformed.
        string[] malformedBatches =
        [
            """{"\uD800":1,"schemaVersion":1,"collectorId":"edge-01","events":[]}""",
            """{"schemaVersion":1,"collectorId":"\uD800","events":[{"eventId":"e1","fingerprint":"fp","payload":{}}]}""",
            """{"schemaVersion":1,"collectorId":"edge-01","events":[{"eventId":"\uD800","fingerprint":"fp","payload":{}}]}""",
            """{"schemaVersion":1,"collectorId":"edge-01","events":[{"eventId":"e1","fingerprint":"\uD800","payload":{}}]}"""
        ];
        foreach (string batch in malformedBatches)
        {
            RelayIntakeOutcome outcome = await intake.AcceptAsync("edge-01", Encoding.UTF8.GetBytes(batch), ct);
            Assert.Equal(400, outcome.StatusCode);
        }

        // An escaped lone surrogate inside one candidate payload rejects only that event while accepting valid siblings.
        (string validPayload, string validFingerprint) = RelayUnitTests.Arranged("relay-valid-1", "edge-01");
        string mixedBatch = $$"""
            {
              "schemaVersion": 1,
              "collectorId": "edge-01",
              "events": [
                {
                  "eventId": "relay-bad-surrogate",
                  "fingerprint": "fp-bad",
                  "payload": {"\uD800": "bad", "eventId": "\uD800"}
                },
                {
                  "eventId": "relay-valid-1",
                  "fingerprint": "{{validFingerprint}}",
                  "payload": {{validPayload}}
                }
              ]
            }
            """;
        RelayIntakeOutcome mixed = await intake.AcceptAsync("edge-01", Encoding.UTF8.GetBytes(mixedBatch), ct);
        Assert.Equal(200, mixed.StatusCode);
        Assert.NotNull(mixed.Response);
        Assert.Equal(2, mixed.Response!.Results.Count);
        Assert.Equal(RelayEventStatuses.Rejected, mixed.Response.Results[0].Status);
        Assert.Equal(RelayRejectCodes.PayloadInvalid, mixed.Response.Results[0].Code);
        Assert.Equal(RelayEventStatuses.Accepted, mixed.Response.Results[1].Status);

        // ManagementCommandVerifier rejects escaped lone surrogate property names and string values as MalformedCommand.
        (_, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        using (JsonDocument badKey = JsonDocument.Parse("""{"\uD800":"bad","kind":"bower.collector-command/v1"}"""))
        {
            ManagementCommandVerification verification = ManagementCommandVerifier.Verify(
                badKey.RootElement, "edge-01", [publicPem], TestEvents.Now);
            Assert.Equal(ManagementCommandResults.MalformedCommand, verification.RejectionCode);
            Assert.Null(verification.Command);
        }

        using (JsonDocument badValue = JsonDocument.Parse("""{"kind":"\uD800"}"""))
        {
            ManagementCommandVerification verification = ManagementCommandVerifier.Verify(
                badValue.RootElement, "edge-01", [publicPem], TestEvents.Now);
            Assert.Equal(ManagementCommandResults.MalformedCommand, verification.RejectionCode);
            Assert.Null(verification.Command);
        }
    }

    [Fact]
    public void Packs_Detection_And_Pipeline_HandleEscapedLoneSurrogates()
    {
        DetectionRule rule = SigmaRuleLoader.LoadYaml("""
            id: bwr-surrogate-det-1
            title: Surrogate detection test
            level: high
            detection:
              selection:
                EventType: authentication_failure
              condition: selection
            """);
        DetectionEngine engine = new([rule]);

        // DetectionEngine.EvaluateJson converts escaped lone surrogate property names into InvalidDataException.
        Assert.Throws<InvalidDataException>(() => engine.EvaluateJson("""{"\uD800":"x"}"""));

        // DetectionEngine.Evaluate converts escaped lone surrogate attribute strings into InvalidDataException.
        using JsonDocument badAttrDoc = JsonDocument.Parse("""{"note":"\uD800"}""");
        SecurityEventEnvelope badAttrEnvelope = TestEvents.AuthenticationFailure(TestEvents.Now) with
        {
            Attributes = new Dictionary<string, JsonElement>(StringComparer.Ordinal)
            {
                ["note"] = badAttrDoc.RootElement.GetProperty("note").Clone()
            }
        };
        Assert.Throws<InvalidDataException>(() => engine.Evaluate(badAttrEnvelope));

        // DetectionSemantics rejects escaped lone surrogate clauses cleanly as InvalidDataException.
        DetectionRule badSemanticsRule = new(
            "bwr-bad-sem-1",
            "Bad semantics",
            "1.0.0",
            "high",
            "stable",
            "test",
            [],
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["selection"] = """[["EventType","equals","s:\uD800"]]"""
            },
            "selection",
            [],
            [],
            "sha256:0000000000000000000000000000000000000000000000000000000000000000");
        Assert.Throws<InvalidDataException>(() => new DetectionEngine([badSemanticsRule]));

        // PackDetectionRedactor fails closed on escaped lone surrogate attributes and passes malformed originals safely.
        IReadOnlyList<LoadedPolicy> defaultPolicies = PolicyLoader.LoadDirectory(
            Path.Combine(AppContext.BaseDirectory, "policies", "default"));
        DeterministicPolicyEvaluator evaluator = new(defaultPolicies);
        string validJson = JsonSerializer.Serialize(TestEvents.AuthenticationFailure(TestEvents.Now), BowerJson.Envelope);
        string injectedSurrogateAttrJson = validJson.Insert(1, "\"attributes\":{\"note\":\"\\uD800\"},");

        PackDetectionRedactor activeRedactor = new(
            new FixedOutputRedactor(injectedSurrogateAttrJson),
            evaluator,
            [rule]);
        RedactionResult attrResult = activeRedactor.Redact(validJson);
        Assert.False(attrResult.Succeeded);
        Assert.Equal("pack-detection-failed", attrResult.FailureCode);

        const string malformedEscapedInput = """{"\uD800":"x"}""";
        PackDetectionRedactor passthroughRedactor = new(
            new FixedOutputRedactor(malformedEscapedInput),
            evaluator,
            []);
        RedactionResult passthrough = passthroughRedactor.Redact(malformedEscapedInput);
        Assert.True(passthrough.Succeeded);

        // PackRuntime.Parse rejects escaped lone surrogate property names as InvalidDataException("pack-record-invalid").
        CustomLogParserConfiguration runtimeParser = new(
            "1.0",
            CustomLogFormat.Json,
            [
                new CustomLogField("id", CustomLogValueType.Text, null, null, false),
                new CustomLogField("ts", CustomLogValueType.DateTime, null, null, false),
                new CustomLogField("kind", CustomLogValueType.Text, null, null, false)
            ],
            Runtime: new CustomLogRuntimeMapping(
                "app",
                "prod",
                "authentication",
                "authentication_failure",
                "login",
                "failure",
                new Dictionary<string, string> { ["kind"] = "login" },
                new Dictionary<string, string> { ["eventId"] = "id", ["timeGenerated"] = "ts" }));
        InvalidDataException runtimeKeyError = Assert.Throws<InvalidDataException>(() =>
            PackRuntime.Parse(runtimeParser, """{"\uD800":"x","id":"1","ts":"2026-12-27T00:00:00Z","kind":"login"}""", TestEvents.Now));
        Assert.Equal("pack-record-invalid", runtimeKeyError.Message);

        // PackArchive.Build rejects DCR templates with escaped lone surrogate property names as InvalidDataException.
        using TemporaryDirectory temp = new();
        (string privatePem, _, _) = DetachedSigner.GenerateKeyPair();
        string dcrPackDir = Path.Combine(temp.Path, "dcr-surrogate-pack");
        Directory.CreateDirectory(Path.Combine(dcrPackDir, "policies"));
        Directory.CreateDirectory(Path.Combine(dcrPackDir, "dcr"));
        File.WriteAllText(Path.Combine(dcrPackDir, "pack.yaml"), """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: dcr-surrogate-pack
              version: 1.0.0
              name: DCR Surrogate Pack
              owner: Security
            policies:
              - policies/p.yaml
            dcr: dcr/dcr.json
            """);
        File.WriteAllText(Path.Combine(dcrPackDir, "policies", "p.yaml"), """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-DCR-1
              name: DCR Policy
              version: 1.0.0
              owner: Security
            match:
              eventTypes: [authentication_failure]
            requirements:
              requiredFields: [eventType]
            decision:
              action: accept
              minimumValueScore: 1
            """);
        File.WriteAllText(Path.Combine(dcrPackDir, "dcr", "dcr.json"), """{"\uD800":1}""");
        Assert.Throws<InvalidDataException>(() => PackArchive.Build(dcrPackDir, privatePem, temp.Path));

        // PackTester and PackFieldAssertions convert escaped lone surrogates to InvalidDataException.
        PackManifest manifest = new(
            "bower.security/v1",
            PackManifest.CurrentKind,
            "surrogate-samples",
            "1.0.0",
            "Surrogate Samples",
            null,
            "Security",
            DateTimeOffset.UtcNow,
            [],
            [],
            "sha256:0000000000000000000000000000000000000000000000000000000000000000");
        string[] badSamples =
        [
            """{"\uD800":1,"event":{}}""",
            """{"name":"\uD800","event":{}}""",
            """{"parser":"\uD800","raw":{}}""",
            """{"mustNotContain":["\uD800"],"event":{}}""",
            """{"parser":0,"rawLines":["\uD800"]}""",
            """{"event":{},"expectFields":{"\uD800":"present"}}""",
            """{"event":{},"expectFields":{"eventType":"\uD800"}}"""
        ];
        foreach (string sampleLine in badSamples)
        {
            LoadedPack samplePack = new(
                manifest,
                "test-key",
                defaultPolicies,
                null,
                [],
                [runtimeParser],
                [sampleLine],
                null)
            {
                ParserPaths = ["parsers/runtime.json"]
            };
            Assert.Throws<InvalidDataException>(() => PackTester.Run(samplePack, PrivacyPolicy.CreateDefault()));
        }

        // PackFieldAssertions.Check tolerates an un-decodable escaped lone surrogate string in pre-redaction input
        // while still detecting a withheld secret string from the same input document.
        using JsonDocument expectDoc = JsonDocument.Parse("""{"expectFields":{"actor.username":"secret-user"}}""");
        IReadOnlyList<PackFieldExpectation>? expectations = PackFieldAssertions.Parse(expectDoc.RootElement, "sample-1");
        Assert.NotNull(expectations);
        IReadOnlyList<string> checkProblems = PackFieldAssertions.Check(
            expectations!,
            """{"actor":{"username":"[REDACTED]"}}""",
            ["""{"unused":"\uD800","actor":{"username":"secret-user"}}"""],
            []);
        Assert.Single(checkProblems);
        Assert.Contains("does not survive redaction", checkProblems[0], StringComparison.Ordinal);

        // CustomLogParser rejects escaped lone surrogates in JSON and JSONL without throwing InvalidOperationException.
        const string escapedSurrogateKeyJson = """{"\uD800":"v","severity":"INFO"}""";
        Assert.Throws<InvalidDataException>(() => CustomLogParser.Generate(escapedSurrogateKeyJson));
        CustomLogParserConfiguration jsonConfig = new(
            "1.0",
            CustomLogFormat.Json,
            [new CustomLogField("severity", CustomLogValueType.Text, null, null, false)]);
        Assert.False(CustomLogParser.Preview(jsonConfig, escapedSurrogateKeyJson).IsValid);
        Assert.False(CustomLogParser.Preview(jsonConfig, """{"severity":"INFO"}""" + "\n" + escapedSurrogateKeyJson).IsValid);

        // TransformProgram.Execute converts escaped lone surrogate property names and unpaired UTF-16 surrogates to InputInvalid.
        TransformProgram program = TransformProgram.Compile(
            new TransformDefinition([".out = .id"], null, [new CustomLogField("id", CustomLogValueType.Text, null, null, false)]));
        TransformException keyEx = Assert.Throws<TransformException>(() =>
            program.Execute("""{"\uD800":"v","id":"1"}""", TestEvents.Now));
        Assert.Equal(TransformErrorCodes.InputInvalid, keyEx.Code);
        TransformException utf16Ex = Assert.Throws<TransformException>(() =>
            program.Execute("{\"id\":\"\uD800\"}", TestEvents.Now));
        Assert.Equal(TransformErrorCodes.InputInvalid, utf16Ex.Code);
    }

    [Fact]
    public void HttpGuardHelpers_DetachedSigner_And_AirGappedBundle_HardenRetryAfterAndBomLimits()
    {
        // HttpGuardHelpers.ReadRetryAfter never overflows near DateTimeOffset.MaxValue.
        DateTimeOffset nearMaxUtc = DateTimeOffset.MaxValue.AddSeconds(-5);
        DateTimeOffset? clampedDelta = HttpGuardHelpers.ReadRetryAfter(
            new RetryConditionHeaderValue(TimeSpan.FromMinutes(1)),
            nearMaxUtc,
            TimeSpan.FromMinutes(10));
        Assert.Equal(DateTimeOffset.MaxValue, clampedDelta);

        DateTimeOffset? clampedDate = HttpGuardHelpers.ReadRetryAfter(
            new RetryConditionHeaderValue(DateTimeOffset.MaxValue),
            nearMaxUtc,
            TimeSpan.FromMinutes(10));
        Assert.Equal(DateTimeOffset.MaxValue, clampedDate);

        DateTimeOffset? clampedMaxSpan = HttpGuardHelpers.ReadRetryAfter(
            new RetryConditionHeaderValue(TimeSpan.FromSeconds(10)),
            DateTimeOffset.UtcNow,
            TimeSpan.MaxValue);
        Assert.NotNull(clampedMaxSpan);

        // Positive offset where local DateTime would overflow while UTC still fits returns exact UTC target.
        DateTimeOffset nearLocalOverflow = new(9999, 12, 31, 23, 30, 0, TimeSpan.FromHours(10));
        DateTimeOffset? utcFallback = HttpGuardHelpers.ReadRetryAfter(
            new RetryConditionHeaderValue(TimeSpan.FromHours(1)),
            nearLocalOverflow,
            TimeSpan.FromHours(2));
        Assert.Equal(nearLocalOverflow.ToUniversalTime().AddHours(1), utcFallback);

        using TemporaryDirectory temp = new();

        // DetachedSigner accepts exact-limit PEM files with a UTF-8 BOM and rejects 1 byte past the post-BOM cap.
        const int maxPemBytes = 64 * 1024;
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        byte[] bom = [0xEF, 0xBB, 0xBF];
        byte[] privBytes = Encoding.UTF8.GetBytes(privatePem);
        byte[] exactBomPriv = [.. bom, .. privBytes, .. Enumerable.Repeat((byte)'\n', maxPemBytes - privBytes.Length)];
        Assert.Equal(maxPemBytes + 3, exactBomPriv.Length);
        string exactBomPrivPath = Path.Combine(temp.Path, "exact-bom-priv.pem");
        File.WriteAllBytes(exactBomPrivPath, exactBomPriv);
        Assert.NotNull(DetachedSigner.LoadOptionalPrivateKey(exactBomPrivPath, "TEST_BOM_PRIV"));

        byte[] overBomPriv = [.. exactBomPriv, (byte)'\n'];
        string overBomPrivPath = Path.Combine(temp.Path, "over-bom-priv.pem");
        File.WriteAllBytes(overBomPrivPath, overBomPriv);
        Assert.Throws<InvalidOperationException>(() => DetachedSigner.LoadOptionalPrivateKey(overBomPrivPath, "TEST_BOM_PRIV"));

        byte[] pubBytes = Encoding.UTF8.GetBytes(publicPem);
        byte[] exactBomPub = [.. bom, .. pubBytes, .. Enumerable.Repeat((byte)'\n', maxPemBytes - pubBytes.Length)];
        string exactBomPubPath = Path.Combine(temp.Path, "exact-bom-pub.pem");
        File.WriteAllBytes(exactBomPubPath, exactBomPub);
        List<string> trusted = DetachedSigner.LoadTrustedPublicKeys([exactBomPubPath], out string? failureType);
        Assert.Null(failureType);
        Assert.Single(trusted);

        // AirGappedBundle.ReadEncryptionKeyFile accepts exact-limit BOM hex keys, rejects +1 byte, and preserves raw 32-byte keys starting with BOM bytes.
        const int maxKeyBytes = 4_096;
        byte[] expectedKey = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();
        byte[] hexBytes = Encoding.UTF8.GetBytes(Convert.ToHexString(expectedKey));
        byte[] exactBomHex = [.. bom, .. hexBytes, .. Enumerable.Repeat((byte)' ', maxKeyBytes - hexBytes.Length)];
        Assert.Equal(maxKeyBytes + 3, exactBomHex.Length);
        string exactBomHexPath = Path.Combine(temp.Path, "exact-bom-key.hex");
        File.WriteAllBytes(exactBomHexPath, exactBomHex);
        Assert.Equal(expectedKey, AirGappedBundle.ReadEncryptionKeyFile(exactBomHexPath));

        byte[] overBomHex = [.. exactBomHex, (byte)' '];
        string overBomHexPath = Path.Combine(temp.Path, "over-bom-key.hex");
        File.WriteAllBytes(overBomHexPath, overBomHex);
        Assert.Throws<ArgumentException>(() => AirGappedBundle.ReadEncryptionKeyFile(overBomHexPath));

        byte[] rawBomPrefixedKey = [0xEF, 0xBB, 0xBF, .. Enumerable.Range(3, 29).Select(i => (byte)i)];
        string rawBomPath = Path.Combine(temp.Path, "raw-32-bom.key");
        File.WriteAllBytes(rawBomPath, rawBomPrefixedKey);
        Assert.Equal(rawBomPrefixedKey, AirGappedBundle.ReadEncryptionKeyFile(rawBomPath));
    }

    [Fact]
    public async Task RelayIntake_And_PackDetectionRedactor_RejectDuplicateJsonProperties()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        (RelayIntake intake, _) = await RelayUnitTests.IntakeAsync(directory, ct);
        (string validPayload, string validFingerprint) = RelayUnitTests.Arranged("relay-dup-valid-1", "edge-01");

        // Duplicate wrapper or item keys reject the whole relay batch as 400 malformed.
        string dupBatchKey = $$"""
            {
              "schemaVersion": 1,
              "collectorId": "edge-01",
              "extra": 1,
              "extra": 2,
              "events": [{"eventId": "relay-dup-valid-1", "fingerprint": "{{validFingerprint}}", "payload": {{validPayload}}}]
            }
            """;
        RelayIntakeOutcome dupBatchOutcome = await intake.AcceptAsync("edge-01", Encoding.UTF8.GetBytes(dupBatchKey), ct);
        Assert.Equal(400, dupBatchOutcome.StatusCode);

        string dupItemKey = $$"""
            {
              "schemaVersion": 1,
              "collectorId": "edge-01",
              "events": [{"eventId": "relay-dup-valid-1", "fingerprint": "{{validFingerprint}}", "extra": 1, "extra": 2, "payload": {{validPayload}}}]
            }
            """;
        RelayIntakeOutcome dupItemOutcome = await intake.AcceptAsync("edge-01", Encoding.UTF8.GetBytes(dupItemKey), ct);
        Assert.Equal(400, dupItemOutcome.StatusCode);

        // Duplicate keys inside one candidate payload reject only that candidate as PayloadInvalid while accepting valid siblings.
        (string secondPayload, string secondFingerprint) = RelayUnitTests.Arranged("relay-dup-payload-1", "edge-01");
        string tamperedPayload = secondPayload[..^1] + ",\"attributes\":{\"k\":\"a\",\"k\":\"b\"}}";
        string mixedBatch = $$"""
            {
              "schemaVersion": 1,
              "collectorId": "edge-01",
              "events": [
                {
                  "eventId": "relay-dup-payload-1",
                  "fingerprint": "{{secondFingerprint}}",
                  "payload": {{tamperedPayload}}
                },
                {
                  "eventId": "relay-dup-valid-1",
                  "fingerprint": "{{validFingerprint}}",
                  "payload": {{validPayload}}
                }
              ]
            }
            """;
        RelayIntakeOutcome mixed = await intake.AcceptAsync("edge-01", Encoding.UTF8.GetBytes(mixedBatch), ct);
        Assert.Equal(200, mixed.StatusCode);
        Assert.NotNull(mixed.Response);
        Assert.Equal(2, mixed.Response!.Results.Count);
        Assert.Equal(RelayEventStatuses.Rejected, mixed.Response.Results[0].Status);
        Assert.Equal(RelayRejectCodes.PayloadInvalid, mixed.Response.Results[0].Code);
        Assert.Equal(RelayEventStatuses.Accepted, mixed.Response.Results[1].Status);

        // PackDetectionRedactor fails closed when an inner redactor damages valid JSON into duplicate keys,
        // on both the fast path (no rules) and the rule-evaluation path.
        string validOriginal = JsonSerializer.Serialize(TestEvents.AuthenticationFailure(TestEvents.Now), BowerJson.Envelope);
        string corruptedWithDupKey = validOriginal[..^1] + ",\"attributes\":{\"a\":1,\"a\":2}}";
        DeterministicPolicyEvaluator evaluator = new([TestEvents.AuthenticationPolicy()]);
        DetectionRule rule = SigmaRuleLoader.LoadYaml("""
            id: bwr-dup-det-1
            title: Duplicate detection test
            level: high
            detection:
              selection:
                EventType: authentication_failure
              condition: selection
            """);

        PackDetectionRedactor fastPath = new(new FixedOutputRedactor(corruptedWithDupKey), evaluator, []);
        RedactionResult fastResult = fastPath.Redact(validOriginal);
        Assert.False(fastResult.Succeeded);
        Assert.Equal("pack-detection-failed", fastResult.FailureCode);

        PackDetectionRedactor activePath = new(new FixedOutputRedactor(corruptedWithDupKey), evaluator, [rule]);
        RedactionResult activeResult = activePath.Redact(validOriginal);
        Assert.False(activeResult.Succeeded);
        Assert.Equal("pack-detection-failed", activeResult.FailureCode);
    }

    [Theory]
    [InlineData("[::1]")]
    [InlineData("[2001:db8::1]:443")]
    [InlineData("10.1")]
    [InlineData("10.020.0.1")]
    [InlineData("fe80::1%eth0")]
    public void PackRuntime_RejectsBracketedPortedOrNonCanonicalIpAddresses(string badIp)
    {
        CustomLogParserConfiguration parser = new(
            "1.0",
            CustomLogFormat.Json,
            [
                new CustomLogField("id", CustomLogValueType.Text, null, null, false),
                new CustomLogField("ts", CustomLogValueType.DateTime, null, null, false),
                new CustomLogField("kind", CustomLogValueType.Text, null, null, false),
                new CustomLogField("ip", CustomLogValueType.IpAddress, null, null, false)
            ],
            Runtime: new CustomLogRuntimeMapping(
                "app",
                "production",
                "authentication",
                "authentication_failure",
                "login.failed",
                "failure",
                new Dictionary<string, string>(StringComparer.Ordinal) { ["kind"] = "login" },
                new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["eventId"] = "id",
                    ["timeGenerated"] = "ts",
                    ["source.ipAddress"] = "ip"
                }));

        SecurityEventEnvelope? valid = PackRuntime.Parse(
            parser,
            """{"id":"evt-ip-ok","ts":"2026-12-28T00:00:00Z","kind":"login","ip":"2001:db8::1"}""",
            TestEvents.Now);
        Assert.NotNull(valid);
        Assert.Equal("2001:db8::1", valid!.Source?.IpAddress);

        string record = $$"""{"id":"evt-ip-1","ts":"2026-12-28T00:00:00Z","kind":"login","ip":"{{badIp}}"}""";
        InvalidDataException ex = Assert.Throws<InvalidDataException>(() => PackRuntime.Parse(parser, record, TestEvents.Now));
        Assert.Equal("pack-field-type-invalid", ex.Message);
    }

    [Fact]
    public void DetachedSigner_RejectsControlAndSurrogatePathsCleanly()
    {
        Assert.Throws<InvalidOperationException>(() =>
            DetachedSigner.LoadOptionalPrivateKey("/tmp/bad\0key.pem", "BOWER_SIGNING_KEY"));
        Assert.Throws<InvalidOperationException>(() =>
            DetachedSigner.LoadOptionalPrivateKey("/tmp/bad\uD800key.pem", "BOWER_SIGNING_KEY"));

        List<string> keys = DetachedSigner.LoadTrustedPublicKeys(["/tmp/bad\uD800pub.pem"], out string? failureType);
        Assert.Empty(keys);
        Assert.Equal(nameof(ArgumentException), failureType);
    }

    private sealed class FixedOutputRedactor(string output) : IEventRedactor
    {
        public RedactionResult Redact(string json) => new(true, output, [], [], null);
    }
}
