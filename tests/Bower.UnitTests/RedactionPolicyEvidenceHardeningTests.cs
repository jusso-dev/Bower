using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Dcr;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Jobs;
using Bower.PolicyEngine;
using Bower.Redaction.Privacy;
using Bower.Sdk;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.UnitTests;

public sealed class RedactionPolicyEvidenceHardeningTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 27, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public void DefinedEnumConverter_AcceptsSnakeAndKebabNamingPoliciesAndRejectsInvalidValues()
    {
        JsonSerializerOptions snake = new()
        {
            Converters = { new DefinedEnumConverter<DecisionAction>(JsonNamingPolicy.SnakeCaseLower) }
        };
        JsonSerializerOptions kebab = new()
        {
            Converters = { new DefinedEnumConverter<DecisionAction>(JsonNamingPolicy.KebabCaseLower) }
        };

        Assert.Equal("\"redact_and_accept\"", JsonSerializer.Serialize(DecisionAction.RedactAndAccept, snake));
        Assert.Equal(DecisionAction.RedactAndAccept, JsonSerializer.Deserialize<DecisionAction>("\"redact_and_accept\"", snake));
        Assert.Equal(DecisionAction.RedactAndAccept, JsonSerializer.Deserialize<DecisionAction>("\"RedactAndAccept\"", snake));
        Assert.Equal("\"redact-and-accept\"", JsonSerializer.Serialize(DecisionAction.RedactAndAccept, kebab));
        Assert.Equal(DecisionAction.RedactAndAccept, JsonSerializer.Deserialize<DecisionAction>("\"redact-and-accept\"", kebab));

        foreach (string invalid in new[] { "\"4\"", "\"redact_and_accept, accept\"", "\" redact_and_accept \"", "\"unknown\"", "99" })
        {
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<DecisionAction>(invalid, snake));
        }
    }

    [Fact]
    public void DetachedSigner_RejectsInvalidUtf8PemFilesBadKeyIdsAndWhitespacePaddedSignatures()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, string keyId) = DetachedSigner.GenerateKeyPair();

        // Raw invalid UTF-8 bytes in PEM files fail closed instead of silently decoding U+FFFD.
        string corruptPrivatePath = Path.Combine(directory.Path, "corrupt-priv.pem");
        string corruptPublicPath = Path.Combine(directory.Path, "corrupt-pub.pem");
        byte[] trailingInvalidUtf8 = [.. Encoding.UTF8.GetBytes(privatePem), 0xFF, 0xFE];
        File.WriteAllBytes(corruptPrivatePath, trailingInvalidUtf8);
        File.WriteAllBytes(corruptPublicPath, [.. Encoding.UTF8.GetBytes(publicPem), 0xC0, 0xAF]);

        InvalidOperationException privateError = Assert.Throws<InvalidOperationException>(
            () => DetachedSigner.LoadOptionalPrivateKey(corruptPrivatePath, "TEST_PRIV_KEY"));
        Assert.Contains("TEST_PRIV_KEY", privateError.Message, StringComparison.Ordinal);

        List<string> trusted = DetachedSigner.LoadTrustedPublicKeys([corruptPublicPath], out string? failureType);
        Assert.Empty(trusted);
        Assert.Equal(nameof(InvalidDataException), failureType);

        // Verify fails closed on malformed KeyId or whitespace-padded base64 signatures, and skips bad PEM entries.
        byte[] payload = "canonical-payload"u8.ToArray();
        DetachedSignature valid = DetachedSigner.Sign(payload, privatePem);
        Assert.True(DetachedSigner.Verify(payload, valid, [null!, "   ", new string('A', 70 * 1024), publicPem]));
        Assert.False(DetachedSigner.Verify(payload, valid with { KeyId = "" }, [publicPem]));
        Assert.False(DetachedSigner.Verify(payload, valid with { KeyId = keyId + "0" }, [publicPem]));
        Assert.False(DetachedSigner.Verify(payload, valid with { Value = " " + valid.Value }, [publicPem]));
        Assert.False(DetachedSigner.Verify(payload, valid with { Value = valid.Value + "\n" }, [publicPem]));
    }

    [Fact]
    public void CanonicalJson_RejectsUnpairedUtf16SurrogatesAndPreservesValidSurrogatePairs()
    {
        JsonObject badKey = new()
        {
            ["\uD800"] = 1,
            ["\uD801"] = 2
        };
        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(badKey));

        JsonObject badValue = new()
        {
            ["note"] = "broken-\uDC00-value"
        };
        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(badValue));

        JsonObject validPair = new()
        {
            ["b"] = "\U0001F600",
            ["a"] = "ok"
        };
        Assert.Equal("{\"a\":\"ok\",\"b\":\"\\uD83D\\uDE00\"}", CanonicalJson.Text(validPair));
    }

    [Fact]
    public void DcrDrift_RejectsRawAndEscapedUnpairedUtf16Surrogates()
    {
        Assert.Throws<InvalidDataException>(() => DcrDrift.CompareRule("{\"kind\":\"\uD800\"}", SentinelSchema.Default));
        Assert.Throws<InvalidDataException>(() => DcrDrift.CompareRule("""{"kind":"\uD800"}""", SentinelSchema.Default));
        Assert.Throws<InvalidDataException>(() => DcrDrift.CompareTable("""{"\uDC00":"value"}""", SentinelSchema.Default));
    }

    [Fact]
    public void IngestionPreflight_FlagsOutOfRangeIntegersFractionalIntsAndNonFiniteReals()
    {
        SentinelSchema numericSchema = new(
            "Custom-Numeric",
            "Numeric_CL",
            [
                new("timeGenerated", "datetime"),
                new("count", "int"),
                new("total", "long"),
                new("ratio", "real")
            ],
            [
                new("TimeGenerated", "datetime", "timeGenerated")
            ],
            "1.0.0");

        byte[] valid = """{"timeGenerated":"2026-12-27T08:00:00Z","count":42,"total":9223372036854775807,"ratio":3.14}"""u8.ToArray();
        Assert.Empty(IngestionPreflight.Check(valid, numericSchema));

        byte[] badNumbers = """{"timeGenerated":"2026-12-27T08:00:00Z","count":3.14,"total":9223372036854775808,"ratio":1e500}"""u8.ToArray();
        IReadOnlyList<PreflightIssue> issues = IngestionPreflight.Check(badNumbers, numericSchema);
        Assert.Contains(issues, issue => issue.Code == "type-mismatch" && issue.Field == "count");
        Assert.Contains(issues, issue => issue.Code == "type-mismatch" && issue.Field == "total");
        Assert.Contains(issues, issue => issue.Code == "type-mismatch" && issue.Field == "ratio");

        byte[] intOverflow = """{"timeGenerated":"2026-12-27T08:00:00Z","count":2147483648,"total":1,"ratio":0.5}"""u8.ToArray();
        PreflightIssue overflowIssue = Assert.Single(IngestionPreflight.Check(intOverflow, numericSchema));
        Assert.Equal(("type-mismatch", "count"), (overflowIssue.Code, overflowIssue.Field));
    }

    [Fact]
    public void SentinelSchema_AndDcrTemplateGenerator_RejectKqlAndArmInjectionInputs()
    {
        SentinelSchema injectedVersion = SentinelSchema.Default with { SchemaVersionFilter = "1.0.0\" | project-keep *" };
        Assert.Throws<ArgumentException>(() => injectedVersion.TransformKql());
        Assert.Throws<ArgumentException>(() => injectedVersion.SyslogTransformKql("bower:", "bower"));
        Assert.Throws<ArgumentException>(() => injectedVersion.SyslogUndecodedTransformKql("bower:", "bower"));

        Assert.Throws<ArgumentNullException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions { Schema = null! }));
        Assert.Throws<ArgumentException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions { RuleName = "[concat('a','b')]" }));
        Assert.Throws<ArgumentException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions { Plan = "Analytics\r\n" }));
        Assert.Throws<ArgumentException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions
        {
            Schema = SentinelSchema.Default with { TableName = "Bower'Inject_CL" }
        }));
        Assert.Throws<ArgumentException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions
        {
            Schema = SentinelSchema.Default with { TableName = "[parameters('x')]" }
        }));
    }

    [Fact]
    public void BackgroundJobs_EnforcesBoundsFiniteRetryDelayAndExceptionSafeClaimDue()
    {
        ServiceCollection services = new();
        Assert.Throws<ArgumentException>(() => services.AddBowerBackgroundJobs("bad\nserver"));
        Assert.Throws<ArgumentException>(() => services.AddBowerBackgroundJobs(new string('s', 129)));
        Assert.Throws<ArgumentOutOfRangeException>(() => services.AddBowerBackgroundJobs("server", workerCount: 257));

        FakeClock clock = new(Now);
        RecurringJobRegistry registry = new(clock);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            registry.AddOrUpdate<object>("job-1", (_, _) => Task.CompletedTask, Cron.Hourly(), retryAttempts: 101));

        using ServiceProvider provider = services.BuildServiceProvider();
        IServiceScopeFactory scopes = provider.GetRequiredService<IServiceScopeFactory>();
        Assert.Throws<ArgumentOutOfRangeException>(() => new RecurringJobScheduler(
            registry,
            new BackgroundJobOptions("server", 1) { PollingInterval = TimeSpan.MaxValue },
            scopes,
            NullLogger<RecurringJobScheduler>.Instance));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RecurringJobScheduler(
            registry,
            new BackgroundJobOptions("server", 257),
            scopes,
            NullLogger<RecurringJobScheduler>.Instance));
        Assert.Throws<ArgumentException>(() => new RecurringJobScheduler(
            registry,
            new BackgroundJobOptions("bad\r\nserver", 1),
            scopes,
            NullLogger<RecurringJobScheduler>.Instance));

        Assert.Equal(TimeSpan.FromSeconds(15), RecurringJobScheduler.RetryDelay(int.MinValue));
        Assert.Equal(TimeSpan.FromSeconds(600), RecurringJobScheduler.RetryDelay(int.MaxValue));
        Assert.False(new BackgroundJobCatalog(registry).Exists(null!));
        Assert.False(new BackgroundJobCatalog(registry).Exists("   "));

        // If GetNextOccurrence throws near DateTime.MaxValue, ClaimDue must not leave the job stuck Running.
        registry.AddOrUpdate<object>("jan-only", (_, _) => Task.CompletedTask, "0 0 1 1 *");
        Assert.True(registry.Trigger("jan-only"));
        Assert.Throws<InvalidOperationException>(() =>
            registry.ClaimDue(new DateTimeOffset(9999, 12, 1, 0, 0, 0, TimeSpan.Zero)));

        IReadOnlyList<RecurringJobRegistry.RecurringJob> claimed = registry.ClaimDue(Now);
        RecurringJobRegistry.RecurringJob active = Assert.Single(claimed);
        Assert.Equal("jan-only", active.Id);

        (Func<IServiceProvider, CancellationToken, Task> run, int retries) = registry.SnapshotExecution(active);
        Assert.NotNull(run);
        Assert.Equal(0, retries);
    }

    [Fact]
    public void PolicyLoader_AndEvaluator_RejectInvalidUtf8UnpairedSurrogatesAndNullEntries()
    {
        using TemporaryDirectory directory = new();
        const string validYaml = """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-HARDEN
              name: Hardening test policy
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
              minimumValueScore: 1
            """;

        string invalidUtf8Path = Path.Combine(directory.Path, "invalid-utf8.yaml");
        File.WriteAllBytes(invalidUtf8Path, [.. Encoding.UTF8.GetBytes(validYaml), (byte)'\n', (byte)'#', (byte)' ', 0xFF, 0xFE]);
        InvalidDataException utf8Error = Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadFile(invalidUtf8Path));
        Assert.Contains("UTF-8", utf8Error.Message, StringComparison.Ordinal);

        string bomPath = Path.Combine(directory.Path, "bom.yaml");
        File.WriteAllBytes(bomPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(validYaml)]);
        LoadedPolicy fromBom = PolicyLoader.LoadFile(bomPath);
        Assert.Equal(PolicyLoader.LoadYaml(validYaml, "bom.yaml").Hash, fromBom.Hash);

        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(validYaml + "\n# \uD800\n", "surrogate.yaml"));
        Assert.Throws<ArgumentException>(() => PolicyLoader.LoadDirectory("policies\0dir"));
        Assert.Throws<ArgumentException>(() => PolicyLoader.LoadDirectory("policies-\uD800-dir"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            validYaml.Replace("name: Hardening test policy", "name: \"Hardening \\uD800 policy\"", StringComparison.Ordinal),
            "escaped-name-surrogate.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            validYaml.Replace("owner: Test", "owner: \"Test \\uD800 owner\"", StringComparison.Ordinal),
            "escaped-owner-surrogate.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            validYaml.Replace("- authentication_failure", "- \"auth_\\uD800_fail\"", StringComparison.Ordinal),
            "escaped-eventtype-surrogate.yaml"));
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(
            validYaml + "\nrouting:\n  profile: \"sentinel-\\uD800\"\n",
            "escaped-routing-surrogate.yaml"));
        Assert.Throws<ArgumentException>(() => PolicyLoader.ValidateSet([null!]));
        Assert.Throws<ArgumentException>(() => new DeterministicPolicyEvaluator([null!]));
    }

    [Fact]
    public void PrivacyEngine_QuarantinesDuplicateKeysInsideRemovedSecretSubtreesAndKeepsSurrogateKeysUnique()
    {
        PrivacyEngine engine = new();

        // Duplicate keys hidden inside a removed secret field must still fail closed.
        PrivacyScanResult secretDup = engine.RedactJson("""{"password":{"a":1,"a":2},"eventType":"authentication_failure"}""");
        Assert.False(secretDup.Succeeded);
        Assert.Equal("redaction-failed", secretDup.FailureCode);
        Assert.Equal(RedactionFailureOrigin.InvalidInput, secretDup.FailureOrigin);
        Assert.Null(secretDup.RedactedJson);

        // Duplicate keys hidden inside change.previousValue must still fail closed.
        PrivacyScanResult changeDup = engine.RedactJson(
            """{"eventType":"role_membership_changed","change":{"field":"other","previousValue":{"x":1,"x":2}}}""");
        Assert.False(changeDup.Succeeded);
        Assert.Equal("redaction-failed", changeDup.FailureCode);
        Assert.Equal(RedactionFailureOrigin.InvalidInput, changeDup.FailureOrigin);

        // Truly malformed JSON syntax still reports invalid-json.
        PrivacyScanResult syntaxBad = engine.RedactJson("""{"eventType": """);
        Assert.False(syntaxBad.Succeeded);
        Assert.Equal("invalid-json", syntaxBad.FailureCode);
        Assert.Equal(RedactionFailureOrigin.InvalidInput, syntaxBad.FailureOrigin);

        // Escaped unpaired UTF-16 surrogates in JSON keys or values must fail closed as InvalidInput (never Operational).
        PrivacyScanResult escapedKeySurrogate = engine.RedactJson("""{"\uD800":1,"\uD801":2}""");
        Assert.False(escapedKeySurrogate.Succeeded);
        Assert.Equal("invalid-json", escapedKeySurrogate.FailureCode);
        Assert.Equal(RedactionFailureOrigin.InvalidInput, escapedKeySurrogate.FailureOrigin);

        PrivacyScanResult escapedValueSurrogate = engine.RedactJson("""{"note":"\uDC00"}""");
        Assert.False(escapedValueSurrogate.Succeeded);
        Assert.Equal("invalid-json", escapedValueSurrogate.FailureCode);
        Assert.Equal(RedactionFailureOrigin.InvalidInput, escapedValueSurrogate.FailureOrigin);
    }

    [Fact]
    public void PrivacyProfileLoader_AcceptsBomAndRejectsDuplicateYamlKeysAndWhitespaceFieldSegments()
    {
        const string validProfile = """
            apiVersion: bower.security/v1
            kind: PrivacyProfile
            metadata:
              id: harden-profile
              version: 1.0.0
            detectors:
              au.tfn: mask
            """;

        LoadedPrivacyProfile plain = PrivacyProfileLoader.Load(validProfile);
        LoadedPrivacyProfile withBom = PrivacyProfileLoader.Load("\uFEFF" + validProfile);
        Assert.Equal(plain.Hash, withBom.Hash);
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load("\uFEFF   "));

        string dupTopLevel = validProfile + "\ndefaultAction: remove\ndefaultAction: allow\n";
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(dupTopLevel));

        string dupDetector = validProfile + "\n  au.tfn: allow\n";
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(dupDetector));

        string dupAliasKey = """
            apiVersion: bower.security/v1
            kind: PrivacyProfile
            metadata:
              id: harden-alias
              version: 1.0.0
            detectors:
              &k au.tfn: mask
              *k: allow
            """;
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(dupAliasKey));

        string whitespaceSegment = validProfile + "\nfields:\n  - path: \"actor.   \"\n    action: mask\n";
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(whitespaceSegment));

        string tabSegment = validProfile + "\nfields:\n  - path: \"actor.\\tname\"\n    action: mask\n";
        InvalidDataException tabError = Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(tabSegment));
        Assert.DoesNotContain('\t', tabError.Message);

        string longBadAction = validProfile + "\ndefaultAction: \"bad\\naction-" + new string('z', 100) + "\"\n";
        InvalidDataException actionError = Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(longBadAction));
        Assert.DoesNotContain('\n', actionError.Message);
        Assert.Contains("...", actionError.Message, StringComparison.Ordinal);

        string badDetector = validProfile + "\n  \"bad\\ndetector\": mask\n";
        InvalidDataException detectorError = Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.Load(badDetector));
        Assert.DoesNotContain('\n', detectorError.Message);

        Bower.Redaction.KeyedFieldHasher hasher = new(new byte[32]);
        Assert.Throws<ArgumentException>(() => hasher.Hash("sensitive-value", new string('k', 129)));
    }

    [Fact]
    public void AirGappedBundle_RejectsDuplicateCaseInsensitiveKeysStringNumbersSurrogatesInvalidUtf8AndNegativeCounts()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();

        AirGappedBundleManifest template = new(
            AirGappedBundleManifest.CurrentKind, "b-1", "site-1", "host-1", "prod",
            "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
            1, 1, "sha256:h", 1, 0, 0, string.Empty, false, "2026-12-27T08:00:00Z");

        // Create rejects negative queue/dead-letter counts and unpaired UTF-16 surrogates in event lines.
        Assert.Throws<ArgumentException>(() => AirGappedBundle.Create(
            Path.Combine(directory.Path, "neg-q.bowerbundle"), template with { QueueDepth = -1 }, ["{\"e\":1}"], privatePem));
        Assert.Throws<ArgumentException>(() => AirGappedBundle.Create(
            Path.Combine(directory.Path, "neg-dl.bowerbundle"), template with { DeadLettered = -1 }, ["{\"e\":1}"], privatePem));
        Assert.ThrowsAny<ArgumentException>(() => AirGappedBundle.Create(
            Path.Combine(directory.Path, "surrogate-line.bowerbundle"), template, ["{\"e\":\"\uD800\"}"], privatePem));

        // ReadEncryptionKeyFile rejects invalid UTF-8 non-32-byte key files.
        string badUtf8Key = Path.Combine(directory.Path, "bad-utf8.key");
        File.WriteAllBytes(badUtf8Key, [0xFF, 0xFE, 0xFD, 0xFC]);
        Assert.Throws<ArgumentException>(() => AirGappedBundle.ReadEncryptionKeyFile(badUtf8Key));

        // VerifyOfflineSiteReport fails closed on unpaired UTF-16 surrogates instead of throwing.
        OfflineSiteReportDocument surrogateReport = new(
            OfflineSiteReportDocument.CurrentKind, "b-1", "site-1", "host-\uD800", "prod",
            "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
            "sha256:b", 1, "sha256:h", 1, 0, 0, "2026-12-27T08:00:00Z");
        Assert.False(AirGappedBundle.VerifyOfflineSiteReport(
            new SignedOfflineSiteReport(surrogateReport, new DetachedSignature("ES256", "0123456789abcdef", Convert.ToBase64String(new byte[64]))),
            [publicPem]));

        // Build a valid baseline bundle, then mutate manifest.json with adversarial JSON forms.
        string baseline = Path.Combine(directory.Path, "base.bowerbundle");
        AirGappedBundle.Create(baseline, template, ["""{"eventId":"e1"}"""], privatePem);
        Assert.True(AirGappedBundle.Verify(baseline, [publicPem]).Valid);

        string MutateManifest(string name, Func<string, string> edit)
        {
            string copy = Path.Combine(directory.Path, name);
            File.Copy(baseline, copy, overwrite: true);
            using ZipArchive zip = ZipFile.Open(copy, ZipArchiveMode.Update);
            ZipArchiveEntry entry = zip.GetEntry("manifest.json")!;
            string text;
            using (StreamReader reader = new(entry.Open(), Encoding.UTF8))
            {
                text = reader.ReadToEnd();
            }

            entry.Delete();
            using StreamWriter writer = new(zip.CreateEntry("manifest.json").Open(), new UTF8Encoding(false));
            writer.Write(edit(text));
            return copy;
        }

        // Exact duplicate key, case-insensitive colliding key, stringified number, and escaped lone surrogate must all fail closed.
        string dupKeyBundle = MutateManifest("dup-key.bowerbundle", text =>
            text.Replace("\"bundleId\": \"b-1\"", "\"bundleId\": \"b-evil\", \"bundleId\": \"b-1\"", StringComparison.Ordinal));
        Assert.False(AirGappedBundle.Verify(dupKeyBundle, [publicPem]).Valid);

        string caseDupBundle = MutateManifest("case-dup.bowerbundle", text =>
            text.Replace("\"bundleId\": \"b-1\"", "\"BundleId\": \"b-evil\", \"bundleId\": \"b-1\"", StringComparison.Ordinal));
        Assert.False(AirGappedBundle.Verify(caseDupBundle, [publicPem]).Valid);

        string stringNumberBundle = MutateManifest("string-num.bowerbundle", text =>
            text.Replace("\"bundleSequence\": 1", "\"bundleSequence\": \"1\"", StringComparison.Ordinal));
        Assert.False(AirGappedBundle.Verify(stringNumberBundle, [publicPem]).Valid);

        string surrogateBundle = MutateManifest("surrogate.bowerbundle", text =>
            text.Replace("\"host-1\"", "\"host-\\uD800\"", StringComparison.Ordinal));
        AirGappedBundleVerification surrogateResult = AirGappedBundle.Verify(surrogateBundle, [publicPem]);
        Assert.False(surrogateResult.Valid);

        // Even if signed over invalid UTF-8 event bytes, Verify must reject invalid UTF-8 payload bytes.
        string invalidUtf8PayloadBundle = Path.Combine(directory.Path, "invalid-utf8-events.bowerbundle");
        byte[] badPayloadBytes = [0x7B, 0x22, 0x65, 0x22, 0x3A, 0x22, 0xFF, 0x22, 0x7D, 0x0A];
        AirGappedBundleManifest badUtf8Manifest = template with
        {
            EventCount = 1,
            EventsSha256 = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(badPayloadBytes))
        };
        byte[] canonicalManifest = CanonicalJson.Bytes(
            JsonSerializer.SerializeToNode(badUtf8Manifest, AirGappedBundleJsonContext.Default.AirGappedBundleManifest)!);
        DetachedSignature manifestSig = DetachedSigner.Sign(canonicalManifest, privatePem);
        OfflineSiteReportDocument reportDoc = new(
            OfflineSiteReportDocument.CurrentKind, badUtf8Manifest.BundleId, badUtf8Manifest.CollectorId,
            badUtf8Manifest.MachineName, badUtf8Manifest.Environment, badUtf8Manifest.Version,
            badUtf8Manifest.PolicyHash, badUtf8Manifest.PrivacyProfileHash, badUtf8Manifest.BundleSequence,
            badUtf8Manifest.PreviousBundleHash, "sha256:" + Convert.ToHexStringLower(SHA256.HashData(canonicalManifest)),
            badUtf8Manifest.ToLedgerSequence, badUtf8Manifest.LedgerHeadHash, badUtf8Manifest.EventCount,
            badUtf8Manifest.QueueDepth, badUtf8Manifest.DeadLettered, badUtf8Manifest.CreatedAt);
        DetachedSignature reportSig = DetachedSigner.Sign(
            CanonicalJson.Bytes(JsonSerializer.SerializeToNode(reportDoc, AirGappedBundleJsonContext.Default.OfflineSiteReportDocument)!),
            privatePem);
        using (ZipArchive zip = ZipFile.Open(invalidUtf8PayloadBundle, ZipArchiveMode.Create))
        {
            static void Write(ZipArchive z, string n, byte[] b)
            {
                using Stream s = z.CreateEntry(n).Open();
                s.Write(b);
            }

            Write(zip, "manifest.json", JsonSerializer.SerializeToUtf8Bytes(badUtf8Manifest, AirGappedBundleJsonContext.Default.AirGappedBundleManifest));
            Write(zip, "manifest.sig", JsonSerializer.SerializeToUtf8Bytes(manifestSig, AirGappedBundleJsonContext.Default.DetachedSignature));
            Write(zip, "events.ndjson", badPayloadBytes);
            Write(zip, "status-report.json", JsonSerializer.SerializeToUtf8Bytes(new SignedOfflineSiteReport(reportDoc, reportSig), AirGappedBundleJsonContext.Default.SignedOfflineSiteReport));
        }

        AirGappedBundleVerification badUtf8Result = AirGappedBundle.Verify(invalidUtf8PayloadBundle, [publicPem]);
        Assert.False(badUtf8Result.Valid);
    }

    [Fact]
    public async Task EvidenceRunner_AndAzureClients_HardenDuplicatesSurrogatesStrictUtf8ZeroTimeoutAndTokenBounds()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();

        // EvidenceRunner.Parse rejects duplicate keys, escaped lone surrogates, non-object roots, and oversized bundles.
        Assert.Throws<InvalidDataException>(() => EvidenceRunner.Parse("""{"bundle":{"mode":"simulated","mode":"verified"}}"""));
        Assert.Throws<InvalidDataException>(() => EvidenceRunner.Parse("""{"bundle":{"mode":"simulated"},"bundle":{"mode":"verified"}}"""));
        Assert.Throws<InvalidDataException>(() => EvidenceRunner.Parse("""{"bundle":{"mode":"\uD800"}}"""));
        Assert.Throws<InvalidDataException>(() => EvidenceRunner.Parse("[]"));
        Assert.Throws<InvalidDataException>(() => EvidenceRunner.Parse(new string(' ', EvidenceRunner.MaximumEvidenceBundleBytes + 1)));

        // EvidenceRunner.Verify fails closed cleanly on deep or surrogate-bearing JsonObject bundles.
        JsonObject surrogateBundle = new() { ["mode"] = "\uD800" };
        DetachedSignature dummySig = DetachedSigner.Sign("{}"u8, privatePem);
        Assert.False(EvidenceRunner.Verify(new SignedEvidence(surrogateBundle, dummySig), [publicPem]));

        // Empty WorkspaceId and out-of-range PollInterval are rejected.
        EvidenceRunner runner = new(new AcceptedSender(), new EmptyQuery(), arm: null, new FakeClock(Now));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            WorkspaceId = ""
        }, ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            PollInterval = TimeSpan.MaxValue
        }, ct));

        // Timeout == Zero and PollInterval == Zero completes in 1 attempt instead of looping forever.
        EvidenceBundle zeroWindow = await runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            WorkspaceId = "ws-1",
            Timeout = TimeSpan.Zero,
            PollInterval = TimeSpan.Zero
        }, ct);
        Assert.Equal(EvidenceModes.Failed, zeroWindow.Mode);
        Assert.False(zeroWindow.Arrival.Found);
        Assert.Equal(1, zeroWindow.Arrival.Attempts);

        // HttpCanarySender rejects duplicate-key and escaped-surrogate JSON bodies (returns null body, preserves status).
        using HttpClient dupCollectorHttp = new(new RawBytesHandler(HttpStatusCode.Accepted, """{"decision":"accept","decision":"reject"}"""u8.ToArray()));
        (int dupStatus, JsonObject? dupBody) = await new HttpCanarySender(dupCollectorHttp).SendAsync(new Uri("https://collector.example.test/"), null, "{}", ct);
        Assert.Equal(202, dupStatus);
        Assert.Null(dupBody);

        using HttpClient surrogateCollectorHttp = new(new RawBytesHandler(HttpStatusCode.Accepted, """{"decision":"\uD800"}"""u8.ToArray()));
        (int surStatus, JsonObject? surBody) = await new HttpCanarySender(surrogateCollectorHttp).SendAsync(new Uri("https://collector.example.test/"), null, "{}", ct);
        Assert.Equal(202, surStatus);
        Assert.Null(surBody);

        // LogAnalyticsQueryClient rejects non-positive timespan, oversized bearer tokens (> 16 KiB), and invalid UTF-8 response bytes.
        using HttpClient badUtf8Http = new(new RawBytesHandler(HttpStatusCode.OK, [0x7B, 0xFF, 0x7D]));
        LogAnalyticsQueryClient queryClient = new(badUtf8Http, new FixedTokenCredential("valid-token"));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => queryClient.QueryAsync("ws-1", "T | take 1", TimeSpan.Zero, ct));

        QueryRows badUtf8Rows = await queryClient.QueryAsync("ws-1", "T | take 1", TimeSpan.FromMinutes(5), ct);
        Assert.Equal(ProbeOutcomes.QueryInvalidResponseCode, badUtf8Rows.Error);

        LogAnalyticsQueryClient oversizedTokenQuery = new(badUtf8Http, new FixedTokenCredential(new string('a', 16 * 1024 + 1)));
        await Assert.ThrowsAsync<InvalidOperationException>(() => oversizedTokenQuery.QueryAsync("ws-1", "T | take 1", TimeSpan.FromMinutes(5), ct));

        // Direct LogAnalyticsQueryClient.Parse handles leading UTF-8 BOM cleanly.
        QueryRows bomParsed = LogAnalyticsQueryClient.Parse("\uFEFF{\"tables\":[{\"columns\":[{\"name\":\"EventId\"}],\"rows\":[[\"e-1\"]]}]}");
        Assert.Null(bomParsed.Error);
        Assert.Single(bomParsed.Rows);

        // ArmReader rejects invalid UTF-8 bytes, escaped lone surrogates, and > 16 KiB bearer tokens.
        ArmReader badUtf8Arm = new(badUtf8Http, new FixedTokenCredential("valid-token"));
        Assert.Null(await badUtf8Arm.GetAsync("/subscriptions/s/resourceGroups/r", "2025-07-01", ct));

        using HttpClient surrogateArmHttp = new(new RawBytesHandler(HttpStatusCode.OK, """{"location":"\uD800"}"""u8.ToArray()));
        ArmReader surrogateArm = new(surrogateArmHttp, new FixedTokenCredential("valid-token"));
        Assert.Null(await surrogateArm.GetAsync("/subscriptions/s/resourceGroups/r", "2025-07-01", ct));

        ArmReader oversizedTokenArm = new(surrogateArmHttp, new FixedTokenCredential(new string('b', 16 * 1024 + 1)));
        await Assert.ThrowsAsync<InvalidOperationException>(() => oversizedTokenArm.GetAsync("/subscriptions/s/resourceGroups/r", "2025-07-01", ct));

        // ControlMapping rejects null arrival and never marks simulated bundles as evidenced.
        Assert.Throws<ArgumentNullException>(() => ControlMapping.Map(EvidenceModes.Simulated, null!, null));
        IReadOnlyList<ControlRecord> simulatedControls = ControlMapping.Map(
            EvidenceModes.Simulated,
            new ArrivalRecord(true, null, "BowerSecurity_CL", null, 0, null, null, null, null, null),
            null);
        Assert.All(simulatedControls, control => Assert.NotEqual("evidenced", control.Status));
    }

    [Fact]
    public async Task Sdk_RejectsControlCharsAndOversizedMetadataSnapshotsOptionsAndHandlesOversizedResponseHeaders()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Control characters in endpoint (which Uri.TryCreate silently strips) and oversized metadata are rejected.
        foreach (string badEndpoint in new[] { "http://127.0.0.1:4319/a\r\nb", "http://127.0.0.1:4319/\t", "https://collector.example.test/" + new string('a', 2049) })
        {
            ServiceCollection badServices = new();
            Assert.Throws<ArgumentException>(() => badServices.AddBower(options =>
            {
                options.Application.Name = "portal";
                options.Application.Environment = "prod";
                options.LocalCollector.Endpoint = badEndpoint;
            }));
        }

        ServiceCollection longApp = new();
        Assert.Throws<ArgumentException>(() => longApp.AddBower(options =>
        {
            options.Application.Name = new string('a', 257);
            options.Application.Environment = "prod";
        }));

        // Mutating BowerOptions after construction does not alter snapshotted runtime metadata or send attempts,
        // whitespace-only ActorUserId/ActorUsername does not emit a blank ActorContext, and an oversized
        // Content-Length response skips draining cleanly without stalling delivery.
        List<SecurityEventEnvelope> received = [];
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        await using WebApplication server = builder.Build();
        server.Urls.Add("http://127.0.0.1:0");
        server.MapPost("/v1/events", async context =>
        {
            SecurityEventEnvelope? envelope = await JsonSerializer.DeserializeAsync(context.Request.Body, BowerJson.Envelope, context.RequestAborted);
            if (envelope is not null)
            {
                lock (received)
                {
                    received.Add(envelope);
                }
            }

            context.Response.StatusCode = 202;
            context.Response.ContentLength = 128 * 1024;
            await context.Response.Body.WriteAsync(new byte[128 * 1024], context.RequestAborted);
        });
        await server.StartAsync(ct);

        BowerOptions? captured = null;
        ServiceCollection services = new();
        services.AddBower(options =>
        {
            captured = options;
            options.Application.Name = "snap-app";
            options.Application.Environment = "prod";
            options.LocalCollector.Endpoint = server.Urls.Single();
            options.MaximumSendAttempts = 2;
            options.RetryDelay = TimeSpan.FromMilliseconds(5);
        });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IAsvsTelemetry asvs = provider.GetRequiredService<IAsvsTelemetry>();
        IBowerTelemetryDiagnostics diagnostics = provider.GetRequiredService<IBowerTelemetryDiagnostics>();

        captured!.Application.Name = "mutated\r\nevil";
        captured.MaximumSendAttempts = 0;

        EmitResult emitted = await asvs.AuthorisationFailedAsync(new AuthorisationFailedEvent
        {
            ActorUserId = "   ",
            ActorUsername = " ",
            Kind = AuthorisationFailureKind.ObjectLevel,
            TargetType = "invoice",
            SourceIpAddress = IPAddress.Parse("192.0.2.10"),
            CorrelationId = "corr-1"
        }, ct);
        Assert.True(emitted.AcceptedForDelivery);

        using CancellationTokenSource wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(TimeSpan.FromSeconds(5));
        while (diagnostics.DeliveryStatus.Pending > 0)
        {
            await Task.Delay(15, wait.Token);
        }

        Assert.Equal(1, diagnostics.DeliveryStatus.Delivered);
        SecurityEventEnvelope delivered = Assert.Single(received);
        Assert.Equal("snap-app", delivered.Application.Name);
        Assert.Null(delivered.Actor);
    }

    private sealed class AcceptedSender : ICanarySender
    {
        public Task<(int Status, JsonObject? Body)> SendAsync(Uri collector, string? token, string json, CancellationToken cancellationToken) =>
            Task.FromResult<(int, JsonObject?)>((202, new JsonObject { ["decision"] = "accept" }));
    }

    private sealed class EmptyQuery : ILogAnalyticsQuery
    {
        public Task<QueryRows> QueryAsync(string workspaceId, string kql, TimeSpan timespan, CancellationToken cancellationToken) =>
            Task.FromResult(new QueryRows([], null));
    }

    private sealed class FixedTokenCredential(string token) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class RawBytesHandler(HttpStatusCode status, byte[] bytes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new ByteArrayContent(bytes)
            });
    }
}
