using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bower.Dcr;
using Bower.Detection;
using Bower.Integrity;
using Bower.Output.Http;
using Bower.Packs;
using Bower.Pipeline;
using Bower.PolicyEngine;
using Bower.Redaction.Privacy;

namespace Bower.UnitTests;

/// <summary>
/// Pipeline graph safety, null-safety, fan-out bounds, secret detection, YAML null-entry
/// rejection, and pack sample test runner hardening (Refs #114).
/// </summary>
public sealed class PipelineAndPackHardeningTests
{
    [Fact]
    public void PipelineValidator_HandlesNullNodesAndEdgesWithoutThrowing()
    {
        TelemetryPipeline nullNode = new(
            "null-node",
            "Null Node",
            "1.0.0",
            "desc",
            [null!, new PipelineNode("o", PipelineNodeKind.Output, "http")],
            [null!]);

        PipelineValidationResult result = PipelineValidator.Validate(nullNode);
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, issue => issue.Code == "node-id");
        Assert.Contains(result.Issues, issue => issue.Code == "edge-unknown-node");
        Assert.Contains(result.Issues, issue => issue.Code == "missing-source");
        Assert.Null(PipelineValidator.TryEstimate(nullNode));

        TelemetryPipeline nullCollections = new("null-col", "Null Col", "1.0.0", "desc", null!, null!);
        PipelineValidationResult emptyResult = PipelineValidator.Validate(nullCollections);
        Assert.False(emptyResult.IsValid);
        Assert.Contains(emptyResult.Issues, issue => issue.Code == "nodes-empty");
        PipelinePerformanceEstimate? emptyEstimate = PipelineValidator.TryEstimate(nullCollections);
        Assert.NotNull(emptyEstimate);
        Assert.Equal(0, emptyEstimate.NodeCount);
    }

    [Fact]
    public void PipelineValidator_RejectsUnboundedFanOutAndAcceptsWithinLimit()
    {
        List<PipelineNode> nodes = [new("src", PipelineNodeKind.Source, "windows-wef")];
        List<PipelineEdge> edges = [];
        for (int i = 0; i < PipelineValidator.MaximumFanOutPerNode + 1; i++)
        {
            string id = $"out-{i}";
            nodes.Add(new PipelineNode(id, PipelineNodeKind.Output, "http"));
            edges.Add(new PipelineEdge("src", id));
        }

        TelemetryPipeline overLimit = new("fanout", "Fanout", "1.0.0", "desc", nodes, edges);
        PipelineValidationResult overResult = PipelineValidator.Validate(overLimit);
        Assert.False(overResult.IsValid);
        Assert.Contains(overResult.Issues, issue => issue.Code == "fan-out-exceeded" && issue.NodeId == "src");

        TelemetryPipeline withinLimit = overLimit with
        {
            Nodes = nodes.Take(PipelineValidator.MaximumFanOutPerNode + 1).ToArray(),
            Edges = edges.Take(PipelineValidator.MaximumFanOutPerNode).ToArray()
        };
        PipelineValidationResult okResult = PipelineValidator.Validate(withinLimit);
        Assert.True(okResult.IsValid, string.Join("; ", okResult.Issues.Select(i => i.Message)));
    }

    [Fact]
    public void PipelineValidator_CatchesPrefixedSecretKeysSecretValuePrefixesAndConfigLimits()
    {
        Dictionary<string, string> tooMany = new(StringComparer.Ordinal);
        for (int i = 0; i < 65; i++)
        {
            tooMany[$"k{i}"] = "v";
        }

        tooMany["ingest_token_primary"] = "value";
        tooMany["webhook_url"] = "https://example.test/?k=ghp_0123456789abcdef";
        tooMany[new string('a', 129)] = "v";

        TelemetryPipeline pipeline = new(
            "secrets",
            "Secrets",
            "1.0.0",
            "desc",
            [
                new PipelineNode("s", PipelineNodeKind.Source, "http-collector", tooMany),
                new PipelineNode("o", PipelineNodeKind.Output, "http")
            ],
            [new PipelineEdge("s", "o")]);

        PipelineValidationResult result = PipelineValidator.Validate(pipeline);
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, issue => issue.Code == "config-too-many");
        Assert.Contains(result.Issues, issue => issue.Code == "config-key-too-long");
        Assert.True(result.Issues.Count(issue => issue.Code == "secret-in-config") >= 2);
    }

    [Fact]
    public void PipelineDocument_RejectsNullYamlNodeAndEdgeEntries()
    {
        string yaml = """
            id: p1
            name: P1
            version: 1.0.0
            nodes:
              - null
            edges: []
            """;

        Assert.Throws<InvalidDataException>(() => PipelineDocument.ParseYaml(yaml));
    }

    [Fact]
    public void PackTester_RejectsMalformedSampleFieldTypesCleanly()
    {
        PackManifest manifest = new(
            "1.0",
            "sample-hardening",
            "1.0.0",
            "Hardening",
            "Test pack",
            null,
            "Security",
            DateTimeOffset.UtcNow,
            [],
            [],
            "sha256:0000000000000000000000000000000000000000000000000000000000000000");

        string[] malformedSamples =
        [
            """{"name":123,"expect":"accept","event":{}}""",
            """{"name":"bad-expect","expect":true,"event":{}}""",
            """{"name":"bad-must","expect":"accept","mustNotContain":"not-an-array","event":{}}""",
            """{"name":"bad-must-item","expect":"accept","mustNotContain":[42],"event":{}}""",
            """{"name":"bad-detections","expect":"accept","expectedDetections":[null],"event":{}}""",
            """{"name":"bad-parser","expect":"accept","parser":true,"raw":{}}"""
        ];

        foreach (string badLine in malformedSamples)
        {
            LoadedPack pack = new(manifest, "test-key", [], null, [], [], [badLine], null);
            Assert.Throws<InvalidDataException>(() => PackTester.Run(pack, PrivacyPolicy.CreateDefault()));
        }

        // Deeply nested JSON beyond MaxDepth=64 fails with InvalidDataException wrapping JsonException.
        string deep = new string('[', 80) + new string(']', 80);
        LoadedPack deepPack = new(manifest, "test-key", [], null, [], [], [$$"""{"name":"deep","expect":"accept","event":{{deep}}}"""], null);
        InvalidDataException deepError = Assert.Throws<InvalidDataException>(() => PackTester.Run(deepPack, PrivacyPolicy.CreateDefault()));
        Assert.IsAssignableFrom<JsonException>(deepError.InnerException);
    }

    [Fact]
    public void PipelineDocument_AcceptsUtf8BomAndRejectsBlankTags()
    {
        TelemetryPipeline original = PipelineValidator.CreateTemplate("sentinel-app");
        string bomYaml = "\uFEFF" + PipelineDocument.ToYaml(original);
        TelemetryPipeline parsed = PipelineDocument.ParseYaml(bomYaml);
        Assert.Equal(original.Id, parsed.Id);

        string blankTagYaml = """
            id: p1
            name: P1
            version: 1.0.0
            tags:
              - valid
              - "   "
            nodes:
              - id: s
                kind: Source
                type: http-collector
              - id: o
                kind: Output
                type: http
            edges:
              - from: s
                to: o
            """;
        Assert.Throws<InvalidDataException>(() => PipelineDocument.ParseYaml(blankTagYaml));
    }

    [Fact]
    public void PipelineValidator_RejectsEmptyConfigKeys()
    {
        TelemetryPipeline pipeline = new(
            "empty-key",
            "Empty Key",
            "1.0.0",
            "desc",
            [
                new PipelineNode(
                    "s",
                    PipelineNodeKind.Source,
                    "http-collector",
                    new Dictionary<string, string> { ["   "] = "value" }),
                new PipelineNode("o", PipelineNodeKind.Output, "http")
            ],
            [new PipelineEdge("s", "o")]);

        PipelineValidationResult result = PipelineValidator.Validate(pipeline);
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, issue => issue.Code == "config-key-empty" && issue.NodeId == "s");
    }

    [Fact]
    public void PackArchive_RejectsMissingMetadataNullListsAndMissingArchiveCleanly()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();

        string[] invalidPackYamls =
        [
            """
            apiVersion: bower.security/v1
            kind: Pack
            policies:
              - policies/test.yaml
            """,
            """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: bad-pack
              version: 1.0.0
              name: ""
              owner: Security
            policies:
              - policies/test.yaml
            """,
            """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: bad-pack
              version: 1.0.0
              name: Bad Pack
              owner: Security
            policies: null
            """,
            """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: bad-pack
              version: 1.0.0
              name: Bad Pack
              owner: Security
            policies:
              - "   "
            """
        ];

        for (int index = 0; index < invalidPackYamls.Length; index++)
        {
            string sourceDir = Path.Combine(directory.Path, $"bad-{index}");
            Directory.CreateDirectory(sourceDir);
            File.WriteAllText(Path.Combine(sourceDir, "pack.yaml"), invalidPackYamls[index]);
            Assert.Throws<InvalidDataException>(() => PackArchive.Build(sourceDir, privatePem, directory.Path));
        }

        string missingArchive = Path.Combine(directory.Path, "does-not-exist.bowerpack");
        Assert.Throws<PackVerificationException>(() => PackArchive.Load(missingArchive, [publicPem]));
    }

    [Fact]
    public void PackArchive_BuildsAndLoadsUtf8BomPrefixedPackAndContentFiles()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string sourceDir = Path.Combine(directory.Path, "bom-pack");
        Directory.CreateDirectory(Path.Combine(sourceDir, "policies"));

        UTF8Encoding utf8WithBom = new(encoderShouldEmitUTF8Identifier: true);
        File.WriteAllText(
            Path.Combine(sourceDir, "pack.yaml"),
            """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: bom-pack
              version: 1.0.0
              name: BOM Pack
              owner: Security
            policies:
              - policies/login.yaml
            dcr: true
            """,
            utf8WithBom);
        File.WriteAllText(
            Path.Combine(sourceDir, "policies", "login.yaml"),
            """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-BOM-1
              name: Login failures
              version: 1.0.0
              owner: Security
            match:
              eventTypes:
                - authentication_failure
            requirements:
              requiredFields:
                - eventType
            decision:
              action: accept
              minimumValueScore: 1
              neverSample: true
            """,
            utf8WithBom);

        string archive = PackArchive.Build(sourceDir, privatePem, directory.Path);
        LoadedPack loaded = PackArchive.Load(archive, [publicPem]);
        Assert.Equal("bom-pack", loaded.Manifest.Id);
        Assert.Single(loaded.Policies);
        Assert.NotNull(loaded.DcrTemplateJson);
    }

    [Fact]
    public void DcrDrift_AcceptsUtf8BomAndRejectsOversizedResourceJson()
    {
        JsonObject template = DcrTemplateGenerator.Generate(new DcrTemplateOptions());
        JsonArray resources = template["resources"]!.AsArray();
        JsonObject rule = resources.OfType<JsonObject>()
            .Single(item => item["type"]!.GetValue<string>() == "Microsoft.Insights/dataCollectionRules");
        JsonObject table = resources.OfType<JsonObject>()
            .Single(item => item["type"]!.GetValue<string>() == "Microsoft.OperationalInsights/workspaces/tables");

        Assert.Empty(DcrDrift.CompareRule("\uFEFF" + rule.ToJsonString(), SentinelSchema.Default));
        Assert.Empty(DcrDrift.CompareTable("\uFEFF" + table.ToJsonString(), SentinelSchema.Default));

        string oversized = "{\"kind\":\"Direct\",\"pad\":\"" + new string('a', DcrDrift.MaximumResourceJsonBytes) + "\"}";
        Assert.Throws<InvalidDataException>(() => DcrDrift.CompareRule(oversized, SentinelSchema.Default));
        Assert.Throws<InvalidDataException>(() => DcrDrift.CompareTable(oversized, SentinelSchema.Default));
    }

    [Fact]
    public void SentinelSchema_AndDcrTemplateGenerator_RejectUnsafeKqlAndArmInputs()
    {
        Assert.Throws<ArgumentException>(() => SentinelSchema.Default.SyslogTransformKql("BOWER\"", "bower"));
        Assert.Throws<ArgumentException>(() => SentinelSchema.Default.SyslogTransformKql("BOWER:", "bower\" | project-keep *"));
        Assert.Throws<ArgumentException>(() => SentinelSchema.Default.SyslogUndecodedTransformKql("BOWER:\n", "bower"));
        Assert.Throws<ArgumentException>(() => SentinelSchema.Default.SyslogUndecodedTransformKql("BOWER:", "bower\\x"));

        Assert.Throws<ArgumentException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions { RuleName = "bad'rule" }));
        Assert.Throws<ArgumentException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions { RuleName = "   " }));
        Assert.Throws<ArgumentException>(() => DcrTemplateGenerator.Generate(new DcrTemplateOptions { RetentionInDays = 0, TotalRetentionInDays = 365 }));
    }

    [Fact]
    public void HttpOutput_DisposesCustomCaBundleRootsSafelyOnRepeatDispose()
    {
        using TemporaryDirectory directory = new();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=Test Root CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 root = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        string caPath = Path.Combine(directory.Path, "ca.pem");
        File.WriteAllText(caPath, root.ExportCertificatePem());

        HttpOutputOptions options = new()
        {
            Endpoint = new Uri("https://hec.example.test/services/collector/event"),
            Format = HttpOutputFormat.Ndjson,
            HecHost = "edge-01",
            CaBundlePath = caPath
        };

        HttpOutput output = new(options, "synthetic-test-token");
        output.Dispose();
        output.Dispose();
    }

    [Fact]
    public void CustomLogParser_BoundsJsonArrayRecordsAndFlatFieldCountAndAcceptsUtf8Bom()
    {
        // UTF-8 BOM prefixed JSON sample parses cleanly.
        CustomLogGenerationResult bomResult = CustomLogParser.Generate(
            "\uFEFF" + """{"timestamp":"2026-12-27T08:00:00Z","severity":"INFO","action":"login"}""");
        Assert.Equal(CustomLogFormat.Json, bomResult.Format);
        Assert.True(bomResult.Preview.IsValid);

        // JSON array exceeding MaximumLines (200) is rejected cleanly rather than scanning unbounded records.
        string tooManyArrayItems = "[" + string.Join(",", Enumerable.Repeat("""{"severity":"INFO"}""", CustomLogParser.MaximumLines + 1)) + "]";
        Assert.Throws<InvalidDataException>(() => CustomLogParser.Generate(tooManyArrayItems));

        // Flat JSON object with > 64 properties is bounded to 64 fields during flattening.
        string wideObject = "{" + string.Join(",", Enumerable.Range(0, 100).Select(i => $"\"f{i}\":\"{i}\"")) + "}";
        CustomLogGenerationResult wideResult = CustomLogParser.Generate(wideObject);
        Assert.True(wideResult.Configuration.Fields.Count <= 64);

        // Control characters in OCSF/ASIM/Runtime metadata and NUL in multiline JoinSeparator are rejected.
        CustomLogParserConfiguration badConfig = new(
            "1.0",
            CustomLogFormat.Json,
            [
                new CustomLogField("id", CustomLogValueType.Text, "bad\nocsf", "bad\rasim", false),
                new CustomLogField("ts", CustomLogValueType.DateTime, null, null, false),
                new CustomLogField("kind", CustomLogValueType.Text, null, null, false)
            ],
            Runtime: new CustomLogRuntimeMapping(
                "app\nname",
                "prod",
                "authentication",
                "authentication_failure",
                "login",
                "failure",
                new Dictionary<string, string> { ["kind"] = "login" },
                new Dictionary<string, string> { ["eventId"] = "id", ["timeGenerated"] = "ts" }),
            Multiline: new CustomLogMultilineRule(MultilineMode.Start, "^START", JoinSeparator: "\0"));
        IReadOnlyList<string> issues = CustomLogParser.ValidateConfiguration(badConfig);
        Assert.Contains(issues, issue => issue.Contains("OCSF", StringComparison.Ordinal));
        Assert.Contains(issues, issue => issue.Contains("ASIM", StringComparison.Ordinal));
        Assert.Contains(issues, issue => issue.Contains("runtime semantic mapping", StringComparison.Ordinal));
        Assert.Contains(issues, issue => issue.Contains("joinSeparator", StringComparison.Ordinal));
    }

    [Fact]
    public void PipelineValidator_RejectsControlCharsInvalidTagsAndNullTemplateId()
    {
        Assert.Throws<ArgumentNullException>(() => PipelineValidator.CreateTemplate(null!));
        Assert.Throws<ArgumentException>(() => PipelineValidator.CreateTemplate("   "));

        TelemetryPipeline badPipeline = new(
            "bad\nid",
            "Bad\rName",
            "1.0\0",
            "desc",
            [
                new PipelineNode(
                    "s",
                    PipelineNodeKind.Source,
                    "http-collector",
                    new Dictionary<string, string>
                    {
                        ["ok"] = "bad\0value",
                        ["bad\nkey"] = "v"
                    }),
                new PipelineNode("o", PipelineNodeKind.Output, "http")
            ],
            [new PipelineEdge("s", "o")],
            ["good", "bad\ntag"]);

        PipelineValidationResult result = PipelineValidator.Validate(badPipeline);
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, issue => issue.Code == "pipeline-id");
        Assert.Contains(result.Issues, issue => issue.Code == "pipeline-name");
        Assert.Contains(result.Issues, issue => issue.Code == "pipeline-version");
        Assert.Contains(result.Issues, issue => issue.Code == "pipeline-tags");
        Assert.Contains(result.Issues, issue => issue.Code == "config-key-empty");
        Assert.Contains(result.Issues, issue => issue.Code == "config-invalid-value");

        // Bounds on pipeline Name/Version/Description, node Id/Type, and additional secret prefixes.
        TelemetryPipeline bounded = new(
            "bounded",
            new string('n', 257),
            new string('v', 65),
            "bad\0desc",
            [
                new PipelineNode(new string('i', 129), PipelineNodeKind.Source, "http-collector"),
                new PipelineNode(
                    "t",
                    PipelineNodeKind.Normalise,
                    new string('t', 129),
                    new Dictionary<string, string>
                    {
                        ["endpoint"] = "SharedAccessSignature sr=example",
                        ["mirror"] = "glpat-synthetic12345"
                    }),
                new PipelineNode("o", PipelineNodeKind.Output, "http")
            ],
            [new PipelineEdge("t", "o")]);
        PipelineValidationResult boundedResult = PipelineValidator.Validate(bounded);
        Assert.False(boundedResult.IsValid);
        Assert.Contains(boundedResult.Issues, issue => issue.Code == "pipeline-name");
        Assert.Contains(boundedResult.Issues, issue => issue.Code == "pipeline-version");
        Assert.Contains(boundedResult.Issues, issue => issue.Code == "pipeline-description");
        Assert.Contains(boundedResult.Issues, issue => issue.Code == "node-id");
        Assert.Contains(boundedResult.Issues, issue => issue.Code == "node-type");
        Assert.Equal(2, boundedResult.Issues.Count(issue => issue.Code == "secret-in-config"));
    }

    [Fact]
    public void CollectorSettings_RejectsColonAndWhitespaceInHmacKeyIdStreamAndDcrId()
    {
        Bower.Collector.CollectorSettings baseSettings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = "queue.db",
            PolicyDirectory = "policies",
            CollectorId = "test-collector"
        };
        baseSettings.Validate();

        Assert.Throws<InvalidOperationException>(() => (baseSettings with { PrivacyHmacKeyId = "k1:bad" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with { PrivacyHmacKeyId = "k1 bad" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with { PrivacyHmacKeyId = new string('k', 129) }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with { StreamName = "Custom-Bower Security" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseSettings with { DcrImmutableId = "dcr-abc 123" }).Validate());
    }

    [Fact]
    public void PackArchive_SigmaRuleLoader_AndDetectionEngine_HardenCorruptArchivesDuplicatesBomAndNulls()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();

        // Corrupt non-ZIP file throws PackVerificationException cleanly.
        string corruptPath = Path.Combine(directory.Path, "corrupt.bowerpack");
        File.WriteAllText(corruptPath, "not-a-zip-archive");
        Assert.Throws<PackVerificationException>(() => PackArchive.Load(corruptPath, [publicPem]));

        // ZIP archive entry with trailing newline is rejected (\z anchor, not $).
        string newlineEntryZip = Path.Combine(directory.Path, "newline-entry.bowerpack");
        using (System.IO.Compression.ZipArchive zip = System.IO.Compression.ZipFile.Open(newlineEntryZip, System.IO.Compression.ZipArchiveMode.Create))
        {
            using StreamWriter w = new(zip.CreateEntry("content/policies/p.yaml\n").Open());
            w.Write("x");
        }
        Assert.Throws<PackVerificationException>(() => PackArchive.Load(newlineEntryZip, [publicPem]));

        // Duplicate normalized file path in pack.yaml fails fast on Build.
        string dupSource = Path.Combine(directory.Path, "dup-pack");
        Directory.CreateDirectory(Path.Combine(dupSource, "policies"));
        File.WriteAllText(Path.Combine(dupSource, "pack.yaml"), """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: dup-pack
              version: 1.0.0
              name: Dup Pack
              owner: Security
            policies:
              - policies/p.yaml
              - ./policies/p.yaml
            """);
        File.WriteAllText(Path.Combine(dupSource, "policies", "p.yaml"), """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-DUP-1
              name: Dup policy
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
        Assert.Throws<InvalidDataException>(() => PackArchive.Build(dupSource, privatePem, directory.Path));

        // SigmaRuleLoader accepts UTF-8 BOM and DetectionEngine handles null/BOM/incomplete envelopes safely.
        string sigmaYaml = """
            id: bwr-sigma-bom-1
            title: BOM test rule
            level: high
            detection:
              selection:
                EventType: authentication_failure
              condition: selection
            """;
        DetectionRule rule = SigmaRuleLoader.LoadYaml("\uFEFF" + sigmaYaml);
        Assert.Equal("bwr-sigma-bom-1", rule.Id);

        Assert.Throws<ArgumentException>(() => new DetectionEngine([null!]));
        DetectionEngine engine = new([rule]);
        Assert.Throws<ArgumentNullException>(() => engine.EvaluateJson(null!));
        Assert.Throws<JsonException>(() => engine.EvaluateJson("{}"));
        Assert.Throws<InvalidDataException>(() =>
            engine.Evaluate(TestEvents.AuthenticationFailure(TestEvents.Now) with { Application = null! }));
        string eventJson = JsonSerializer.Serialize(TestEvents.AuthenticationFailure(TestEvents.Now), Bower.Contracts.BowerJson.Envelope);
        Assert.Single(engine.EvaluateJson("\uFEFF" + eventJson).Alerts);
    }

    [Fact]
    public void CustomLogParser_RejectsDuplicateJsonKeysAndUnpairedSurrogates()
    {
        const string duplicateJson = """{"severity":"INFO","severity":"ERROR","action":"login"}""";
        Assert.Throws<InvalidDataException>(() => CustomLogParser.Generate(duplicateJson));

        CustomLogParserConfiguration jsonConfig = new(
            "1.0",
            CustomLogFormat.Json,
            [new CustomLogField("severity", CustomLogValueType.Text, null, null, false)]);
        CustomLogPreviewResult duplicatePreview = CustomLogParser.Preview(jsonConfig, duplicateJson);
        Assert.False(duplicatePreview.IsValid);

        string surrogateJson = "{\"severity\":\"INFO\",\"note\":\"\uD800\"}";
        Assert.Throws<InvalidDataException>(() => CustomLogParser.Generate(surrogateJson));
        CustomLogPreviewResult surrogatePreview = CustomLogParser.Preview(jsonConfig, surrogateJson);
        Assert.False(surrogatePreview.IsValid);
    }

    [Fact]
    public void PackArchive_RejectsDuplicateParserKeysDuplicateSignatureKeysAndLeavesNoTempFiles()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();

        // Duplicate keys in a pack parser file fail validation during Build.
        string dupParserSource = Path.Combine(directory.Path, "dup-parser-pack");
        Directory.CreateDirectory(Path.Combine(dupParserSource, "policies"));
        Directory.CreateDirectory(Path.Combine(dupParserSource, "parsers"));
        File.WriteAllText(Path.Combine(dupParserSource, "pack.yaml"), """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: dup-parser-pack
              version: 1.0.0
              name: Dup Parser Pack
              owner: Security
            policies:
              - policies/p.yaml
            parsers:
              - parsers/p.json
            """);
        File.WriteAllText(Path.Combine(dupParserSource, "policies", "p.yaml"), """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-PARS-1
              name: Parser policy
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
        File.WriteAllText(
            Path.Combine(dupParserSource, "parsers", "p.json"),
            """{"version":"1.0","version":"1.0","format":"Json","fields":[{"sourceName":"id","type":"Text","sensitive":false}]}""");
        Assert.Throws<InvalidDataException>(() => PackArchive.Build(dupParserSource, privatePem, directory.Path));

        // Valid build moves atomically and leaves no leftover .tmp files in outputDirectory.
        File.WriteAllText(
            Path.Combine(dupParserSource, "parsers", "p.json"),
            """{"version":"1.0","format":"Json","fields":[{"sourceName":"id","type":"Text","sensitive":false}]}""");
        string outDir = Path.Combine(directory.Path, "out");
        string built = PackArchive.Build(dupParserSource, privatePem, outDir);
        Assert.True(File.Exists(built));
        Assert.Empty(Directory.EnumerateFiles(outDir, "*.tmp"));

        // Duplicate keys in manifest.sig are rejected on Load.
        string tampered = Path.Combine(directory.Path, "dup-sig.bowerpack");
        using (System.IO.Compression.ZipArchive sourceZip = System.IO.Compression.ZipFile.OpenRead(built))
        using (System.IO.Compression.ZipArchive targetZip = System.IO.Compression.ZipFile.Open(tampered, System.IO.Compression.ZipArchiveMode.Create))
        {
            foreach (System.IO.Compression.ZipArchiveEntry entry in sourceZip.Entries)
            {
                System.IO.Compression.ZipArchiveEntry copy = targetZip.CreateEntry(entry.FullName);
                using Stream target = copy.Open();
                if (entry.FullName == PackArchive.SignatureEntry)
                {
                    using StreamReader reader = new(entry.Open());
                    string sigJson = reader.ReadToEnd();
                    string duplicatedSig = sigJson.Insert(1, "\"algorithm\":\"ECDSA-P256-SHA256\",");
                    byte[] bytes = Encoding.UTF8.GetBytes(duplicatedSig);
                    target.Write(bytes);
                }
                else
                {
                    using Stream source = entry.Open();
                    source.CopyTo(target);
                }
            }
        }

        Assert.Throws<PackVerificationException>(() => PackArchive.Load(tampered, [publicPem]));
    }

    [Fact]
    public void DetectionEngine_SigmaRuleLoader_PackDetectionRedactor_PackTester_AndPackRuntime_HardenDuplicatesSurrogatesAndMetadata()
    {
        // SigmaRuleLoader rejects control characters, NUL description, and over-length metadata.
        string[] badSigmaRules =
        [
            "id: \"bad\\nid\"\ntitle: OK\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            "id: ok-1\ntitle: \"bad\\rtitle\"\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            "id: ok-2\ntitle: OK\nversion: \"1.0\\t0\"\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            "id: ok-3\ntitle: OK\nlevel: \"high\\n\"\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            "id: ok-4\ntitle: OK\nstatus: \"stable\\r\"\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            "id: ok-5\ntitle: OK\ndescription: \"bad\\0desc\"\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            $"id: {new string('a', 129)}\ntitle: OK\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            $"id: ok-6\ntitle: {new string('t', 257)}\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n",
            $"id: ok-7\ntitle: OK\nversion: {new string('1', 65)}\ndetection:\n  selection:\n    EventType: authentication_failure\n  condition: selection\n"
        ];
        foreach (string badRule in badSigmaRules)
        {
            Assert.Throws<InvalidDataException>(() => SigmaRuleLoader.LoadYaml(badRule));
        }

        // DetectionEngine.EvaluateJson rejects duplicate JSON properties and unpaired UTF-16 surrogates.
        DetectionRule rule = SigmaRuleLoader.LoadYaml("""
            id: bwr-dup-check-1
            title: Duplicate Check
            level: high
            detection:
              selection:
                EventType: authentication_failure
              condition: selection
            """);
        DetectionEngine engine = new([rule]);
        string validEventJson = JsonSerializer.Serialize(TestEvents.AuthenticationFailure(TestEvents.Now), Bower.Contracts.BowerJson.Envelope);
        string dupEventJson = validEventJson.Insert(1, "\"eventType\":\"unrelated\",");
        Assert.Throws<JsonException>(() => engine.EvaluateJson(dupEventJson));
        Assert.Throws<InvalidDataException>(() => engine.EvaluateJson("{\"eventType\":\"\uD800\"}"));

        // RedactedEventIdentity and PackDetectionRedactor fail closed (never throw unhandled ArgumentException)
        // when given unpaired UTF-16 surrogates.
        Assert.Equal(
            Bower.Abstractions.RedactedEventIdentity.Comparison.Changed,
            Bower.Abstractions.RedactedEventIdentity.Compare(validEventJson, "{\"eventId\":\"\uD800\"}"));
        Assert.Equal(
            Bower.Abstractions.RedactedEventIdentity.Comparison.InvalidOriginal,
            Bower.Abstractions.RedactedEventIdentity.Compare("{\"eventType\":\"\uD800\"}", "{\"eventType\":\"\uD800\"}"));

        PackDetectionRedactor corruptingRedactor = new(
            new FixedOutputRedactor("{\"eventId\":\"\uD800\"}"),
            new Bower.PolicyEngine.DeterministicPolicyEvaluator([]),
            []);
        Bower.Abstractions.RedactionResult corruptResult = corruptingRedactor.Redact(validEventJson);
        Assert.False(corruptResult.Succeeded);
        Assert.Equal(Bower.Abstractions.RedactedEventIdentity.RetryReason, corruptResult.FailureCode);

        // When both input and output carry unpaired surrogates (malformed original), PackDetectionRedactor preserves passthrough without throwing.
        string malformedSurrogateInput = "{\"eventType\":\"\uD800\"}";
        PackDetectionRedactor passthroughRedactor = new(
            new FixedOutputRedactor(malformedSurrogateInput),
            new Bower.PolicyEngine.DeterministicPolicyEvaluator([]),
            []);
        Bower.Abstractions.RedactionResult passthroughResult = passthroughRedactor.Redact(malformedSurrogateInput);
        Assert.True(passthroughResult.Succeeded);

        // PackTester wraps unpaired UTF-16 surrogates in sample lines into InvalidDataException.
        PackManifest manifest = new(
            "bower.security/v1",
            PackManifest.CurrentKind,
            "surrogate-pack",
            "1.0.0",
            "Surrogate Pack",
            null,
            "Security",
            DateTimeOffset.UtcNow,
            [],
            [],
            "sha256:0000000000000000000000000000000000000000000000000000000000000000");
        LoadedPack surrogatePack = new(manifest, "test-key", [], null, [], [], ["{\"name\":\"\uD800\",\"event\":{}}"], null);
        Assert.Throws<InvalidDataException>(() => PackTester.Run(surrogatePack, PrivacyPolicy.CreateDefault()));

        // PackRuntime.Parse converts unpaired UTF-16 surrogates in raw JSON into InvalidDataException("pack-record-invalid").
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
        InvalidDataException runtimeError = Assert.Throws<InvalidDataException>(() =>
            PackRuntime.Parse(runtimeParser, "{\"id\":\"\uD800\",\"ts\":\"2026-12-27T00:00:00Z\",\"kind\":\"login\"}", TestEvents.Now));
        Assert.Equal("pack-record-invalid", runtimeError.Message);

        // JSON unicode-escaped lone surrogate in a mapped field also converts cleanly to InvalidDataException("pack-field-invalid").
        InvalidDataException escapedSurrogateError = Assert.Throws<InvalidDataException>(() =>
            PackRuntime.Parse(runtimeParser, """{"id":"\uD800","ts":"2026-12-27T00:00:00Z","kind":"login"}""", TestEvents.Now));
        Assert.Equal("pack-field-invalid", escapedSurrogateError.Message);
    }

    [Fact]
    public void PackArchive_SigmaRuleLoader_AndPipeline_EnforceStrictUtf8DuplicateKeysAndSurrogates()
    {
        using TemporaryDirectory temp = new();

        // SigmaRuleLoader.LoadFile rejects invalid UTF-8 bytes and LoadYaml rejects lone UTF-16 surrogates.
        string badUtf8Rule = Path.Combine(temp.Path, "corrupt.yml");
        File.WriteAllBytes(badUtf8Rule, [0xFF, 0xFE, 0xFD]);
        InvalidDataException utf8RuleError = Assert.Throws<InvalidDataException>(() => SigmaRuleLoader.LoadFile(badUtf8Rule));
        Assert.Contains("UTF-8", utf8RuleError.Message, StringComparison.OrdinalIgnoreCase);

        Assert.Throws<InvalidDataException>(() => SigmaRuleLoader.LoadYaml(
            "title: Bad\nid: bad-\uD800\ndetection:\n  selection:\n    EventType: auth\n  condition: selection\n"));

        // PackArchive.Build rejects non-UTF-8 content files and case-insensitive duplicate keys in parser JSON.
        (string privateKey, string publicKey, _) = DetachedSigner.GenerateKeyPair();
        string badUtf8PackDir = Path.Combine(temp.Path, "bad-utf8-pack");
        Directory.CreateDirectory(Path.Combine(badUtf8PackDir, "policies"));
        File.WriteAllText(Path.Combine(badUtf8PackDir, "pack.yaml"), """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: bad-utf8-pack
              version: 1.0.0
              name: Bad UTF-8 Pack
              owner: Security
            policies:
              - policies/bad.yaml
            """);
        File.WriteAllBytes(Path.Combine(badUtf8PackDir, "policies", "bad.yaml"), [0xFF, 0xFE, 0xFD]);
        InvalidDataException packUtf8Error = Assert.Throws<InvalidDataException>(() =>
            PackArchive.Build(badUtf8PackDir, privateKey, temp.Path));
        Assert.Contains("UTF-8", packUtf8Error.Message, StringComparison.OrdinalIgnoreCase);

        string dupParserPackDir = Path.Combine(temp.Path, "dup-parser-pack");
        Directory.CreateDirectory(Path.Combine(dupParserPackDir, "policies"));
        Directory.CreateDirectory(Path.Combine(dupParserPackDir, "parsers"));
        File.WriteAllText(Path.Combine(dupParserPackDir, "pack.yaml"), """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: dup-parser-pack
              version: 1.0.0
              name: Duplicate Parser Key Pack
              owner: Security
            policies:
              - policies/base.yaml
            parsers:
              - parsers/dup.json
            """);
        File.WriteAllText(Path.Combine(dupParserPackDir, "policies", "base.yaml"), """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-DUP-PARSER
              name: Duplicate parser test
              version: 1.0.0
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
            decision:
              action: accept
              minimumValueScore: 50
            """);
        File.WriteAllText(Path.Combine(dupParserPackDir, "parsers", "dup.json"), """
            {"version":"1.0","Version":"1.0","format":"Json","fields":[]}
            """);
        InvalidDataException dupParserError = Assert.Throws<InvalidDataException>(() =>
            PackArchive.Build(dupParserPackDir, privateKey, temp.Path));
        Assert.Contains("duplicate JSON properties", dupParserError.Message, StringComparison.OrdinalIgnoreCase);

        // PackArchive.Load reports invalid JSON (never "not a valid ZIP file") for duplicate-key manifest.json.
        string dupManifestZip = Path.Combine(temp.Path, "dup-manifest.bowerpack");
        using (ZipArchive zip = ZipFile.Open(dupManifestZip, ZipArchiveMode.Create))
        {
            using (StreamWriter w = new(zip.CreateEntry(PackArchive.ManifestEntry).Open()))
            {
                w.Write("""{"apiVersion":"bower.security/v1","ApiVersion":"bower.security/v1","kind":"BowerPack"}""");
            }

            using (StreamWriter w = new(zip.CreateEntry(PackArchive.SignatureEntry).Open()))
            {
                w.Write("""{"algorithm":"ECDSA-P256-SHA256","keyId":"k1","signature":"AA==","signedAt":"2026-12-27T00:00:00Z"}""");
            }
        }

        PackVerificationException dupManifestError = Assert.Throws<PackVerificationException>(() =>
            PackArchive.Load(dupManifestZip, [publicKey]));
        Assert.Contains("not valid JSON", dupManifestError.Message, StringComparison.OrdinalIgnoreCase);

        // PipelineDocument.ParseYaml and PipelineValidator.Validate fail closed on unpaired UTF-16 surrogates.
        Assert.Throws<InvalidDataException>(() => PipelineDocument.ParseYaml("id: bad-\uD800\nname: Test\nversion: 1.0.0\n"));

        TelemetryPipeline badPipeline = new(
            "pipe-\uD800",
            "Name \uDC00",
            "1.0.0-\uD800",
            "Desc \uD800",
            [
                new PipelineNode("src-\uD800", PipelineNodeKind.Source, "http-collector"),
                new PipelineNode("src-cfg", PipelineNodeKind.Source, "http-collector", new Dictionary<string, string> { ["k\uD800"] = "v", ["ok"] = "v\uD800" }),
                new PipelineNode("out", PipelineNodeKind.Output, "azure-logs-ingestion")
            ],
            [new PipelineEdge("src-cfg", "out")],
            ["tag-\uD800"]);
        PipelineValidationResult validation = PipelineValidator.Validate(badPipeline);
        Assert.False(validation.IsValid);
        Assert.Contains(validation.Issues, i => i.Code == "pipeline-id");
        Assert.Contains(validation.Issues, i => i.Code == "pipeline-name");
        Assert.Contains(validation.Issues, i => i.Code == "pipeline-version");
        Assert.Contains(validation.Issues, i => i.Code == "pipeline-description");
        Assert.Contains(validation.Issues, i => i.Code == "pipeline-tags");
        Assert.Contains(validation.Issues, i => i.Code == "node-id");
        Assert.Contains(validation.Issues, i => i.Code == "config-key-empty");
        Assert.Contains(validation.Issues, i => i.Code == "config-invalid-value");

        TelemetryPipeline badNodeType = new(
            "pipe-ok",
            "Name",
            "1.0.0",
            "Desc",
            [
                new PipelineNode("src", PipelineNodeKind.Source, "http-\uD800"),
                new PipelineNode("out", PipelineNodeKind.Output, "azure-logs-ingestion")
            ],
            [new PipelineEdge("src", "out")]);
        PipelineValidationResult nodeTypeValidation = PipelineValidator.Validate(badNodeType);
        Assert.False(nodeTypeValidation.IsValid);
        Assert.Contains(nodeTypeValidation.Issues, i => i.Code == "node-type");
    }

    [Fact]
    public void YamlLoaders_RejectDuplicateKeysAndEscapedSurrogatesAndRespectPolicyBomLimit()
    {
        // PolicyLoader rejects YAML double-quoted lone surrogate escapes.
        const string escapedSurrogatePolicy = """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-SURROGATE
              name: "Escaped \uD800 policy"
              version: 1.0.0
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
            decision:
              action: accept
              minimumValueScore: 50
            """;
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadYaml(escapedSurrogatePolicy, "surrogate.yaml"));

        // PolicyLoader.LoadFile allows an exact 1 MiB YAML policy with a 3-byte UTF-8 BOM,
        // and still rejects 1 MiB + 1 byte with or without BOM.
        const string validPolicy = """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-BOM-EXACT
              name: BOM exact policy
              version: 1.0.0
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
            decision:
              action: accept
              minimumValueScore: 50
            """;
        using TemporaryDirectory temp = new();
        const int maxPolicyBytes = 1_048_576;
        int validPolicyBytes = Encoding.UTF8.GetByteCount(validPolicy);
        byte[] exactPolicyPayload = Encoding.UTF8.GetBytes(validPolicy + "\n#" + new string('a', maxPolicyBytes - validPolicyBytes - 2));
        Assert.Equal(maxPolicyBytes, exactPolicyPayload.Length);

        string exactBomPath = Path.Combine(temp.Path, "exact-bom.yaml");
        File.WriteAllBytes(exactBomPath, [0xEF, 0xBB, 0xBF, .. exactPolicyPayload]);
        LoadedPolicy loadedExact = PolicyLoader.LoadFile(exactBomPath);
        Assert.Equal("BWR-POL-BOM-EXACT", loadedExact.Policy.Metadata.Id);

        string overBomPath = Path.Combine(temp.Path, "over-bom.yaml");
        File.WriteAllBytes(overBomPath, [0xEF, 0xBB, 0xBF, .. exactPolicyPayload, (byte)'a']);
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadFile(overBomPath));

        string overPlainPath = Path.Combine(temp.Path, "over-plain.yaml");
        File.WriteAllBytes(overPlainPath, [.. exactPolicyPayload, (byte)'a']);
        Assert.Throws<InvalidDataException>(() => PolicyLoader.LoadFile(overPlainPath));

        // PackArchive.Build rejects duplicate keys and escaped surrogates in pack.yaml.
        (string privateKey, _, _) = DetachedSigner.GenerateKeyPair();

        string dupPackDir = Path.Combine(temp.Path, "dup-pack");
        Directory.CreateDirectory(dupPackDir);
        File.WriteAllText(Path.Combine(dupPackDir, "pack.yaml"), """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: dup-pack
              id: other-pack
              version: 1.0.0
              name: Dup Pack
              owner: security
            """);
        Assert.Throws<InvalidDataException>(() => PackArchive.Build(dupPackDir, privateKey, temp.Path));

        // SigmaRuleLoader rejects duplicate keys and YAML escaped lone surrogates.
        const string duplicateSigma = """
            id: sigma-dup-1
            id: sigma-dup-2
            title: Duplicate Key Rule
            detection:
              selection:
                category: auth
              condition: selection
            """;
        Assert.Throws<InvalidDataException>(() => SigmaRuleLoader.LoadYaml(duplicateSigma, "dup-sigma.yaml"));

        const string escapedSurrogateSigma = """
            id: sigma-surrogate-1
            title: "Bad \uD800 Title"
            detection:
              selection:
                category: auth
              condition: selection
            """;
        Assert.Throws<InvalidDataException>(() => SigmaRuleLoader.LoadYaml(escapedSurrogateSigma, "surrogate-sigma.yaml"));

        // PipelineDocument.ParseYaml rejects duplicate keys and YAML escaped lone surrogates.
        const string duplicatePipeline = """
            id: pipe-1
            id: pipe-2
            name: Pipeline
            version: 1.0.0
            nodes: []
            edges: []
            """;
        Assert.Throws<YamlDotNet.Core.YamlException>(() => PipelineDocument.ParseYaml(duplicatePipeline));

        const string escapedSurrogatePipeline = """
            id: pipe-1
            name: "Pipe \uD800"
            version: 1.0.0
            nodes: []
            edges: []
            """;
        Assert.ThrowsAny<YamlDotNet.Core.YamlException>(() => PipelineDocument.ParseYaml(escapedSurrogatePipeline));
    }

    [Fact]
    public void CustomLogParserAndMultiline_EnforcePostBomSampleLimitAndRejectUnpairedSurrogates()
    {
        const string highSurrogate = "\uD800";
        const string lowSurrogate = "\uDC00";

        // Exact post-BOM MaximumSampleBytes (256 KiB) JSON Lines sample succeeds; 1 byte over fails closed.
        const string recordPrefix = "{\"severity\":\"INFO\",";
        const string recordSuffix = "\"action\":\"login\"}";
        int baseRecordBytes = Encoding.UTF8.GetByteCount(recordPrefix) + Encoding.UTF8.GetByteCount(recordSuffix);
        const int fullLineBytes = 30_000;
        string fullLine = recordPrefix + new string(' ', fullLineBytes - baseRecordBytes) + recordSuffix;
        string[] prefixLines = Enumerable.Repeat(fullLine, 8).ToArray();
        int prefixBytes = Encoding.UTF8.GetByteCount(string.Join("\n", prefixLines) + "\n");
        int lastLineBudget = CustomLogParser.MaximumSampleBytes - prefixBytes;
        string lastLine = recordPrefix + new string(' ', lastLineBudget - baseRecordBytes) + recordSuffix;
        string exactSample = string.Join("\n", [.. prefixLines, lastLine]);
        Assert.Equal(CustomLogParser.MaximumSampleBytes, Encoding.UTF8.GetByteCount(exactSample));

        CustomLogGenerationResult exactBom = CustomLogParser.Generate("\uFEFF" + exactSample);
        Assert.Equal(CustomLogFormat.Json, exactBom.Format);
        Assert.True(exactBom.Preview.IsValid);

        Assert.Throws<InvalidDataException>(() => CustomLogParser.Generate("\uFEFF" + exactSample + " "));
        Assert.False(CustomLogParser.Preview(exactBom.Configuration, "\uFEFF" + exactSample + " ").IsValid);

        // Unpaired UTF-16 surrogates fail closed across non-JSON formats as well as JSON.
        Assert.Throws<InvalidDataException>(() => CustomLogParser.Generate($"severity,action\nINFO,login{highSurrogate}"));
        Assert.Throws<InvalidDataException>(() => CustomLogParser.Generate($"severity=INFO action=login{lowSurrogate}"));

        // Configuration validation rejects unpaired surrogates in OCSF/ASIM, runtime metadata/match, regex pattern, and multiline rules.
        CustomLogParserConfiguration badRuntimeAndFields = new(
            "1.0",
            CustomLogFormat.Json,
            [
                new CustomLogField("id", CustomLogValueType.Text, $"ocsf.{highSurrogate}", $"Asim{lowSurrogate}", false),
                new CustomLogField("ts", CustomLogValueType.DateTime, null, null, false),
                new CustomLogField("kind", CustomLogValueType.Text, null, null, false)
            ],
            Runtime: new CustomLogRuntimeMapping(
                $"app-{highSurrogate}",
                "prod",
                "authentication",
                "authentication_failure",
                "login",
                "failure",
                new Dictionary<string, string> { ["kind"] = $"login-{lowSurrogate}" },
                new Dictionary<string, string> { ["eventId"] = "id", ["timeGenerated"] = "ts" }),
            Multiline: new CustomLogMultilineRule(MultilineMode.Start, $"^START{highSurrogate}", JoinSeparator: lowSurrogate));

        IReadOnlyList<string> issues = CustomLogParser.ValidateConfiguration(badRuntimeAndFields);
        Assert.Contains(issues, issue => issue.Contains("OCSF", StringComparison.Ordinal));
        Assert.Contains(issues, issue => issue.Contains("ASIM", StringComparison.Ordinal));
        Assert.Contains(issues, issue => issue.Contains("runtime semantic mapping", StringComparison.Ordinal));
        Assert.Contains(issues, issue => issue.Contains("Multiline pattern", StringComparison.Ordinal));
        Assert.Contains(issues, issue => issue.Contains("joinSeparator", StringComparison.Ordinal));

        // NUL byte in runtime.Match value is also rejected.
        CustomLogParserConfiguration nulMatchConfig = new(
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
                new Dictionary<string, string> { ["kind"] = "login\0bad" },
                new Dictionary<string, string> { ["eventId"] = "id", ["timeGenerated"] = "ts" }));
        Assert.Contains(
            CustomLogParser.ValidateConfiguration(nulMatchConfig),
            issue => issue.Contains("runtime semantic mapping", StringComparison.Ordinal));

        // Regex pattern with unpaired surrogate fails validation cleanly.
        CustomLogParserConfiguration badRegex = new(
            "1.0",
            CustomLogFormat.Regex,
            [new CustomLogField("severity", CustomLogValueType.Text, null, null, false)],
            Pattern: $"^(?<severity>INFO){highSurrogate}$");
        Assert.Contains(
            CustomLogParser.ValidateConfiguration(badRegex),
            issue => issue.Contains("Regex pattern", StringComparison.Ordinal));
    }

    [Fact]
    public void YamlAliasGuard_ClearsStaleScalarAnchorWhenRedefinedAsSequence()
    {
        // Anchor &k is first bound to a scalar, then rebound to a sequence and referenced via *k.
        string validAliasSequenceYaml = """
            id: &k p1
            name: P1
            version: 1.0.0
            tags: &k
              - alpha
            nodes:
              - id: src
                kind: Source
                type: http-collector
            edges: []
            """;

        TelemetryPipeline pipeline = PipelineDocument.ParseYaml(validAliasSequenceYaml);
        Assert.Equal("p1", pipeline.Id);
        Assert.NotNull(pipeline.Tags);
        Assert.Contains("alpha", pipeline.Tags);

        // An actual duplicate key (direct or via scalar alias) still fails closed.
        string duplicateKeyYaml = """
            id: p1
            id: p2
            name: P1
            version: 1.0.0
            nodes: []
            edges: []
            """;
        Assert.Throws<YamlDotNet.Core.YamlException>(() => PipelineDocument.ParseYaml(duplicateKeyYaml));

        string duplicateAliasKeyYaml = """
            id: p1
            name: P1
            version: 1.0.0
            nodes:
              - id: src
                kind: Source
                type: http-collector
                config:
                  &key alpha: one
                  *key: two
            edges: []
            """;
        Assert.Throws<YamlDotNet.Core.YamlException>(() => PipelineDocument.ParseYaml(duplicateAliasKeyYaml));
    }

    private sealed class FixedOutputRedactor(string output) : Bower.Abstractions.IEventRedactor
    {
        public Bower.Abstractions.RedactionResult Redact(string json) =>
            new(true, output, [], [], null);
    }
}
