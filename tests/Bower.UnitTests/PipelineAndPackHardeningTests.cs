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
}
