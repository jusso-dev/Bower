using Bower.Pipeline;

namespace Bower.UnitTests;

public sealed class PipelineValidatorTests
{
    [Fact]
    public void Template_SentinelApp_IsValid()
    {
        TelemetryPipeline pipeline = PipelineValidator.CreateTemplate("sentinel-app");
        PipelineValidationResult result = PipelineValidator.Validate(pipeline);

        Assert.True(result.IsValid, string.Join("; ", result.Issues.Select(issue => issue.Message)));
        Assert.Equal(4, result.TopologicalOrder.Count);
        Assert.Equal("source", result.TopologicalOrder[0]);
    }

    [Fact]
    public void Validate_RejectsCycleAndSecrets()
    {
        TelemetryPipeline pipeline = new(
            "bad",
            "Bad",
            "1.0.0",
            "cycle",
            [
                new PipelineNode("a", PipelineNodeKind.Source, "http-collector"),
                new PipelineNode(
                    "b",
                    PipelineNodeKind.Output,
                    "http",
                    new Dictionary<string, string> { ["apiKey"] = "super-secret" })
            ],
            [
                new PipelineEdge("a", "b"),
                new PipelineEdge("b", "a")
            ]);

        PipelineValidationResult result = PipelineValidator.Validate(pipeline);

        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, issue => issue.Code == "cycle");
        Assert.Contains(result.Issues, issue => issue.Code == "secret-in-config");
    }

    [Fact]
    public void Yaml_RoundTripsTemplate()
    {
        TelemetryPipeline original = PipelineValidator.CreateTemplate("aws-security");
        string yaml = PipelineDocument.ToYaml(original);
        TelemetryPipeline parsed = PipelineDocument.ParseYaml(yaml);

        Assert.Equal(original.Id, parsed.Id);
        Assert.Equal(original.Nodes.Count, parsed.Nodes.Count);
        Assert.Equal(original.Edges.Count, parsed.Edges.Count);
        Assert.True(PipelineValidator.Validate(parsed).IsValid);
    }

    [Fact]
    public void Validate_FlagsNodesWithNoEdgesAndExplainsUnknownOutputTypes()
    {
        TelemetryPipeline pipeline = new(
            "orphan",
            "Orphan",
            "1.0.0",
            string.Empty,
            [
                new PipelineNode("s", PipelineNodeKind.Source, "http-collector"),
                new PipelineNode("lonely", PipelineNodeKind.Enrich, "geo"),
                new PipelineNode("o", PipelineNodeKind.Output, "azure-monitor")
            ],
            [new PipelineEdge("s", "o")]);

        PipelineValidationResult result = PipelineValidator.Validate(pipeline);

        Assert.False(result.IsValid);
        PipelineValidationIssue disconnected = Assert.Single(result.Issues, issue => issue.Code == "node-disconnected");
        Assert.Equal("lonely", disconnected.NodeId);
        Assert.Equal("Node 'lonely' has no edges; connect it to the pipeline or remove it.", disconnected.Message);
        PipelineValidationIssue output = Assert.Single(result.Issues, issue => issue.Code == "output-type");
        Assert.Equal(
            "Unknown output type 'azure-monitor'. Supported: azure-logs-ingestion, ama-spool, ama-syslog, http, relay, s3.",
            output.Message);
        Assert.True(PipelineValidator.Validate(PipelineValidator.CreateTemplate("aws-security")).IsValid);
    }

    [Fact]
    public void Estimate_RefusesCyclesAndMeasuresLongestPathInAnyEdgeOrder()
    {
        TelemetryPipeline cycle = new(
            "c",
            "C",
            "1",
            string.Empty,
            [
                new PipelineNode("a", PipelineNodeKind.Source, "http-collector"),
                new PipelineNode("b", PipelineNodeKind.Output, "http")
            ],
            [new PipelineEdge("a", "b"), new PipelineEdge("b", "a")]);
        InvalidOperationException exception = Assert.Throws<InvalidOperationException>(() => PipelineValidator.Estimate(cycle));
        Assert.Equal("Pipeline graph contains a cycle; no estimate.", exception.Message);
        Assert.Null(PipelineValidator.TryEstimate(cycle));

        TelemetryPipeline duplicate = cycle with { Edges = [], Nodes = [cycle.Nodes[0], cycle.Nodes[0]] };
        Assert.Throws<ArgumentException>(() => PipelineValidator.Estimate(duplicate));
        Assert.Null(PipelineValidator.TryEstimate(duplicate));

        // Edges listed back to front: a single pass would report depth 1.
        TelemetryPipeline chain = new(
            "chain",
            "Chain",
            "1",
            string.Empty,
            [
                new PipelineNode("a", PipelineNodeKind.Source, "http-collector"),
                new PipelineNode("b", PipelineNodeKind.Redact, "privacy"),
                new PipelineNode("c", PipelineNodeKind.Filter, "policy-engine"),
                new PipelineNode("d", PipelineNodeKind.Output, "http")
            ],
            [new PipelineEdge("c", "d"), new PipelineEdge("b", "c"), new PipelineEdge("a", "b"), new PipelineEdge("a", "zzz")]);
        Assert.Equal(new PipelinePerformanceEstimate(4, 4, 1, 1, 3), PipelineValidator.Estimate(chain));
    }

    private const string SupportedKinds = "Source, Filter, Redact, Normalise, Detect, Enrich, Output";

    /// <summary>
    /// <c>tests/fixtures/pipeline-vectors/node-kinds.txt</c>,
    /// port: one <c>kind text|parsed kind name or error</c> per line.
    /// </summary>
    [Fact]
    public void NodeKindVectors_AcceptDeclaredNamesAndOrdinalsOnly()
    {
        string[] lines = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "pipeline-vectors", "node-kinds.txt"));
        Assert.NotEmpty(lines);
        foreach (string line in lines)
        {
            int separator = line.LastIndexOf('|');
            string text = line[..separator];
            string expected = line[(separator + 1)..];
            string yaml = ConnectedGraph(text);

            if (expected == "error")
            {
                InvalidDataException exception = Assert.Throws<InvalidDataException>(() => PipelineDocument.ParseYaml(yaml));
                Assert.Equal($"Node 'm' has unknown kind '{text}'. Supported: {SupportedKinds}.", exception.Message);
                continue;
            }

            PipelineNodeKind kind = PipelineDocument.ParseYaml(yaml).Nodes[1].Kind;
            Assert.True(Enum.IsDefined(kind), line);
            Assert.Equal(expected, kind.ToString());
        }
    }

    [Theory]
    [InlineData("999", 0)]
    [InlineData("999", 1)]
    [InlineData("999", 2)]
    [InlineData("-1", 0)]
    [InlineData("-1", 1)]
    [InlineData("-1", 2)]
    public void ParseYaml_RejectsUndefinedNumericKindInAnyGraphPosition(string kind, int position)
    {
        string[] kinds = ["Source", "Filter", "Output"];
        kinds[position] = kind;
        string yaml =
            $"id: p\nname: P\nversion: 1.0.0\ndescription: d\nnodes:\n" +
            $"- id: s\n  kind: {kinds[0]}\n  type: http-collector\n" +
            $"- id: m\n  kind: {kinds[1]}\n  type: policy-engine\n" +
            $"- id: o\n  kind: {kinds[2]}\n  type: http\n" +
            "edges:\n- from: s\n  to: m\n- from: m\n  to: o\n";

        InvalidDataException exception = Assert.Throws<InvalidDataException>(() => PipelineDocument.ParseYaml(yaml));
        string node = new[] { "s", "m", "o" }[position];
        Assert.Equal($"Node '{node}' has unknown kind '{kind}'. Supported: {SupportedKinds}.", exception.Message);
    }

    [Theory]
    [InlineData(999)]
    [InlineData(-1)]
    [InlineData(7)]
    public void Validate_RejectsUndefinedKindOnDirectlyConstructedModel(int value)
    {
        TelemetryPipeline pipeline = Connected((PipelineNodeKind)value, "policy-engine");

        PipelineValidationResult result = PipelineValidator.Validate(pipeline);

        Assert.False(result.IsValid);
        PipelineValidationIssue issue = Assert.Single(result.Issues);
        Assert.Equal("node-kind", issue.Code);
        Assert.Equal("m", issue.NodeId);
        Assert.Equal($"Node 'm' has undefined kind '{value}'. Supported: {SupportedKinds}.", issue.Message);
    }

    [Theory]
    [InlineData(PipelineNodeKind.Source, "http-collector")]
    [InlineData(PipelineNodeKind.Filter, "policy-engine")]
    [InlineData(PipelineNodeKind.Redact, "json-redactor")]
    [InlineData(PipelineNodeKind.Normalise, "ocsf")]
    [InlineData(PipelineNodeKind.Detect, "sigma")]
    [InlineData(PipelineNodeKind.Enrich, "geo")]
    [InlineData(PipelineNodeKind.Output, "http")]
    public void Validate_AcceptsEveryDeclaredKind(PipelineNodeKind kind, string type)
    {
        TelemetryPipeline pipeline = Connected(kind, type);

        PipelineValidationResult result = PipelineValidator.Validate(pipeline);
        Assert.True(result.IsValid, string.Join("; ", result.Issues.Select(issue => issue.Message)));
        Assert.Equal(kind, PipelineDocument.ParseYaml(PipelineDocument.ToYaml(pipeline)).Nodes[1].Kind);
    }

    [Fact]
    public void ParseYaml_RejectsYamlAliasBomb()
    {
        string bomb = """
            a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]
            b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
            c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
            d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
            e: [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
            """;

        Assert.Throws<YamlDotNet.Core.YamlException>(() => PipelineDocument.ParseYaml(bomb));
    }

    [Fact]
    public void Estimate_RejectsOversizedGraphsAndValidateRejectsBowerCredentialPrefixes()
    {
        PipelineNode[] tooManyNodes = Enumerable.Range(0, 65)
            .Select(index => new PipelineNode(
                $"n{index}",
                index == 0 ? PipelineNodeKind.Source : index == 64 ? PipelineNodeKind.Output : PipelineNodeKind.Filter,
                index == 0 ? "http-collector" : index == 64 ? "http" : "policy-engine"))
            .ToArray();
        TelemetryPipeline oversizedNodes = new("big-nodes", "Big nodes", "1.0.0", string.Empty, tooManyNodes, []);
        Assert.Throws<ArgumentException>(() => PipelineValidator.Estimate(oversizedNodes));
        Assert.Null(PipelineValidator.TryEstimate(oversizedNodes));

        PipelineNode[] twoNodes =
        [
            new PipelineNode("s", PipelineNodeKind.Source, "http-collector"),
            new PipelineNode("o", PipelineNodeKind.Output, "http")
        ];
        PipelineEdge[] tooManyEdges = Enumerable.Range(0, 257)
            .Select(_ => new PipelineEdge("s", "o"))
            .ToArray();
        TelemetryPipeline oversizedEdges = new("big-edges", "Big edges", "1.0.0", string.Empty, twoNodes, tooManyEdges);
        Assert.Throws<ArgumentException>(() => PipelineValidator.Estimate(oversizedEdges));
        Assert.Null(PipelineValidator.TryEstimate(oversizedEdges));

        foreach (string syntheticCredential in new[] { "bwe1.synthetic-enrolment-token", "bwc1.synthetic-collector-token" })
        {
            TelemetryPipeline withCredential = new(
                "cred-check",
                "Credential check",
                "1.0.0",
                string.Empty,
                [
                    new PipelineNode("s", PipelineNodeKind.Source, "http-collector", new Dictionary<string, string> { ["headerValue"] = syntheticCredential }),
                    new PipelineNode("o", PipelineNodeKind.Output, "http")
                ],
                [new PipelineEdge("s", "o")]);
            PipelineValidationResult result = PipelineValidator.Validate(withCredential);
            Assert.False(result.IsValid);
            Assert.Contains(result.Issues, issue => issue.Code == "secret-in-config" && issue.NodeId == "s");
        }
    }

    [Fact]
    public void Validate_DoesNotEmitRedundantTypeIssuesOrEchoControlCharactersAndLongKeysInMessages()
    {
        string oversizedSecretKey = "apiKey_" + new string('k', 200);
        TelemetryPipeline pipeline = new(
            "sanitize",
            "Sanitize",
            "1.0.0",
            string.Empty,
            [
                new PipelineNode("s", PipelineNodeKind.Source, "bad\r\ntype\uD800", new Dictionary<string, string>
                {
                    [oversizedSecretKey] = "v"
                }),
                new PipelineNode("o", PipelineNodeKind.Output, "   ")
            ],
            [
                new PipelineEdge("s", "o"),
                new PipelineEdge("missing\r\nfrom\uD800", "missing\tend")
            ]);

        PipelineValidationResult result = PipelineValidator.Validate(pipeline);

        Assert.False(result.IsValid);
        Assert.Equal(2, result.Issues.Count(issue => issue.Code == "node-type"));
        Assert.DoesNotContain(result.Issues, issue => issue.Code is "source-type" or "output-type");

        PipelineValidationIssue edgeIssue = Assert.Single(result.Issues, issue => issue.Code == "edge-unknown-node");
        Assert.DoesNotContain('\r', edgeIssue.Message);
        Assert.DoesNotContain('\n', edgeIssue.Message);
        Assert.DoesNotContain('\t', edgeIssue.Message);
        Assert.DoesNotContain((char)0xD800, edgeIssue.Message);

        PipelineValidationIssue secretIssue = Assert.Single(result.Issues, issue => issue.Code == "secret-in-config");
        Assert.Contains("...", secretIssue.Message, StringComparison.Ordinal);
        Assert.True(secretIssue.Message.Length < 220);
    }

    private static TelemetryPipeline Connected(PipelineNodeKind middle, string type) => new(
        "p",
        "P",
        "1.0.0",
        string.Empty,
        [
            new PipelineNode("s", PipelineNodeKind.Source, "http-collector"),
            new PipelineNode("m", middle, type),
            new PipelineNode("o", PipelineNodeKind.Output, "http")
        ],
        [new PipelineEdge("s", "m"), new PipelineEdge("m", "o")]);

    private static string ConnectedGraph(string middleKind) =>
        "id: p\nname: P\nversion: 1.0.0\ndescription: d\nnodes:\n" +
        "- id: s\n  kind: Source\n  type: http-collector\n" +
        $"- id: m\n  kind: '{middleKind}'\n  type: policy-engine\n" +
        "- id: o\n  kind: Output\n  type: http\n" +
        "edges:\n- from: s\n  to: m\n- from: m\n  to: o\n";
}
