using System.Text.Json;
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

        // Deeply nested JSON beyond MaxDepth=64 fails with JsonException cleanly.
        string deep = new string('[', 80) + new string(']', 80);
        LoadedPack deepPack = new(manifest, "test-key", [], null, [], [], [$$"""{"name":"deep","expect":"accept","event":{{deep}}}"""], null);
        Assert.ThrowsAny<JsonException>(() => PackTester.Run(deepPack, PrivacyPolicy.CreateDefault()));
    }
}
