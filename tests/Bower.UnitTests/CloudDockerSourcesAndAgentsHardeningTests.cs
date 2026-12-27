using System.Text;
using Bower.Agent.Cloud;
using Bower.Agent.Docker;
using Bower.Source.Aws;
using Bower.Source.Docker;
using Bower.Source.Gcp;

namespace Bower.UnitTests;

public sealed class CloudDockerSourcesAndAgentsHardeningTests
{
    private static readonly string HighSurrogate = ((char)0xD800).ToString();
    private static readonly string LowSurrogate = ((char)0xDC00).ToString();

    [Fact]
    public void AwsSourceOptions_RejectsUnpairedSurrogates()
    {
        Assert.Throws<ArgumentException>(() => new AwsSourceOptions
        {
            SourceId = $"aws-{HighSurrogate}",
            Kind = AwsTelemetrySourceKind.CloudTrail
        }.Validate());

        Assert.Throws<ArgumentException>(() => new AwsSourceOptions
        {
            SourceId = "aws-ok",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            Environment = $"prod-{LowSurrogate}"
        }.Validate());

        Assert.Throws<ArgumentException>(() => new AwsSourceOptions
        {
            SourceId = "aws-ok",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            ApplicationName = $"app-{HighSurrogate}"
        }.Validate());

        Assert.Throws<ArgumentException>(() => new AwsSourceOptions
        {
            SourceId = "aws-ok",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            Region = $"ap-southeast-{LowSurrogate}"
        }.Validate());
    }

    [Fact]
    public void AwsQueueMessageParser_AcceptsExactLimitBomAndRejectsUnpairedSurrogatesInS3Reference()
    {
        AwsQueueMessageParser parser = new(new AwsQueueOptions
        {
            SourceId = "aws-sqs",
            MaximumMessageBytes = 1_024
        });

        string baseJson = """{"Event":"s3:TestEvent"}""";
        string padded = baseJson + new string(' ', 1_024 - Encoding.UTF8.GetByteCount(baseJson));
        AwsQueueMessage accepted = parser.Parse("\uFEFF" + padded, TestEvents.Now);
        Assert.Equal(AwsQueueMessageKind.Unsupported, accepted.Kind);

        Assert.Throws<AwsTelemetryPayloadTooLargeException>(() => parser.Parse("\uFEFF" + padded + " ", TestEvents.Now));

        string badBucket = """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"logs-\uD800"},"object":{"key":"ok.json"}}}]}""";
        Assert.Throws<AwsTelemetryMalformedRecordException>(() => parser.Parse(badBucket, TestEvents.Now));

        string badKey = """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"logs-bucket"},"object":{"key":"bad%20\uDC00.json"}}}]}""";
        Assert.Throws<AwsTelemetryMalformedRecordException>(() => parser.Parse(badKey, TestEvents.Now));
    }

    [Fact]
    public void FirehoseLogObjectReader_RejectsSurrogateSourceIdAndUnpairedSurrogateLine()
    {
        using MemoryStream empty = new();
        Assert.Throws<ArgumentException>(() => FirehoseLogObjectReader.Read(
            empty,
            new FirehoseLogObjectOptions { SourceId = $"firehose-{HighSurrogate}" }));

        string badEnvelope = $$"""{"schemaVersion":"1.0","eventId":"e-{{HighSurrogate}}","eventType":"authentication_failure"}""";
        Assert.Null(FirehoseLogObjectReader.TryExtractEnvelope(badEnvelope));
    }

    [Fact]
    public void GcpSecurityEventMapper_AcceptsExactLimitBomAndRejectsSurrogateOptions()
    {
        Assert.Throws<ArgumentException>(() => new GcpSourceOptions { SourceId = $"gcp-{HighSurrogate}" }.Validate());
        Assert.Throws<ArgumentException>(() => new GcpSourceOptions { SourceId = "gcp-1", Environment = $"prod-{LowSurrogate}" }.Validate());
        Assert.Throws<ArgumentException>(() => new GcpSourceOptions { SourceId = "gcp-1", ApplicationName = $"app-{HighSurrogate}" }.Validate());

        GcpSecurityEventMapper mapper = new(new GcpSourceOptions
        {
            SourceId = "gcp-1",
            MaximumMessageBytes = 1_024
        });

        byte[] baseBytes = Encoding.UTF8.GetBytes("""{"note":"ignored"}""");
        byte[] exactPayload = [.. baseBytes, .. Enumerable.Repeat((byte)' ', 1_024 - baseBytes.Length)];
        byte[] bomExact = [0xEF, 0xBB, 0xBF, .. exactPayload];

        GcpMappedMessage mapped = mapper.Map(bomExact, TestEvents.Now);
        Assert.Null(mapped.Event);
        Assert.Equal("unrecognised message shape", mapped.UnsupportedReason);

        Assert.Throws<GcpTelemetryPayloadTooLargeException>(() => mapper.Map([.. bomExact, (byte)' '], TestEvents.Now));
    }

    [Fact]
    public void DockerSources_HardenBomCursorCapSurrogateMetadataAndMapperOptions()
    {
        string baseCursor = """{"schemaVersion":1,"fingerprint":"abc123","offset":10}""";
        string padded = baseCursor + new string(' ', (16 * 1024) - baseCursor.Length);
        DockerLogCursor? parsed = DockerLogCursor.Deserialize("\uFEFF" + padded);
        Assert.NotNull(parsed);
        Assert.Equal(10, parsed.Offset);
        Assert.Null(DockerLogCursor.Deserialize("\uFEFF" + padded + " "));

        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":1,"fingerprint":"abc\n123","offset":10}"""));
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":1,"fingerprint":"abc\uD800","offset":10}"""));
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":1,"fingerprint":"abc","offset":10,"fileId":"1:\uDC00"}"""));

        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => DockerContainerCatalog.Discover(new DockerCatalogOptions
        {
            Root = directory.Path,
            OptInLabel = $"bower.collect.{HighSurrogate}"
        }));

        Assert.Throws<ArgumentException>(() => new DockerLogEventMapper(new DockerMapperOptions
        {
            SidecarId = $"sidecar-{HighSurrogate}"
        }));
        Assert.Throws<ArgumentException>(() => new DockerLogEventMapper(new DockerMapperOptions
        {
            SidecarId = "sidecar-1",
            DefaultEnvironment = $"prod-{LowSurrogate}"
        }));
    }

    [Fact]
    public void CloudAgentSettings_RejectsUnpairedSurrogatesAndControlCharactersInProgrammaticUris()
    {
        CloudAgentSettings valid = new()
        {
            AgentId = "cloud-agent-1",
            CollectorUrl = new Uri("https://collector.example.com/"),
            Aws = new AwsQueueSettings
            {
                QueueUrl = new Uri("https://sqs.ap-southeast-2.amazonaws.com/123456789012/security"),
                Region = "ap-southeast-2",
                AccountId = "123456789012"
            }
        };
        valid.Validate();

        Assert.Throws<InvalidOperationException>(() => (valid with { AgentId = $"agent-{HighSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { Environment = $"prod-{LowSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { HeartbeatDirectory = $"/tmp/hb-{HighSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { CollectorUrl = new Uri("https://collector.example.com/\t") }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with
        {
            Aws = valid.Aws! with { Region = $"ap-southeast-{HighSurrogate}" }
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with
        {
            Aws = valid.Aws! with { AllowedBuckets = new HashSet<string>([$"bucket-{LowSurrogate}"], StringComparer.Ordinal) }
        }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with
        {
            Aws = null,
            Gcp = new GcpSubscriptionSettings
            {
                Subscription = "projects/my-project-1/subscriptions/security-sub",
                Endpoint = new Uri("https://pubsub.googleapis.com/\t")
            }
        }).Validate());
    }

    [Fact]
    public void SidecarSettings_RejectsUnpairedSurrogatesAndControlCharactersInProgrammaticCollectorUrl()
    {
        SidecarSettings valid = new()
        {
            SidecarId = "sidecar-1",
            CollectorUrl = new Uri("https://collector.example.com/")
        };
        valid.Validate();

        Assert.Throws<InvalidOperationException>(() => (valid with { SidecarId = $"sidecar-{HighSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { OptInLabel = $"bower.{LowSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { DockerRoot = $"/var/lib/{HighSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { StatePath = $"/var/lib/{LowSurrogate}.db" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { HeartbeatPath = $"/tmp/{HighSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { Environment = $"prod-{LowSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (valid with { CollectorUrl = new Uri("https://collector.example.com/\t") }).Validate());
    }
}
