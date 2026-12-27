using System.Text;
using Bower.Redaction.Privacy;
using Bower.Source.Aws;
using Bower.Source.Docker;
using Bower.Source.Gcp;
using Bower.Source.WindowsEventLog;
using Xunit;

namespace Bower.UnitTests;

public sealed class SourcesAndPrivacySurrogateHardeningTests
{
    [Fact]
    public void Aws_And_Gcp_Sources_ConvertEscapedLoneSurrogatesToTypedMalformedExceptions()
    {
        AwsQueueMessageParser queueParser = new(new AwsQueueOptions { SourceId = "sqs-test" });

        // Escaped lone surrogate property names and unpaired UTF-16 surrogates throw AwsTelemetryMalformedRecordException.
        Assert.Throws<AwsTelemetryMalformedRecordException>(() =>
            queueParser.Parse("""{"\uD800":1}""", TestEvents.Now));
        Assert.Throws<AwsTelemetryMalformedRecordException>(() =>
            queueParser.Parse("{\"Type\":\"\uD800\"}", TestEvents.Now));
        Assert.Throws<AwsTelemetryMalformedRecordException>(() =>
            queueParser.Parse("""{"Type":"Notification","Message":"{\"\\uD800\":1}"}""", TestEvents.Now));

        // CloudTrail trust policy JSON string with escaped lone surrogate key fails closed as AwsTelemetryPermissionContextException.
        AwsSecurityEventMapper ctMapper = new(new AwsSourceOptions
        {
            SourceId = "ct-test",
            Kind = AwsTelemetrySourceKind.CloudTrail
        });
        const string surrogateTrustPolicyEvent = """
            {
              "eventVersion": "1.08",
              "eventTime": "2026-12-27T00:00:00Z",
              "eventSource": "iam.amazonaws.com",
              "eventName": "UpdateAssumeRolePolicy",
              "awsRegion": "ap-southeast-2",
              "sourceIPAddress": "203.0.113.10",
              "requestParameters": {
                "roleName": "test-role",
                "policyDocument": "{\"\\uD800\":1}"
              }
            }
            """;
        Assert.Throws<AwsTelemetryPermissionContextException>(() =>
            ctMapper.MapJsonDocument(surrogateTrustPolicyEvent, TestEvents.Now));

        // FirehoseLogObjectReader skips log lines with escaped lone surrogate keys without crashing.
        Assert.Null(FirehoseLogObjectReader.TryExtractEnvelope("""{"\uD800":1}"""));
        string validEnvelope = """{"schemaVersion":"1.0","eventId":"fh-1","eventType":"authentication_failure"}""";
        using MemoryStream firehoseStream = new(Encoding.UTF8.GetBytes("""{"\uD800":1}""" + "\n" + validEnvelope + "\n"));
        FirehoseLogObject firehose = FirehoseLogObjectReader.Read(
            firehoseStream,
            new FirehoseLogObjectOptions { SourceId = "fh-test" });
        Assert.Single(firehose.Envelopes);
        Assert.Equal(1, firehose.Skipped);

        // GcpSecurityEventMapper converts escaped lone surrogate property names into GcpTelemetryMalformedException.
        GcpSecurityEventMapper gcpMapper = new(new GcpSourceOptions { SourceId = "gcp-test" });
        Assert.Throws<GcpTelemetryMalformedException>(() =>
            gcpMapper.Map("""{"\uD800":1}"""u8, TestEvents.Now));
    }

    [Fact]
    public void Docker_WindowsEventLog_And_PrivacyProfileLoader_HandleSurrogatesAndBomLimits()
    {
        // DockerLogEventMapper returns Unrecognised instead of throwing InvalidOperationException on escaped lone surrogate keys.
        DockerLogEventMapper dockerMapper = new(new DockerMapperOptions
        {
            SidecarId = "docker-test",
            DefaultEnvironment = "prod"
        });
        DockerContainer container = new(
            new string('a', 64),
            "app",
            "example/app:1",
            "/tmp/none",
            new Dictionary<string, string>(StringComparer.Ordinal) { ["bower.collect"] = "true" });
        DockerMappedEvent mapped = dockerMapper.Map(
            container,
            new DockerLogRecord("""{"\uD800":1}""", "stdout", TestEvents.Now, "fp", 0, 12),
            TestEvents.Now);
        Assert.Equal(DockerMappingKind.Unrecognised, mapped.Kind);

        // DockerContainerCatalog skips containers with escaped lone surrogate keys in config.v2.json
        // and accepts exact-limit 1 MiB UTF-8 BOM-prefixed metadata files.
        using TemporaryDirectory temp = new();
        string badId = new('b', 64);
        string badDir = Path.Combine(temp.Path, badId);
        Directory.CreateDirectory(badDir);
        File.WriteAllText(
            Path.Combine(badDir, "config.v2.json"),
            """{"\uD800":1,"Config":{"Labels":{"bower.collect":"true"}}}""");

        const int maxMetadataBytes = 1_048_576;
        string goodId = new('c', 64);
        string goodDir = Path.Combine(temp.Path, goodId);
        Directory.CreateDirectory(goodDir);
        byte[] bom = [0xEF, 0xBB, 0xBF];
        byte[] configBody = Encoding.UTF8.GetBytes(
            """{"ID":"__ID__","Name":"/bom-app","Config":{"Image":"example/bom:1","Labels":{"bower.collect":"true"}}}"""
                .Replace("__ID__", goodId, StringComparison.Ordinal));
        byte[] exactBomConfig = [.. bom, .. configBody, .. Enumerable.Repeat((byte)' ', maxMetadataBytes - configBody.Length)];
        Assert.Equal(maxMetadataBytes + 3, exactBomConfig.Length);
        File.WriteAllBytes(Path.Combine(goodDir, "config.v2.json"), exactBomConfig);
        File.WriteAllText(Path.Combine(goodDir, "hostconfig.json"), """{"LogConfig":{"Type":"json-file"}}""");

        DockerCatalogResult catalog = DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = temp.Path });
        DockerContainer discovered = Assert.Single(catalog.Containers);
        Assert.Equal(goodId, discovered.Id);
        Assert.Equal("bom-app", discovered.Name);

        // WindowsEventBookmark.Deserialize converts escaped lone surrogates to InvalidDataException.
        Assert.Throws<InvalidDataException>(() =>
            WindowsEventBookmark.Deserialize("""{"schemaVersion":2,"channel":"\uD800","recordId":1}""", "Security"));

        // PrivacyProfileLoader.ReadKeyFile accepts exact-limit BOM base64 key files and rejects +1 byte.
        const int maxKeyBytes = 4_096;
        byte[] expectedKey = Enumerable.Range(0, 32).Select(i => (byte)(i + 10)).ToArray();
        byte[] b64Bytes = Encoding.UTF8.GetBytes(Convert.ToBase64String(expectedKey));
        byte[] exactBomKey = [.. bom, .. b64Bytes, .. Enumerable.Repeat((byte)' ', maxKeyBytes - b64Bytes.Length)];
        Assert.Equal(maxKeyBytes + 3, exactBomKey.Length);
        string exactBomKeyPath = Path.Combine(temp.Path, "exact-bom.hmac");
        File.WriteAllBytes(exactBomKeyPath, exactBomKey);
        Assert.Equal(expectedKey, PrivacyProfileLoader.ReadKeyFile(exactBomKeyPath));

        byte[] overBomKey = [.. exactBomKey, (byte)' '];
        string overBomKeyPath = Path.Combine(temp.Path, "over-bom.hmac");
        File.WriteAllBytes(overBomKeyPath, overBomKey);
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.ReadKeyFile(overBomKeyPath));

        byte[] overRawBomKey = [.. bom, .. Enumerable.Repeat((byte)0xFF, maxKeyBytes - 2)];
        Assert.Equal(maxKeyBytes + 1, overRawBomKey.Length);
        string overRawBomKeyPath = Path.Combine(temp.Path, "over-raw-bom.hmac");
        File.WriteAllBytes(overRawBomKeyPath, overRawBomKey);
        Assert.Throws<InvalidDataException>(() => PrivacyProfileLoader.ReadKeyFile(overRawBomKeyPath));
    }
}
