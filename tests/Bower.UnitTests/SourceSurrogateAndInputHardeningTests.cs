using System.Text;
using System.Text.Json;
using Bower.Contracts;
using Bower.Source.Aws;
using Bower.Source.Docker;
using Bower.Source.Gcp;
using Bower.Source.MicrosoftCloud;
using Bower.Source.Syslog;

namespace Bower.UnitTests;

public sealed class SourceSurrogateAndInputHardeningTests
{
    private static readonly DateTimeOffset ObservedAt = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void FirehoseLogObjectReader_EscapedLoneSurrogateInSubscriptionPayload_DoesNotThrowInvalidOperationException()
    {
        const string payload =
            """{"messageType":"DATA_MESSAGE","logGroup":"/aws/lambda/app","logStream":"stream-1","logEvents":[{"id":"1","timestamp":1766836800000,"message":"\uD800"}]}""";
        using MemoryStream stream = new(Encoding.UTF8.GetBytes(payload));

        FirehoseLogObject result = FirehoseLogObjectReader.Read(
            stream,
            new FirehoseLogObjectOptions { SourceId = "aws-firehose-test" });

        Assert.Empty(result.Envelopes);
        Assert.Equal(result.LogEvents, result.Skipped);
    }

    [Fact]
    public void AwsQueueMessageParser_EscapedLoneSurrogateDetailTypeAndSurrogatePairClipping_HandledSafely()
    {
        AwsQueueMessageParser parser = new(new AwsQueueOptions
        {
            SourceId = "aws-queue-test",
            AccountId = "123456789012",
            Region = "ap-southeast-2"
        });

        AwsQueueMessage surrogateDetail = parser.Parse("""{"detail-type":"\uD800","detail":{}}""", ObservedAt);
        Assert.Equal(AwsQueueMessageKind.Unsupported, surrogateDetail.Kind);

        string longType = new string('a', 63) + "\U0001F600" + "tail";
        string body = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["detail-type"] = longType,
            ["detail"] = new Dictionary<string, object>()
        });

        AwsQueueMessage clipped = parser.Parse(body, ObservedAt);
        Assert.Equal(AwsQueueMessageKind.Unsupported, clipped.Kind);
        Assert.Equal("detail-type " + new string('a', 63), clipped.Description);
        Assert.DoesNotContain(clipped.Description!, char.IsSurrogate);
    }

    [Fact]
    public void AwsSecurityEventMapper_EscapedLoneSurrogateInOptionalField_MapsWithoutThrowing()
    {
        const string json =
            """
            {
              "Records": [
                {
                  "eventVersion": "1.08",
                  "eventID": "22222222-2222-2222-2222-222222222222",
                  "eventTime": "2026-12-27T12:00:00Z",
                  "eventName": "ConsoleLogin",
                  "eventSource": "signin.amazonaws.com",
                  "awsRegion": "ap-southeast-2",
                  "sourceIPAddress": "203.0.113.10",
                  "recipientAccountId": "123456789012",
                  "userAgent": "\uD800",
                  "userIdentity": {
                    "type": "IAMUser",
                    "userName": "alice",
                    "accountId": "123456789012"
                  }
                }
              ]
            }
            """;

        AwsSecurityEventMapper mapper = new(new AwsSourceOptions
        {
            SourceId = "aws-ct-test",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            AccountId = "123456789012",
            Region = "ap-southeast-2"
        });

        SecurityEventEnvelope envelope = Assert.Single(mapper.MapJsonDocument(json, ObservedAt));
        Assert.Equal("ConsoleLogin", envelope.EventAction);
        Assert.Equal("alice", envelope.Actor?.Username);
    }

    [Fact]
    public void AwsSecurityEventMapper_EscapedLoneSurrogateInIamTrustPolicy_ThrowsPermissionContextException()
    {
        const string json =
            """
            {
              "Records": [
                {
                  "eventVersion": "1.08",
                  "eventID": "33333333-3333-3333-3333-333333333333",
                  "eventTime": "2026-12-27T12:00:00Z",
                  "eventName": "UpdateAssumeRolePolicy",
                  "eventSource": "iam.amazonaws.com",
                  "awsRegion": "ap-southeast-2",
                  "recipientAccountId": "123456789012",
                  "requestParameters": {
                    "roleName": "app-role",
                    "policyDocument": "\uD800"
                  }
                }
              ]
            }
            """;

        AwsSecurityEventMapper mapper = new(new AwsSourceOptions
        {
            SourceId = "aws-iam-test",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            AccountId = "123456789012",
            Region = "ap-southeast-2"
        });

        Assert.Throws<AwsTelemetryPermissionContextException>(() => mapper.MapJsonDocument(json, ObservedAt));
    }

    [Fact]
    public void GcpSecurityEventMapper_EscapedLoneSurrogateInOptionalFieldAndIamPermissionContext_HandledSafely()
    {
        GcpSecurityEventMapper mapper = new(new GcpSourceOptions { SourceId = "gcp-test" });

        const string auditWithSurrogateSeverity =
            """
            {
              "insertId": "audit-1",
              "logName": "projects/demo-proj/logs/cloudaudit.googleapis.com%2Factivity",
              "timestamp": "2026-12-27T12:00:00Z",
              "severity": "\uD800",
              "resource": { "type": "gce_instance", "labels": { "project_id": "demo-proj" } },
              "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "serviceName": "compute.googleapis.com",
                "methodName": "v1.compute.instances.insert",
                "resourceName": "projects/demo-proj/zones/australia-southeast1-a/instances/web-1",
                "authenticationInfo": { "principalEmail": "alice@example.test" }
              }
            }
            """;

        GcpMappedMessage mapped = mapper.Map(Encoding.UTF8.GetBytes(auditWithSurrogateSeverity), ObservedAt);
        Assert.NotNull(mapped.Event);
        Assert.Equal("v1.compute.instances.insert", mapped.Event.EventAction);

        const string iamWithSurrogateMember =
            """
            {
              "insertId": "audit-2",
              "logName": "projects/demo-proj/logs/cloudaudit.googleapis.com%2Factivity",
              "timestamp": "2026-12-27T12:00:00Z",
              "resource": { "type": "project", "labels": { "project_id": "demo-proj" } },
              "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                "serviceName": "cloudresourcemanager.googleapis.com",
                "methodName": "SetIamPolicy",
                "resourceName": "projects/demo-proj",
                "serviceData": {
                  "policyDelta": {
                    "bindingDeltas": [
                      { "action": "ADD", "role": "roles/viewer", "member": "\uD800" }
                    ]
                  }
                }
              }
            }
            """;

        Assert.Throws<GcpTelemetryMalformedException>(() => mapper.Map(Encoding.UTF8.GetBytes(iamWithSurrogateMember), ObservedAt));
    }

    [Fact]
    public void DockerJsonLogReader_EscapedLoneSurrogateLineAndCursor_AreSkippedAndRejectedCleanly()
    {
        Assert.Null(DockerLogCursor.Deserialize("""{"schemaVersion":1,"fingerprint":"\uD800","offset":0}"""));

        string tempRoot = Path.Combine(Path.GetTempPath(), "bower-docker-surrogate-" + Guid.NewGuid().ToString("N"));
        string containerId = new('a', 64);
        string containerDir = Path.Combine(tempRoot, containerId);
        Directory.CreateDirectory(containerDir);
        try
        {
            string logPath = Path.Combine(containerDir, $"{containerId}-json.log");
            string content =
                "{\"log\":\"\\uD800\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-27T12:00:00.000000000Z\"}\n" +
                "{\"log\":\"valid security line\\n\",\"stream\":\"stdout\",\"time\":\"2026-12-27T12:00:01.000000000Z\"}\n";
            File.WriteAllText(logPath, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            DockerContainer container = new(
                containerId,
                "app",
                "example/app:1",
                containerDir,
                new Dictionary<string, string>(StringComparer.Ordinal));

            DockerLogBatch batch = DockerJsonLogReader.Read(
                container,
                cursor: null,
                new DockerLogReaderOptions { StartAtEnd = false });

            Assert.Equal(1, batch.Malformed);
            DockerLogRecord record = Assert.Single(batch.Records);
            Assert.Equal("valid security line", record.Text);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void DockerContainerCatalog_EscapedLoneSurrogateLabelAndDriver_DoesNotCrashDiscovery()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "bower-docker-catalog-" + Guid.NewGuid().ToString("N"));
        string containerId = new('b', 64);
        string containerDir = Path.Combine(tempRoot, containerId);
        Directory.CreateDirectory(containerDir);
        try
        {
            File.WriteAllText(
                Path.Combine(containerDir, "config.v2.json"),
                """{"Name":"\uD800","Config":{"Image":"\uD800","Labels":{"bower.collect":"true","bad":"\uD800"}}}""",
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.WriteAllText(
                Path.Combine(containerDir, "hostconfig.json"),
                """{"LogConfig":{"Type":"\uD800"}}""",
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            DockerCatalogResult result = DockerContainerCatalog.Discover(new DockerCatalogOptions { Root = tempRoot });

            DockerContainer container = Assert.Single(result.Containers);
            Assert.Equal(containerId[..12], container.Name);
            Assert.Equal("unknown", container.Image);
            Assert.False(container.Labels.ContainsKey("bad"));
            Assert.Equal("true", container.Labels["bower.collect"]);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void SyslogTlsAndConfiguration_InvalidUtf8PemAndSurrogateOrBomConfig_HandledSafely()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "bower-syslog-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            string certPath = Path.Combine(tempRoot, "server.pem");
            string keyPath = Path.Combine(tempRoot, "server.key");
            File.WriteAllBytes(certPath, [0xFF, 0xFE, 0xFD, 0x80]);
            File.WriteAllBytes(keyPath, [0xFF, 0xFE, 0xFD, 0x80]);

            SyslogListenerOptions listener = new(
                "tls-1",
                "tls",
                6514,
                ["127.0.0.1"],
                [new SyslogRoute("linux-syslog-security", 0)],
                Tls: new SyslogTlsOptions(certPath, keyPath));

            Assert.Throws<InvalidOperationException>(() => SyslogTlsMaterial.Validate(listener));

            Assert.Throws<InvalidDataException>(() => SyslogSourceConfigurationLoader.Parse(
                """{"apiVersion":"bower.security/v1","kind":"SyslogSource","listeners":[{"id":"\uD800","protocol":"tcp","port":5140,"allowedSenders":["127.0.0.1"],"routes":[{"pack":"linux-syslog-security","parser":0}]}]}"""));

            string validConfig =
                """{"apiVersion":"bower.security/v1","kind":"SyslogSource","listeners":[{"id":"tcp-1","protocol":"tcp","port":5140,"allowedSenders":["127.0.0.1"],"routes":[{"pack":"linux-syslog-security","parser":0}]}]}""";
            string paddedConfig = validConfig + new string(' ', 262_144 - Encoding.UTF8.GetByteCount(validConfig));
            string configPath = Path.Combine(tempRoot, "syslog-bom.json");
            File.WriteAllBytes(configPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(paddedConfig)]);

            SyslogSourceConfiguration loaded = SyslogSourceConfigurationLoader.LoadFile(configPath);
            Assert.Single(loaded.Listeners);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void MicrosoftCloud_ConfigBomSurrogateControlUrlCursorAndNextLink_Hardened()
    {
        Assert.False(MicrosoftCloudSourceConfigurationLoader.TryGetDataverseHost("https://org.crm6\t.dynamics.com", out _));
        Assert.False(MicrosoftCloudSourceConfigurationLoader.TryGetDataverseHost("https://org.crm6.dynamics.com/\r\n", out _));

        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(
            """{"apiVersion":"bower.security/v1","kind":"MicrosoftCloudSource","inputs":[{"id":"\uD800","sourceKind":"intune-audit","tenantId":"a1b2c3d4-0000-4000-8000-00000000aaaa","route":{"pack":"microsoft-intune","parser":0}}]}"""));

        Assert.Null(MicrosoftCloudCursor.Deserialize(
            """{"schemaVersion":1,"sourceKind":"intune-audit","page":"\uD800"}""",
            MicrosoftCloudKinds.IntuneAudit));

        string tempRoot = Path.Combine(Path.GetTempPath(), "bower-mscloud-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            string validConfig =
                """{"apiVersion":"bower.security/v1","kind":"MicrosoftCloudSource","inputs":[{"id":"intune-1","sourceKind":"intune-audit","tenantId":"a1b2c3d4-0000-4000-8000-00000000aaaa","route":{"pack":"microsoft-intune","parser":0}}]}""";
            string paddedConfig = validConfig + new string(' ', 262_144 - Encoding.UTF8.GetByteCount(validConfig));
            string configPath = Path.Combine(tempRoot, "mscloud-bom.json");
            File.WriteAllBytes(configPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(paddedConfig)]);

            MicrosoftCloudSourceConfiguration loaded = MicrosoftCloudSourceConfigurationLoader.LoadFile(configPath);
            Assert.Single(loaded.Inputs);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }

        MicrosoftCloudInputOptions input = new(
            "intune-1",
            MicrosoftCloudKinds.IntuneAudit,
            "a1b2c3d4-0000-4000-8000-00000000aaaa",
            new MicrosoftCloudRoute("microsoft-intune", 0));
        MicrosoftCloudSpan span = new(ObservedAt.AddHours(-1), ObservedAt);
        IntuneAuditReader reader = new();

        using (MicrosoftCloudResponse surrogateField = new(
            JsonDocument.Parse("""{"value":[{"id":"evt-1","activityDateTime":"2026-12-27T11:30:00Z","activity":"\uD800"}]}"""),
            nextPageUri: null))
        {
            MicrosoftCloudPage page = reader.Read(input, span, surrogateField);
            Assert.Single(page.Records);
        }

        using (MicrosoftCloudResponse badNextLinkSurrogate = new(
            JsonDocument.Parse("""{"value":[],"@odata.nextLink":"\uD800"}"""),
            nextPageUri: null))
        {
            MicrosoftCloudException ex = Assert.Throws<MicrosoftCloudException>(() => reader.Read(input, span, badNextLinkSurrogate));
            Assert.Equal(MicrosoftCloudFailures.ResponseInvalid, ex.Code);
        }

        using (MicrosoftCloudResponse badNextLinkControl = new(
            JsonDocument.Parse("""{"value":[],"@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/auditEvents?skip=\t1"}"""),
            nextPageUri: null))
        {
            MicrosoftCloudException ex = Assert.Throws<MicrosoftCloudException>(() => reader.Read(input, span, badNextLinkControl));
            Assert.Equal(MicrosoftCloudFailures.ResponseInvalid, ex.Code);
        }
    }
}
