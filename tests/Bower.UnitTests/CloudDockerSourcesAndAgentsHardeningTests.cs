using System.Net;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Agent.Cloud;
using Bower.Agent.Cloud.Aws;
using Bower.Agent.Cloud.Gcp.Auth;
using Bower.Agent.Docker;
using Bower.Forwarding;
using Bower.Source.Aws;
using Bower.Source.Docker;
using Bower.Source.Gcp;
using Microsoft.Extensions.Logging.Abstractions;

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

        string overflowSize = """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"logs-bucket"},"object":{"key":"ok.json","size":99999999999999999999999}}}]}""";
        Assert.Throws<AwsTelemetryMalformedRecordException>(() => parser.Parse(overflowSize, TestEvents.Now));

        string stringSize = """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"logs-bucket"},"object":{"key":"ok.json","size":"123"}}}]}""";
        Assert.Throws<AwsTelemetryMalformedRecordException>(() => parser.Parse(stringSize, TestEvents.Now));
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

        string escapedSurrogateEnvelope = """{"schemaVersion":"1.0","eventId":"e-\uD800","eventType":"authentication_failure"}""";
        Assert.Null(FirehoseLogObjectReader.TryExtractEnvelope(escapedSurrogateEnvelope));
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

    [Fact]
    public async Task OriginHeader_FirehoseTranslator_GoogleAuthClock_AndDockerStreamSanitisation_FailSafely()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory temp = new();

        // 1. OriginHeader validates bounds, control chars and surrogates; TryFormat returns false without throwing.
        Assert.Throws<ArgumentException>(() => OriginHeader.Format("/group\n", "stream"));
        Assert.Throws<ArgumentException>(() => OriginHeader.Format($"/group-{HighSurrogate}", "stream"));
        Assert.Throws<ArgumentException>(() => OriginHeader.Format(new string('g', OriginHeader.MaximumValueLength + 1), "stream"));
        Assert.False(OriginHeader.TryFormat("", "stream", out _));
        Assert.False(OriginHeader.TryFormat("/group", $"s-{LowSurrogate}", out _));
        Assert.True(OriginHeader.TryFormat("/bower/app", "stream-1", out string? validHeader));
        Assert.NotNull(validHeader);

        // 2. FirehoseLogObjectReader drops empty/surrogate/control CloudWatch origins while preserving valid envelopes,
        //    and AwsMessageTranslator translates the S3 object without throwing a poison-pill ArgumentException.
        string envelope = """{"schemaVersion":"1.0.0","eventId":"evt-origin-1","eventType":"authentication_failure"}""";
        string badOriginPayload =
            $$"""{"messageType":"DATA_MESSAGE","logGroup":"","logStream":"s-1","logEvents":[{"id":"1","timestamp":1735257600000,"message":{{JsonSerializer.Serialize(envelope)}}}]}"""
            + $$"""{"messageType":"DATA_MESSAGE","logGroup":"/aws/\uD800","logStream":"s-2","logEvents":[{"id":"2","timestamp":1735257600000,"message":{{JsonSerializer.Serialize(envelope)}}}]}"""
            + $$"""{"messageType":"DATA_MESSAGE","logGroup":"/aws/good","logStream":"s-3","logEvents":[{"id":"3","timestamp":1735257600000,"message":{{JsonSerializer.Serialize(envelope)}}}]}""";
        byte[] payloadBytes = Encoding.UTF8.GetBytes(badOriginPayload);
        using (MemoryStream stream = new(payloadBytes, writable: false))
        {
            FirehoseLogObject parsed = FirehoseLogObjectReader.Read(
                stream,
                new FirehoseLogObjectOptions { SourceId = "aws:123456789012:ap-southeast-2" });
            Assert.Equal(3, parsed.Envelopes.Count);
            Assert.Null(parsed.Origins[0]);
            Assert.Null(parsed.Origins[1]);
            Assert.Equal(new CloudWatchLogsOrigin("/aws/good", "s-3"), parsed.Origins[2]);
        }

        AwsQueueSettings awsSettings = new()
        {
            QueueUrl = new Uri("https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower"),
            Region = "ap-southeast-2",
            AccountId = "123456789012",
            AllowedBuckets = new HashSet<string>(["firehose-logs"], StringComparer.Ordinal)
        };
        AwsMessageTranslator translator = new(
            new AwsQueueMessageParser(new AwsQueueOptions { SourceId = "aws:123456789012" }),
            new FixedS3Reader(payloadBytes),
            awsSettings,
            TimeProvider.System,
            NullLogger<AwsMessageTranslator>.Instance);
        string s3Notification = """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"firehose-logs"},"object":{"key":"cw/batch.json","size":128}}}]}""";
        CloudTranslation translation = await translator.TranslateAsync(
            new CloudMessage("msg-1", "handle-1", Encoding.UTF8.GetBytes(s3Notification), 1),
            ct);
        Assert.Equal(3, translation.Events.Count);
        Assert.Null(translation.Origins[0]);
        Assert.Null(translation.Origins[1]);
        Assert.Equal(OriginHeader.Format("/aws/good", "s-3"), translation.Origins[2]);

        // 3. GoogleAuthHttp drives request timeouts from injected TimeProvider.
        ManualTimeProvider clock = new(TestEvents.Now);
        WaitingHttpHandler hanging = new();
        using GoogleAuthHttp authHttp = new(hanging, hanging, disposeHandlers: false, clock: clock);
        using HttpRequestMessage authReq = new(HttpMethod.Get, new Uri("https://sts.googleapis.com/v1/token"));
        Task<HttpResult> sendTask = authHttp.SendAsync(authReq, "test-auth", 1024, ct, TimeSpan.FromSeconds(10));
        await hanging.WaitForRequestAsync(ct);
        clock.Advance(TimeSpan.FromSeconds(11));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sendTask.WaitAsync(TimeSpan.FromSeconds(5), ct));

        // 4. ExternalAccountCredential rejects unpaired surrogates in url, headers, and file path.
        using GoogleAuthHttp stubAuthHttp = new(new OkHttpHandler(), new OkHttpHandler(), disposeHandlers: true);
        GoogleCredentialFile badUrlFile = new()
        {
            Type = "external_account",
            Audience = "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
            SubjectTokenType = "urn:ietf:params:oauth:token-type:jwt",
            TokenUrl = "https://sts.googleapis.com/v1/token",
            CredentialSource = new CredentialSource { Url = $"https://metadata.example.test/{HighSurrogate}" }
        };
        Assert.Throws<InvalidOperationException>(() => new ExternalAccountCredential(
            badUrlFile,
            ["https://www.googleapis.com/auth/pubsub"],
            stubAuthHttp,
            _ => null,
            TimeProvider.System));

        GoogleCredentialFile badHeaderCred = badUrlFile with
        {
            CredentialSource = new CredentialSource
            {
                Url = "https://metadata.example.test/token",
                Headers = new Dictionary<string, string>(StringComparer.Ordinal) { ["X-Test"] = $"val-{LowSurrogate}" }
            }
        };
        ExternalAccountCredential headerCredential = new(
            badHeaderCred,
            ["https://www.googleapis.com/auth/pubsub"],
            stubAuthHttp,
            _ => null,
            TimeProvider.System);
        await Assert.ThrowsAsync<InvalidOperationException>(() => headerCredential.FetchAsync(ct));

        GoogleCredentialFile badFileCred = badUrlFile with
        {
            CredentialSource = new CredentialSource { File = $"/tmp/token-{HighSurrogate}.jwt" }
        };
        ExternalAccountCredential fileCredential = new(
            badFileCred,
            ["https://www.googleapis.com/auth/pubsub"],
            stubAuthHttp,
            _ => null,
            TimeProvider.System);
        await Assert.ThrowsAsync<InvalidOperationException>(() => fileCredential.FetchAsync(ct));

        // 5. DockerJsonLogReader sanitises control/surrogate stream names, and DockerLogEventMapper rejects surrogate labels.
        string containerId = new('a', 64);
        string containerDir = Path.Combine(temp.Path, containerId);
        Directory.CreateDirectory(containerDir);
        string logPath = Path.Combine(containerDir, $"{containerId}-json.log");
        await File.WriteAllTextAsync(
            logPath,
            """{"log":"Failed password for alice from 192.0.2.10 port 22 ssh2\n","stream":"stderr\u001b[31m","time":"2026-12-27T12:00:00Z"}""" + "\n",
            ct);

        DockerContainer container = new(
            containerId,
            "edge-ssh",
            "alpine:latest",
            containerDir,
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["bower.application"] = $"app-{HighSurrogate}"
            });
        DockerLogBatch batch = DockerJsonLogReader.Read(
            container,
            cursor: null,
            new DockerLogReaderOptions { StartAtEnd = false });
        DockerLogRecord record = Assert.Single(batch.Records);
        Assert.Equal("stdout", record.Stream);

        DockerLogEventMapper mapper = new(new DockerMapperOptions { SidecarId = "sidecar-1" });
        DockerMappedEvent mapped = mapper.Map(container, record, TestEvents.Now);
        Assert.Equal(DockerMappingKind.RecognisedSignal, mapped.Kind);
        Assert.NotNull(mapped.Json);
        using JsonDocument doc = JsonDocument.Parse(mapped.Json);
        Assert.Equal("edge-ssh", doc.RootElement.GetProperty("application").GetProperty("name").GetString());
        Assert.Equal("stdout", doc.RootElement.GetProperty("labels").GetProperty("docker.stream").GetString());
    }

    [Fact]
    public async Task AgentsAndDockerMapper_HardenSecretFilePathsHealthChecksIpLiteralsAndShutdownCancellation()
    {
        // 1. Secret file paths with NUL/control chars or unpaired surrogates throw InvalidOperationException.
        foreach (string badPath in new[] { "/tmp/tok\0.txt", $"/tmp/tok-{HighSurrogate}.txt" })
        {
            Assert.Throws<InvalidOperationException>(() => SidecarSettings.FromEnvironment(name => name switch
            {
                "BOWER_INGEST_TOKEN_FILE" => badPath,
                _ => null
            }));
            Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
            {
                "BOWER_INGEST_TOKEN_FILE" => badPath,
                "BOWER_GCP_SUBSCRIPTION" => "projects/my-project-1/subscriptions/security-sub",
                _ => null
            }));
        }

        // 2. SidecarHealth and CloudHealth return 1 cleanly for invalid heartbeat paths.
        SidecarSettings badSidecarHealth = new()
        {
            SidecarId = "sidecar-health",
            CollectorUrl = new Uri("https://collector.example.test/"),
            HeartbeatPath = "/tmp/hb\0file"
        };
        Assert.Equal(1, SidecarHealth.Check(badSidecarHealth, TimeProvider.System));

        CloudAgentSettings badCloudHealth = new()
        {
            AgentId = "cloud-health",
            CollectorUrl = new Uri("https://collector.example.test/"),
            HeartbeatDirectory = "/tmp/hb\0dir",
            Gcp = new GcpSubscriptionSettings
            {
                Subscription = "projects/my-project-1/subscriptions/security-sub",
                Endpoint = new Uri("https://pubsub.googleapis.com/")
            }
        };
        Assert.Equal(1, CloudHealth.Check(badCloudHealth, TimeProvider.System));

        // 2b. CloudHealth fails closed when no sources are configured, and SQS ParseQueue rejects mismatched account IDs.
        CloudAgentSettings emptyCloudHealth = new()
        {
            AgentId = "cloud-empty",
            CollectorUrl = new Uri("https://collector.example.test/"),
            HeartbeatDirectory = Path.GetTempPath()
        };
        Assert.Equal(1, CloudHealth.Check(emptyCloudHealth, TimeProvider.System));

        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower-events",
            "BOWER_AWS_ACCOUNT_ID" => "999999999999",
            _ => null
        }));
        CloudAgentSettings matchingAccount = CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower-events",
            "BOWER_AWS_ACCOUNT_ID" => "123456789012",
            _ => null
        });
        Assert.Equal("123456789012", matchingAccount.Aws!.AccountId);

        // 3. DockerLogEventMapper rejects shorthand and octal IPv4 literals while accepting canonical IPv4 and IPv6.
        DockerContainer container = new(
            new string('b', 64),
            "edge-ssh",
            "alpine:latest",
            "/tmp",
            new Dictionary<string, string>(StringComparer.Ordinal));
        DockerLogEventMapper mapper = new(new DockerMapperOptions { SidecarId = "sidecar-ip" });

        foreach (string nonCanonicalIp in new[] { "10.1", "1.2.3", "010.0.0.1" })
        {
            DockerMappedEvent mapped = mapper.Map(
                container,
                new DockerLogRecord($"Invalid user alice from {nonCanonicalIp}", "stderr", TestEvents.Now, "fp", 0, 40),
                TestEvents.Now);
            Assert.Equal(DockerMappingKind.RecognisedSignal, mapped.Kind);
            using JsonDocument doc = JsonDocument.Parse(mapped.Json!);
            Assert.False(doc.RootElement.TryGetProperty("source", out JsonElement sourceElement)
                && sourceElement.ValueKind != JsonValueKind.Null);
        }

        foreach (string validIp in new[] { "203.0.113.10", "2001:db8::1" })
        {
            DockerMappedEvent mapped = mapper.Map(
                container,
                new DockerLogRecord($"Invalid user alice from {validIp}", "stderr", TestEvents.Now, "fp", 0, 40),
                TestEvents.Now);
            Assert.Equal(DockerMappingKind.RecognisedSignal, mapped.Kind);
            using JsonDocument doc = JsonDocument.Parse(mapped.Json!);
            Assert.Equal(validIp, doc.RootElement.GetProperty("source").GetProperty("ipAddress").GetString());
        }

        // 4. CloudForwarderWorker propagates OperationCanceledException when translate or ack throws non-OCE on shutdown.
        CloudAgentSettings workerSettings = new()
        {
            AgentId = "cloud-cancel-test",
            CollectorUrl = new Uri("http://127.0.0.1:4319/"),
            IngestToken = "synthetic-token",
            BatchSize = 1,
            Lease = TimeSpan.FromSeconds(60)
        };
        using HttpClient collectorHttp = new(new AcceptedCollectorHandler())
        {
            BaseAddress = new Uri("http://127.0.0.1:4319/")
        };
        CollectorClient collectorClient = new(collectorHttp, "synthetic-token");

        using (CancellationTokenSource cts = new())
        {
            SingleMessageCloudSource source = new(new CloudMessage("m-tr", "h-tr", "{}"u8.ToArray(), 1));
            CloudForwarderWorker worker = new(
                source,
                new CancelThenThrowTranslator(cts),
                collectorClient,
                workerSettings,
                TimeProvider.System,
                NullLogger<CloudForwarderWorker>.Instance);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => worker.ProcessOnceAsync(cts.Token));
        }

        using (CancellationTokenSource cts = new())
        {
            SingleMessageCloudSource source = new(
                new CloudMessage("m-ack", "h-ack", """{"eventId":"evt-ack-cancel"}"""u8.ToArray(), 1),
                onAck: () =>
                {
                    cts.Cancel();
                    throw new HttpRequestException("aborted on shutdown");
                });
            CloudForwarderWorker worker = new(
                source,
                new StaticEnvelopeTranslator("""{"eventId":"evt-ack-cancel"}"""),
                collectorClient,
                workerSettings,
                TimeProvider.System,
                NullLogger<CloudForwarderWorker>.Instance);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => worker.ProcessOnceAsync(cts.Token));
        }

        // 5. DockerSidecarWorker persists progress past already-forwarded lines when cancelled mid-batch.
        using TemporaryDirectory dockerTemp = new();
        string containerId = new('c', 64);
        string containerDir = Path.Combine(dockerTemp.Path, containerId);
        Directory.CreateDirectory(containerDir);
        await File.WriteAllTextAsync(
            Path.Combine(containerDir, "config.v2.json"),
            """{"Name":"/sidecar-cancel","Config":{"Image":"app:1","Labels":{"bower.collect":"true","bower.application":"auth-api"}}}""",
            TestContext.Current.CancellationToken);
        await File.WriteAllTextAsync(
            Path.Combine(containerDir, "hostconfig.json"),
            """{"LogConfig":{"Type":"json-file"}}""",
            TestContext.Current.CancellationToken);
        string line1 = """{"log":"Failed password for alice from 192.0.2.10 port 22 ssh2\n","stream":"stderr","time":"2026-12-28T01:00:00Z"}""" + "\n";
        string line2 = """{"log":"Failed password for bob from 192.0.2.11 port 22 ssh2\n","stream":"stderr","time":"2026-12-28T01:00:01Z"}""" + "\n";
        await File.WriteAllTextAsync(
            Path.Combine(containerDir, $"{containerId}-json.log"),
            line1 + line2,
            TestContext.Current.CancellationToken);

        using CancellationTokenSource sidecarCts = new();
        using HttpClient partialHttp = new(new CancelOnSecondSendHandler(sidecarCts))
        {
            BaseAddress = new Uri("http://127.0.0.1:4319/")
        };
        CollectorClient partialCollector = new(partialHttp, "synthetic-token");
        MemoryCursorStore cursorStore = new();
        DockerSidecarWorker sidecar = new(
            new SidecarSettings
            {
                SidecarId = "sidecar-cancel-test",
                DockerRoot = dockerTemp.Path,
                CollectorUrl = new Uri("http://127.0.0.1:4319/"),
                IngestToken = "synthetic-token",
                ReadExistingLogs = true,
                HeartbeatPath = Path.Combine(dockerTemp.Path, "heartbeat")
            },
            cursorStore,
            partialCollector,
            TimeProvider.System,
            NullLogger<DockerSidecarWorker>.Instance);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sidecar.ProcessOnceAsync(sidecarCts.Token));
        SourceCursorSnapshot? savedSnapshot = await cursorStore.ReadAsync($"docker:{containerId}", TestContext.Current.CancellationToken);
        Assert.NotNull(savedSnapshot);
        DockerLogCursor? savedCursor = DockerLogCursor.Deserialize(savedSnapshot.Value);
        Assert.NotNull(savedCursor);
        Assert.Equal(Encoding.UTF8.GetByteCount(line1), savedCursor.Offset);
    }

    private sealed class CancelOnSecondSendHandler(CancellationTokenSource cts) : HttpMessageHandler
    {
        private int count;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref count) == 1)
            {
                string body = await request.Content!.ReadAsStringAsync(cancellationToken);
                return ForwardingReceiptTests.Receipt(body, HttpStatusCode.Accepted);
            }

            cts.Cancel();
            throw new HttpRequestException("aborted on shutdown");
        }
    }

    private sealed class MemoryCursorStore : ISourceCursorStore
    {
        private readonly Dictionary<string, SourceCursorSnapshot> snapshots = new(StringComparer.Ordinal);

        public Task<SourceCursorSnapshot?> ReadAsync(string sourceId, CancellationToken cancellationToken) =>
            Task.FromResult(snapshots.TryGetValue(sourceId, out SourceCursorSnapshot? snap) ? snap : null);

        public Task<bool> TryAdvanceAsync(string sourceId, long expectedVersion, string value, DateTimeOffset updatedAt, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            long current = snapshots.TryGetValue(sourceId, out SourceCursorSnapshot? snap) ? snap.Version : 0;
            if (current != expectedVersion)
            {
                return Task.FromResult(false);
            }

            snapshots[sourceId] = new SourceCursorSnapshot(value, current + 1);
            return Task.FromResult(true);
        }
    }

    private sealed class CancelThenThrowTranslator(CancellationTokenSource cts) : ICloudMessageTranslator
    {
        public Task<CloudTranslation> TranslateAsync(CloudMessage message, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new HttpRequestException("aborted on shutdown");
        }
    }

    private sealed class StaticEnvelopeTranslator(string json) : ICloudMessageTranslator
    {
        public Task<CloudTranslation> TranslateAsync(CloudMessage message, CancellationToken cancellationToken) =>
            Task.FromResult(new CloudTranslation([json], 0, null));
    }

    private sealed class SingleMessageCloudSource(CloudMessage message, Action? onAck = null) : ICloudMessageSource
    {
        private bool sent;
        public string Name => "cancel-test-source";

        public Task<IReadOnlyList<CloudMessage>> ReceiveAsync(int maximum, CancellationToken cancellationToken)
        {
            IReadOnlyList<CloudMessage> batch = sent ? [] : [message];
            sent = true;
            return Task.FromResult(batch);
        }

        public Task AcknowledgeAsync(CloudMessage msg, CancellationToken cancellationToken)
        {
            onAck?.Invoke();
            return Task.CompletedTask;
        }

        public Task ReleaseAsync(CloudMessage msg, TimeSpan delay, CancellationToken cancellationToken) => Task.CompletedTask;

        public Task ExtendAsync(CloudMessage msg, TimeSpan lease, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class AcceptedCollectorHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Get)
            {
                return ForwardingReceiptTests.Ready();
            }

            string body = await request.Content!.ReadAsStringAsync(cancellationToken);
            return ForwardingReceiptTests.Receipt(body, HttpStatusCode.Accepted);
        }
    }

    private sealed class FixedS3Reader(byte[] payload) : IS3ObjectReader
    {
        public Task<byte[]> ReadAsync(string bucket, string key, string expectedOwner, long maximumBytes, CancellationToken cancellationToken) =>
            Task.FromResult(payload);
    }

    private sealed class WaitingHttpHandler : HttpMessageHandler
    {
        private readonly TaskCompletionSource received = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task WaitForRequestAsync(CancellationToken cancellationToken) =>
            received.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            received.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    private sealed class OkHttpHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            });
    }
}
