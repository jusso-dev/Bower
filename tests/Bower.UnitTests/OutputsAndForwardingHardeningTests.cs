using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Azure;
using Azure.Core;
using Bower.Abstractions;
using Bower.Agent.Cloud;
using Bower.Agent.Cloud.Aws;
using Bower.Agent.Cloud.Gcp;
using Bower.Agent.Cloud.Gcp.Auth;
using Bower.Agent.Docker;
using Bower.Collector;
using Bower.Collector.Jobs;
using Bower.Collector.Relay;
using Bower.Contracts;
using Bower.Core;
using Bower.Forwarding;
using Bower.Integrity;
using Bower.Jobs;
using Bower.Output.AmaSpool;
using Bower.Output.AmaSyslog;
using Bower.Output.AzureLogsIngestion;
using Bower.Output.Http;
using Bower.Output.S3;
using Bower.Packs;
using Bower.Persistence;
using Bower.Redaction.Privacy;
using Bower.Source.Aws;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.UnitTests;

public sealed class OutputsAndForwardingHardeningTests
{
    [Fact]
    public void HttpOutput_HandlesBomAndInvalidUtf8HecCode_SurrogateFingerprint_AndSurrogateMetadata()
    {
        // UTF-8 BOM-prefixed HEC response parses cleanly; invalid UTF-8 fails closed to null.
        byte[] bomSuccess = [0xEF, 0xBB, 0xBF, .. """{"code":0}"""u8];
        Assert.Equal(0, HttpOutput.ReadHecCode(bomSuccess));
        Assert.Null(HttpOutput.ReadHecCode([0x7B, 0xFF, 0x7D]));

        // Unpaired UTF-16 surrogate in Fingerprint dead-letters that single record instead of throwing.
        using HttpOutput hecOutput = new(
            new HttpOutputOptions
            {
                Endpoint = new Uri("https://hec.example.test/services/collector/event"),
                Format = HttpOutputFormat.SplunkHec,
                HecHost = "edge-01"
            },
            "synthetic-http-token-1234567890",
            new StaticResponseHandler(HttpStatusCode.OK, """{"code":0}"""));

        QueuedEvent badFingerprint = new(
            "evt-1",
            "fp-\uD800-bad",
            """{"eventId":"evt-1","timeGenerated":"2026-12-27T00:00:00Z"}""",
            DateTimeOffset.UnixEpoch);
        byte[]? encoded = hecOutput.Encode(badFingerprint, out string? poison);
        Assert.Null(encoded);
        Assert.Equal("payload-invalid-json", poison);

        // Unpaired UTF-16 surrogate in HEC metadata fails options validation cleanly.
        Assert.Throws<InvalidOperationException>(() => new HttpOutputOptions
        {
            Endpoint = new Uri("https://hec.example.test/services/collector/event"),
            HecHost = "edge-\uD800-01"
        }.Validate());
    }

    [Fact]
    public void AzureLogsIngestionOutput_RetryAfterAndBoundedAdd_PreventOverflowNearMaxValue()
    {
        DateTimeOffset nearMax = DateTimeOffset.MaxValue.AddMilliseconds(-200);
        using StubAzureResponse response = new(429, ("Retry-After", "120"));

        DateTimeOffset? retryAfter = AzureLogsIngestionOutput.ReadRetryAfter(response, nearMax);
        Assert.NotNull(retryAfter);
        Assert.True(retryAfter.Value >= nearMax);
        Assert.True(retryAfter.Value <= DateTimeOffset.MaxValue);

        Assert.Equal(
            DateTimeOffset.MaxValue,
            AzureLogsIngestionOutput.AddBounded(DateTimeOffset.MaxValue.AddSeconds(-10), TimeSpan.FromHours(1)));
        Assert.Equal(
            nearMax,
            AzureLogsIngestionOutput.AddBounded(nearMax, TimeSpan.FromSeconds(-5)));
    }

    [Fact]
    public void AmaSpool_AmaSyslog_AndS3Options_RejectControlCharsNonAsciiAndSurrogates()
    {
        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => new AmaSpoolOutput(new AmaSpoolOptions
        {
            Id = "ama-spool",
            CollectorId = "edge-01",
            StreamName = "Custom-BowerSecurity",
            ActiveDirectory = Path.Combine(directory.Path, "active\n"),
            ReadyDirectory = Path.Combine(directory.Path, "ready")
        }));

        Assert.NotNull(AmaSyslogOutputOptions.SocketPathProblem("/tmp/bower\n.sock"));
        Assert.Equal("must be valid UTF-8", AmaSyslogOutputOptions.SocketPathProblem("/tmp/bower-\uD800.sock"));

        S3OutputOptions nonAsciiKms = new()
        {
            Bucket = "bower-telemetry-bucket",
            Region = "ap-southeast-2",
            CollectorId = "edge-01",
            ServerSideEncryption = S3OutputOptions.SseKms,
            KmsKeyId = "arn:aws:kms:ap-southeast-2:123456789012:key/caf\u00e9"
        };
        Assert.Throws<InvalidOperationException>(() => nonAsciiKms.Validate());
    }

    [Fact]
    public async Task CollectorClient_ValidatesBearerBounds_HandlesSurrogates_AndClampsHugeTimeout()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using HttpClient dummy = new() { BaseAddress = new Uri("https://collector.example.test/") };

        Assert.Throws<ArgumentException>(() => new CollectorClient(dummy, "tok\u00e9n"));
        Assert.Throws<ArgumentException>(() => new CollectorClient(dummy, new string('a', CollectorClient.MaximumIngestTokenLength + 1)));
        _ = new CollectorClient(dummy, new string('a', CollectorClient.MaximumIngestTokenLength));

        // Unpaired UTF-16 surrogate in outbound JSON must yield InvalidReceipt instead of throwing ArgumentException.
        using (HttpClient acceptedHttp = new(new StaticResponseHandler(
            HttpStatusCode.Accepted,
            """{"eventId":"evt-1","decision":"accept","queued":true}"""))
        {
            BaseAddress = new Uri("https://collector.example.test/")
        })
        {
            CollectorClient client = new(acceptedHttp, "synthetic-token");
            SendOutcome outcome = await client.SendAsync("{\"eventId\":\"\uD800\"}", ct);
            Assert.Equal(SendOutcome.InvalidReceipt, outcome);
        }

        // Large HttpClient.Timeout above MaximumRequestTimeout and InfiniteTimeSpan both clamp safely.
        foreach (TimeSpan configuredTimeout in new[] { TimeSpan.FromDays(20), Timeout.InfiniteTimeSpan })
        {
            using HttpClient boundedTimeoutHttp = new(new StaticResponseHandler(
                HttpStatusCode.Accepted,
                """{"eventId":"evt-ok","decision":"accept","queued":true}"""))
            {
                BaseAddress = new Uri("https://collector.example.test/"),
                Timeout = configuredTimeout
            };
            CollectorClient client = new(boundedTimeoutHttp, "synthetic-token");
            SendOutcome outcome = await client.SendAsync("""{"eventId":"evt-ok"}""", ct);
            Assert.Equal(SendOutcome.Accepted, outcome);
        }
    }

    [Fact]
    public async Task RelayOutput_RejectsDuplicateKeysAndStringNumbers_AndDeadLettersSurrogateMetadata()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 0, 0, 0, TimeSpan.Zero);

        // Duplicate "status" key in relay response must never acknowledge an event.
        using (HttpClient dupHttp = new(new StaticResponseHandler(
            HttpStatusCode.OK,
            """{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":1,"hash":"h"},"results":[{"eventId":"evt-1","status":"rejected","status":"accepted"}]}"""))
        {
            BaseAddress = new Uri("https://relay.example.test/")
        })
        {
            using RelayOutput output = new(dupHttp, "edge-01");
            DeliveryResult result = await output.DeliverAsync(
                [new QueuedEvent("evt-1", "fp-1", """{"eventId":"evt-1"}""", now)],
                ct);
            Assert.Empty(result.AcknowledgedEventIds);
            DeliveryFailure failure = Assert.Single(result.Failures);
            Assert.Equal("destination-relay-response-invalid", failure.Code);
            Assert.True(failure.IsRetryable);
        }

        // String number for schemaVersion must be rejected under strict number handling.
        using (HttpClient stringNumHttp = new(new StaticResponseHandler(
            HttpStatusCode.OK,
            """{"schemaVersion":"1","relayId":"relay-01","ledger":{"sequence":1,"hash":"h"},"results":[{"eventId":"evt-1","status":"accepted"}]}"""))
        {
            BaseAddress = new Uri("https://relay.example.test/")
        })
        {
            using RelayOutput output = new(stringNumHttp, "edge-01");
            DeliveryResult result = await output.DeliverAsync(
                [new QueuedEvent("evt-1", "fp-1", """{"eventId":"evt-1"}""", now)],
                ct);
            Assert.Empty(result.AcknowledgedEventIds);
            Assert.Equal("destination-relay-response-invalid", Assert.Single(result.Failures).Code);
        }

        // Unpaired UTF-16 surrogate in EventId or Fingerprint dead-letters only the bad record.
        using (HttpClient okHttp = new(new StaticResponseHandler(
            HttpStatusCode.OK,
            """{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":2,"hash":"h"},"results":[{"eventId":"evt-good","status":"accepted"}]}"""))
        {
            BaseAddress = new Uri("https://relay.example.test/")
        })
        {
            using RelayOutput output = new(okHttp, "edge-01");
            DeliveryResult result = await output.DeliverAsync(
                [
                    new QueuedEvent("evt-bad-fp", "fp-\uD800", """{"eventId":"evt-bad-fp"}""", now),
                    new QueuedEvent("evt-\uD800-id", "fp-ok", """{"eventId":"evt-ok"}""", now),
                    new QueuedEvent("evt-good", "fp-good", """{"eventId":"evt-good"}""", now)
                ],
                ct);
            Assert.Equal(["evt-good"], result.AcknowledgedEventIds);
            Assert.Equal(2, result.Failures.Count);
            Assert.All(result.Failures, failure =>
            {
                Assert.Equal("payload-invalid-json", failure.Code);
                Assert.False(failure.IsRetryable);
            });
        }
    }

    [Fact]
    public async Task DockerAndCloudAgents_EnforceStrictUtf8_GuardOverflow_AndRejectCorruptSqsUtf8()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        byte[] invalidUtf8 = [0x61, 0x62, 0xFF, 0xFE, 0x80];

        string badSecretFile = Path.Combine(directory.Path, "invalid.token");
        File.WriteAllBytes(badSecretFile, invalidUtf8);

        InvalidOperationException sidecarError = Assert.Throws<InvalidOperationException>(() =>
            SidecarSettings.FromEnvironment(name => name == "BOWER_INGEST_TOKEN_FILE" ? badSecretFile : null));
        Assert.Contains("valid UTF-8", sidecarError.Message, StringComparison.Ordinal);

        InvalidOperationException cloudError = Assert.Throws<InvalidOperationException>(() =>
            CloudAgentSettings.FromEnvironment(name => name switch
            {
                "BOWER_INGEST_TOKEN_FILE" => badSecretFile,
                "BOWER_AWS_SQS_QUEUE_URL" => "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower",
                _ => null
            }));
        Assert.Contains("valid UTF-8", cloudError.Message, StringComparison.Ordinal);

        // SidecarHealth must not overflow PollInterval.Ticks * 6 and must fail on invalid UTF-8 heartbeat.
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);
        FakeClock clock = new(now);
        string validHeartbeat = Path.Combine(directory.Path, "sidecar.hb");
        File.WriteAllText(validHeartbeat, now.AddSeconds(-30).ToString("O"));
        SidecarSettings hugePollSettings = new()
        {
            SidecarId = "sidecar-01",
            CollectorUrl = new Uri("https://collector.example.test/"),
            HeartbeatPath = validHeartbeat,
            PollInterval = TimeSpan.MaxValue
        };
        Assert.Equal(0, SidecarHealth.Check(hugePollSettings, clock));

        string corruptHeartbeat = Path.Combine(directory.Path, "corrupt.hb");
        File.WriteAllBytes(corruptHeartbeat, invalidUtf8);
        Assert.Equal(1, SidecarHealth.Check(hugePollSettings with { HeartbeatPath = corruptHeartbeat }, clock));

        // DockerSidecarWorker backoff must never overflow.
        Assert.Equal(TimeSpan.FromMinutes(2), DockerSidecarWorker.NextBackoff(TimeSpan.MaxValue));
        Assert.Equal(TimeSpan.FromSeconds(1), DockerSidecarWorker.NextBackoff(TimeSpan.Zero));

        // CloudHealth returns unhealthy on invalid UTF-8 heartbeat bytes.
        string cloudHeartbeatDir = Path.Combine(directory.Path, "cloud-hb");
        Directory.CreateDirectory(cloudHeartbeatDir);
        File.WriteAllBytes(Path.Combine(cloudHeartbeatDir, "aws-sqs"), invalidUtf8);
        CloudAgentSettings cloudHealthSettings = new()
        {
            AgentId = "cloud-01",
            CollectorUrl = new Uri("https://collector.example.test/"),
            HeartbeatDirectory = cloudHeartbeatDir,
            Aws = new AwsQueueSettings
            {
                QueueUrl = new Uri("https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower"),
                Region = "ap-southeast-2",
                AccountId = "123456789012"
            }
        };
        Assert.Equal(1, CloudHealth.Check(cloudHealthSettings, clock));

        // AwsMessageTranslator rejects invalid UTF-8 SQS message bytes as malformed instead of inserting U+FFFD.
        AwsMessageTranslator translator = new(
            new AwsQueueMessageParser(new AwsQueueOptions { SourceId = "aws:123456789012:ap-southeast-2" }),
            null,
            cloudHealthSettings.Aws,
            clock,
            NullLogger<AwsMessageTranslator>.Instance);
        await Assert.ThrowsAsync<MalformedCloudMessageException>(() => translator.TranslateAsync(
            new CloudMessage("msg-1", "handle-1", [.. Encoding.UTF8.GetBytes("""{"detail":"ok"""), 0xFF, (byte)'"', (byte)'}'], 1),
            ct));
    }

    [Fact]
    public async Task PubSubAndGoogleAuth_EnforceTokenBounds_StrictJsonAndUtf8_AndTimeoutClamp()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        const string subscription = "projects/bower-prod/subscriptions/audit";

        // PubSubMessageSource rejects >16 KiB bearer tokens.
        using (HttpClient http = new(new StaticResponseHandler(HttpStatusCode.OK, """{"receivedMessages":[]}"""))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/")
        })
        {
            PubSubMessageSource oversizedToken = new(
                http,
                new StaticGoogleTokenSource(new string('a', PubSubMessageSource.MaximumBearerTokenLength + 1)),
                subscription);
            await Assert.ThrowsAsync<InvalidOperationException>(() => oversizedToken.ReceiveAsync(1, ct));
        }

        // PubSubMessageSource clamps large HttpClient.Timeout and InfiniteTimeSpan cleanly.
        foreach (TimeSpan configuredTimeout in new[] { TimeSpan.FromDays(20), Timeout.InfiniteTimeSpan })
        {
            using HttpClient boundedTimeoutHttp = new(new StaticResponseHandler(HttpStatusCode.OK, """{"receivedMessages":[]}"""))
            {
                BaseAddress = new Uri("https://pubsub.googleapis.com/"),
                Timeout = configuredTimeout
            };
            PubSubMessageSource source = new(boundedTimeoutHttp, new StaticGoogleTokenSource("synthetic-gcp-token"), subscription);
            Assert.Empty(await source.ReceiveAsync(1, ct));
        }

        // PubSubMessageSource rejects duplicate keys and string numbers in pull responses.
        using (HttpClient dupPubSubHttp = new(new StaticResponseHandler(
            HttpStatusCode.OK,
            """{"receivedMessages":[],"receivedMessages":[{"ackId":"a1","deliveryAttempt":1,"message":{"messageId":"m1","data":"e30="}}]}"""))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/")
        })
        {
            PubSubMessageSource source = new(dupPubSubHttp, new StaticGoogleTokenSource("synthetic-gcp-token"), subscription);
            await Assert.ThrowsAsync<JsonException>(() => source.ReceiveAsync(1, ct));
        }

        using (HttpClient strNumPubSubHttp = new(new StaticResponseHandler(
            HttpStatusCode.OK,
            """{"receivedMessages":[{"ackId":"a1","deliveryAttempt":"2","message":{"messageId":"m1","data":"e30="}}]}"""))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/")
        })
        {
            PubSubMessageSource source = new(strNumPubSubHttp, new StaticGoogleTokenSource("synthetic-gcp-token"), subscription);
            await Assert.ThrowsAsync<JsonException>(() => source.ReceiveAsync(1, ct));
        }

        // GoogleOAuth enforces 16 KiB bound, strict numbers, and no duplicate keys.
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);
        byte[] oversizedAccessToken = Encoding.UTF8.GetBytes(
            $$$"""{"access_token":"{{{new string('a', GoogleOAuth.MaximumBearerTokenLength + 1)}}}","token_type":"Bearer","expires_in":3600}""");
        Assert.Throws<InvalidOperationException>(() => GoogleOAuth.ReadTokenResponse(oversizedAccessToken, "STS", now));

        byte[] stringExpiresIn = """{"access_token":"tok","token_type":"Bearer","expires_in":"3600"}"""u8.ToArray();
        Assert.Throws<InvalidOperationException>(() => GoogleOAuth.ReadTokenResponse(stringExpiresIn, "STS", now));

        byte[] duplicateTokenKey = """{"access_token":"tok1","access_token":"tok2","token_type":"Bearer","expires_in":3600}"""u8.ToArray();
        Assert.Throws<InvalidOperationException>(() => GoogleOAuth.ReadTokenResponse(duplicateTokenKey, "STS", now));

        using (HttpRequestMessage probeReq = new(HttpMethod.Post, "https://iamcredentials.googleapis.com/v1/test"))
        {
            Assert.Throws<InvalidOperationException>(() => GoogleOAuth.Bearer(probeReq, "bad\u00e9token"));
            Assert.Throws<InvalidOperationException>(() => GoogleOAuth.Bearer(probeReq, new string('t', GoogleOAuth.MaximumBearerTokenLength + 1)));
        }

        // GoogleCredentialFile.Parse rejects duplicate keys.
        Assert.Throws<InvalidOperationException>(() => GoogleCredentialFile.Parse(
            """{"type":"external_account","type":"service_account"}"""u8));

        // ExternalAccountCredential rejects invalid UTF-8 bytes in plain-text subject token files.
        using TemporaryDirectory directory = new();
        string badSubjectFile = Path.Combine(directory.Path, "subject.txt");
        File.WriteAllBytes(badSubjectFile, [0x74, 0x6F, 0x6B, 0xFF, 0xFE]);
        using GoogleAuthHttp authHttp = new(
            new StaticResponseHandler(HttpStatusCode.OK, "{}"),
            new StaticResponseHandler(HttpStatusCode.OK, """{"access_token":"ok","token_type":"Bearer","expires_in":3600}"""),
            disposeHandlers: true);
        GoogleCredentialFile credFile = GoogleCredentialFile.Parse(Encoding.UTF8.GetBytes($$$"""
            {
              "type": "external_account",
              "audience": "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
              "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
              "token_url": "https://sts.googleapis.com/v1/token",
              "credential_source": { "file": {{{JsonSerializer.Serialize(badSubjectFile)}}} }
            }
            """));
        ExternalAccountCredential credential = new(credFile, ["https://www.googleapis.com/auth/pubsub"], authHttp, _ => null, TimeProvider.System);
        InvalidOperationException utf8Error = await Assert.ThrowsAsync<InvalidOperationException>(() => credential.FetchAsync(ct));
        Assert.Contains("UTF-8", utf8Error.Message, StringComparison.Ordinal);

        // AwsSubjectTokenSource rejects non-ASCII IMDSv2 session tokens.
        using GoogleAuthHttp badImdsHttp = new(
            new StaticResponseHandler(HttpStatusCode.OK, "imds-tok\u00e9n", "text/plain"),
            new StaticResponseHandler(HttpStatusCode.OK, "{}"),
            disposeHandlers: true);
        AwsSubjectTokenSource imdsSource = new(
            new CredentialSource
            {
                EnvironmentId = "aws1",
                Imdsv2SessionTokenUrl = "http://169.254.169.254/latest/api/token",
                RegionUrl = "http://169.254.169.254/latest/meta-data/placement/availability-zone",
                Url = "http://169.254.169.254/latest/meta-data/iam/security-credentials",
                RegionalCredVerificationUrl = "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15"
            },
            "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/p/providers/id",
            badImdsHttp,
            _ => null,
            TimeProvider.System);
        await Assert.ThrowsAsync<InvalidOperationException>(() => imdsSource.GetAsync(ct));

        // GoogleAuthHttp clamps huge explicit timeout without throwing ArgumentOutOfRangeException.
        using HttpRequestMessage okReq = new(HttpMethod.Get, "https://sts.googleapis.com/v1/token");
        HttpResult okResult = await authHttp.SendAsync(okReq, "test", 1024, ct, TimeSpan.FromDays(100));
        Assert.NotEmpty(okResult.Body);
    }

    [Fact]
    public async Task CollectorFilesAndSecrets_EnforceStrictUtf8_DuplicateKeyRejection_AndTokenBounds()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        byte[] invalidUtf8 = [0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0xFF, 0xFE];

        // 1. BOWER_INGEST_TOKEN_FILE strict UTF-8 and BOWER_INGEST_TOKEN upper length bound.
        string badIngestFile = Path.Combine(directory.Path, "ingest.token");
        File.WriteAllBytes(badIngestFile, invalidUtf8);
        InvalidOperationException ingestFileErr = Assert.Throws<InvalidOperationException>(() =>
            CollectorSettings.FromEnvironment(name => name switch
            {
                "BOWER_COLLECTOR_ID" => "edge-01",
                "BOWER_INGEST_TOKEN_FILE" => badIngestFile,
                _ => null
            }));
        Assert.Contains("valid UTF-8", ingestFileErr.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", ingestFileErr.Message, StringComparison.Ordinal);

        CollectorSettings baseSettings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01"
        };
        Assert.Throws<InvalidOperationException>(() =>
            (baseSettings with { IngestToken = new string('a', CollectorSettings.MaximumIngestTokenLength + 1) }).Validate());

        // 2. BOWER_SETTINGS_FILE strict UTF-8.
        string badSettingsFile = Path.Combine(directory.Path, "bower.env");
        File.WriteAllBytes(badSettingsFile, [.. Encoding.UTF8.GetBytes("BOWER_ENVIRONMENT=prod"), 0xFF, (byte)'\n']);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(directory.Path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.SetUnixFileMode(badSettingsFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        InvalidOperationException settingsFileErr = Assert.Throws<InvalidOperationException>(() =>
            CollectorSettingsFile.Load(badSettingsFile));
        Assert.Contains("valid UTF-8", settingsFileErr.Message, StringComparison.Ordinal);

        // 3. collector-id strict UTF-8.
        string idDir = Path.Combine(directory.Path, "id-test");
        Directory.CreateDirectory(idDir);
        File.WriteAllBytes(Path.Combine(idDir, CollectorIdentityFile.FileName), [0x65, 0x64, 0x67, 0x65, 0xFF]);
        Assert.Throws<InvalidOperationException>(() =>
            CollectorIdentityFile.Resolve(null, Path.Combine(idDir, "bower.db"), () => "fallback", persist: false));

        // 4. HttpOutputSettings.ReadToken strict UTF-8 + printable ASCII / 4096-byte check.
        string badHttpTokenFile = Path.Combine(directory.Path, "http.token");
        File.WriteAllBytes(badHttpTokenFile, invalidUtf8);
        HttpOutputSettings badFileHttpSettings = new()
        {
            Endpoint = new Uri("https://hec.example.test/services/collector/event"),
            TokenFile = badHttpTokenFile
        };
        InvalidOperationException httpFileErr = Assert.Throws<InvalidOperationException>(() => badFileHttpSettings.ReadToken());
        Assert.Contains("valid UTF-8", httpFileErr.Message, StringComparison.Ordinal);

        HttpOutputSettings nonAsciiHttpToken = new HttpOutputSettings
        {
            Endpoint = new Uri("https://hec.example.test/services/collector/event")
        }.WithEnvironmentToken("tok\u00e9n");
        Assert.Throws<InvalidOperationException>(() => nonAsciiHttpToken.ReadToken());

        // 5. IngestAuthentication tokens file strict UTF-8.
        string badTokensFile = Path.Combine(directory.Path, "tokens.txt");
        File.WriteAllBytes(badTokensFile, invalidUtf8);
        Assert.Throws<FormatException>(() => new IngestAuthentication(null, badTokensFile));

        // 6. ManagementHttp proxy password file strict UTF-8.
        string badProxyPass = Path.Combine(directory.Path, "proxy.pw");
        File.WriteAllBytes(badProxyPass, invalidUtf8);
        InvalidOperationException proxyErr = Assert.Throws<InvalidOperationException>(() =>
            ManagementHttp.CreateHandler(baseSettings with
            {
                ManagementEndpoint = new Uri("https://mgmt.example.test/"),
                ManagementScope = "api://bower/.default",
                ManagementProxy = new Uri("http://127.0.0.1:3128"),
                ManagementProxyUsername = "bower",
                ManagementProxyPasswordFile = badProxyPass
            }));
        Assert.Contains("valid UTF-8", proxyErr.Message, StringComparison.Ordinal);

        // 7. ManagementEnrolment fails closed on invalid UTF-8 enrolment token file without making HTTP requests.
        string badEnrolToken = Path.Combine(directory.Path, "enrol.token");
        File.WriteAllBytes(badEnrolToken, invalidUtf8);
        CountingHandler enrolHandler = new(HttpStatusCode.OK, "{}");
        using HttpClient enrolClient = new(enrolHandler) { BaseAddress = new Uri("https://mgmt.example.test/") };
        using ManagementEnrolment enrolment = new(
            new StaticHttpClientFactory(enrolClient),
            baseSettings with
            {
                ManagementEndpoint = new Uri("https://mgmt.example.test/"),
                ManagementAuthentication = ManagementAuthenticationModes.Enrolment,
                ManagementEnrolmentTokenFile = badEnrolToken
            },
            new PolicyBundle([], [], PrivacyPolicy.CreateDefault(), null, "sha256:empty"),
            TimeProvider.System,
            NullLogger<ManagementEnrolment>.Instance);
        await enrolment.EnsureEnrolledAsync(ct);
        Assert.False(enrolment.Enrolled);
        Assert.Equal(0, enrolHandler.Requests);

        // 8. RelayCertificates rejects invalid UTF-8 PEM files.
        string badPem = Path.Combine(directory.Path, "bad.pem");
        File.WriteAllBytes(badPem, invalidUtf8);
        Assert.Throws<InvalidOperationException>(() => RelayCertificates.Load(badPem, badPem, "BOWER_RELAY_CERT/KEY"));

        // 9. RelayDownstreams rejects duplicate keys and invalid UTF-8 inside ignored fields.
        string validPin = new('a', 64);
        byte[] dupDownstreams = Encoding.UTF8.GetBytes(
            $$$"""{"extra":1,"extra":2,"downstreams":[{"collectorId":"edge-01","certificateSha256":"{{{validPin}}}"}]}""");
        Assert.Throws<InvalidOperationException>(() => RelayDownstreams.Parse(dupDownstreams));

        byte[] invalidUtf8Downstreams =
        [
            .. Encoding.UTF8.GetBytes("{\"note\":\""),
            0xFF,
            .. Encoding.UTF8.GetBytes($"\",\"downstreams\":[{{\"collectorId\":\"edge-01\",\"certificateSha256\":\"{validPin}\"}}]}}")
        ];
        Assert.Throws<InvalidOperationException>(() => RelayDownstreams.Parse(invalidUtf8Downstreams));
    }

    [Fact]
    public async Task CollectorManagementEndpoints_RejectInvalidBearerTokensDuplicateKeysAndStringNumbers_AndAcceptBomHeartbeat()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string keyPath = Path.Combine(directory.Path, "trusted.pem");
        File.WriteAllText(keyPath, publicPem);
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

        CollectorSettings settings = new()
        {
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = Path.Combine(directory.Path, "queue.db"),
            PolicyDirectory = "policies",
            CollectorId = "edge-01",
            Environment = "prod",
            ManagementEndpoint = new Uri("https://mgmt.example.test/"),
            ManagementScope = "api://bower/.default",
            ManagementCommandTrustedKeyFiles = [keyPath]
        };
        PolicyBundle bundle = new([], [], PrivacyPolicy.CreateDefault(), null, "sha256:empty");

        // 1. Non-ASCII and oversized (>16 KiB) bearer tokens are refused before HTTP requests are made.
        string oversizedToken = new('a', CollectorSettings.MaximumBearerTokenLength + 1);
        foreach (string badToken in new[] { "tok\u00e9n", oversizedToken })
        {
            CountingHandler handler = new(HttpStatusCode.OK, "{}");
            using HttpClient client = new(handler) { BaseAddress = settings.ManagementEndpoint };

            ManagedPrivacyProfileJob profileJob = new(
                new StaticHttpClientFactory(client),
                new StaticTokenCredential(badToken),
                settings,
                bundle,
                ManagedPrivacyProfileState.Local,
                new DummyApplicationLifetime(),
                NullLogger<ManagedPrivacyProfileJob>.Instance);
            await Assert.ThrowsAsync<InvalidOperationException>(() => profileJob.RunAsync(ct));
            Assert.Equal(0, handler.Requests);

            ManagedEndpointControlSyncJob syncJob = new(
                new StaticHttpClientFactory(client),
                new StaticTokenCredential(badToken),
                settings,
                new ProducerAuthorizationHolder(ProducerAuthorization.FromJson(null), TimeProvider.System),
                new CollectorIntakeGate(TimeProvider.System),
                TimeProvider.System,
                NullLogger<ManagedEndpointControlSyncJob>.Instance);
            await syncJob.RunAsync(ct);
            Assert.Equal(0, handler.Requests);

            SqliteEventStore store = new(Path.Combine(directory.Path, $"hb-{badToken.Length}.db"), 10_000_000, TimeProvider.System);
            await store.InitializeAsync(ct);
            ManagementHeartbeatJob heartbeatJob = new(
                new StaticHttpClientFactory(client),
                new StaticTokenCredential(badToken),
                store,
                new BackgroundJobCatalog(new RecurringJobRegistry()),
                settings,
                bundle,
                NullLogger<ManagementHeartbeatJob>.Instance);
            await heartbeatJob.RunAsync(ct);
            Assert.Equal(0, handler.Requests);
        }

        // 2. ManagementHeartbeatJob clamps extreme ExchangeTimeout values cleanly.
        SqliteEventStore timeoutStore = new(Path.Combine(directory.Path, "timeout.db"), 10_000_000, TimeProvider.System);
        using HttpClient timeoutClient = new(new CountingHandler(HttpStatusCode.OK, "{}")) { BaseAddress = settings.ManagementEndpoint };
        ManagementHeartbeatJob hugeTimeoutJob = new(
            new StaticHttpClientFactory(timeoutClient),
            new StaticTokenCredential("synthetic-valid-token"),
            timeoutStore,
            new BackgroundJobCatalog(new RecurringJobRegistry()),
            settings,
            bundle,
            NullLogger<ManagementHeartbeatJob>.Instance,
            exchangeTimeout: TimeSpan.FromDays(100));
        Assert.Equal(TimeSpan.FromHours(1), hugeTimeoutJob.ExchangeTimeout);

        ManagementHeartbeatJob zeroTimeoutJob = new(
            new StaticHttpClientFactory(timeoutClient),
            new StaticTokenCredential("synthetic-valid-token"),
            timeoutStore,
            new BackgroundJobCatalog(new RecurringJobRegistry()),
            settings,
            bundle,
            NullLogger<ManagementHeartbeatJob>.Instance,
            exchangeTimeout: TimeSpan.Zero);
        Assert.Equal(TimeSpan.FromMilliseconds(1), zeroTimeoutJob.ExchangeTimeout);

        // 3. ManagementCommandVerifier rejects duplicate keys inside a JsonElement command.
        string commandId = "0123456789abcdef0123456789abcdef";
        string nonce = "fedcba9876543210fedcba9876543210";
        string issuedAt = ManagementCommandVerifier.FormatTimestamp(now.AddMinutes(-1));
        string expiresAt = ManagementCommandVerifier.FormatTimestamp(now.AddMinutes(10));
        byte[] signedCommandBytes = ManagementCommandVerifier.SignedBytes(
            commandId, "edge-01", ManagementCommandTypes.RunCanary, nonce, issuedAt, expiresAt);
        DetachedSignature sig = DetachedSigner.Sign(signedCommandBytes, privatePem);

        string dupCommandJson = $$$"""
            {
              "kind": "{{{ManagementCommandVerifier.Kind}}}",
              "commandId": "{{{commandId}}}",
              "collectorId": "edge-01",
              "command": "reload",
              "command": "{{{ManagementCommandTypes.RunCanary}}}",
              "nonce": "{{{nonce}}}",
              "issuedAt": "{{{issuedAt}}}",
              "expiresAt": "{{{expiresAt}}}",
              "signature": {
                "algorithm": "{{{sig.Algorithm}}}",
                "keyId": "{{{sig.KeyId}}}",
                "value": "{{{sig.Value}}}"
              }
            }
            """;
        using (JsonDocument dupCmdDoc = JsonDocument.Parse(dupCommandJson))
        {
            ManagementCommandVerification verification = ManagementCommandVerifier.Verify(
                dupCmdDoc.RootElement, "edge-01", [publicPem], now);
            Assert.Null(verification.Command);
            Assert.Equal(ManagementCommandResults.MalformedCommand, verification.RejectionCode);
        }

        // 4. ManagementCommandProcessor accepts UTF-8 BOM-prefixed heartbeat v2 responses and rejects duplicate keys.
        string ledgerDir = Path.Combine(directory.Path, "cmd-ledger");
        ManagementCommandLedger ledger = new(ledgerDir, new FakeClock(now));
        ManagementCommandInbox inbox = new();
        ManagementCommandProcessor processor = new(settings, ledger, inbox, new FakeClock(now), NullLogger<ManagementCommandProcessor>.Instance);

        string validCmdJson = $$$"""
            {
              "kind": "{{{ManagementCommandVerifier.Kind}}}",
              "commandId": "{{{commandId}}}",
              "collectorId": "edge-01",
              "command": "{{{ManagementCommandTypes.RunCanary}}}",
              "nonce": "{{{nonce}}}",
              "issuedAt": "{{{issuedAt}}}",
              "expiresAt": "{{{expiresAt}}}",
              "signature": {
                "algorithm": "{{{sig.Algorithm}}}",
                "keyId": "{{{sig.KeyId}}}",
                "value": "{{{sig.Value}}}"
              }
            }
            """;
        byte[] bomHeartbeat = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes($$$"""{"schemaVersion":2,"commands":[{{{validCmdJson}}}],"acknowledgedResults":[]}""")];
        using (ByteArrayContent bomContent = new(bomHeartbeat))
        {
            await processor.HandleResponseAsync(bomContent, [], ct);
        }

        // Duplicate command admission confirms the BOM-prefixed command was admitted once.
        Assert.Equal(
            CommandAdmission.Duplicate,
            ledger.Admit(new VerifiedManagementCommand(
                commandId, ManagementCommandTypes.RunCanary, nonce, now.AddMinutes(-1), now.AddMinutes(10))));

        // Heartbeat response with string schemaVersion ("2") or duplicate keys is ignored.
        string commandId2 = "11111111111111111111111111111111";
        string nonce2 = "22222222222222222222222222222222";
        DetachedSignature sig2 = DetachedSigner.Sign(
            ManagementCommandVerifier.SignedBytes(commandId2, "edge-01", ManagementCommandTypes.RunCanary, nonce2, issuedAt, expiresAt),
            privatePem);
        string validCmd2 = $$$"""
            {"kind":"{{{ManagementCommandVerifier.Kind}}}","commandId":"{{{commandId2}}}","collectorId":"edge-01","command":"{{{ManagementCommandTypes.RunCanary}}}","nonce":"{{{nonce2}}}","issuedAt":"{{{issuedAt}}}","expiresAt":"{{{expiresAt}}}","signature":{"algorithm":"{{{sig2.Algorithm}}}","keyId":"{{{sig2.KeyId}}}","value":"{{{sig2.Value}}}"}}
            """;
        using (ByteArrayContent stringVersionContent = new(Encoding.UTF8.GetBytes($$$"""{"schemaVersion":"2","commands":[{{{validCmd2}}}]}""")))
        {
            await processor.HandleResponseAsync(stringVersionContent, [], ct);
        }

        Assert.Equal(
            CommandAdmission.Accepted,
            ledger.Admit(new VerifiedManagementCommand(
                commandId2, ManagementCommandTypes.RunCanary, nonce2, now.AddMinutes(-1), now.AddMinutes(10))));

        // 5. ManagedPrivacyProfileCache, CommandLedger, and CredentialStore reject duplicate keys and string numbers.
        byte[] dupPrivacyDoc = Encoding.UTF8.GetBytes("""{"collectorId":"edge-01","collectorId":"edge-02","assignmentRevision":1,"action":"cleared","issuedAt":"2026-12-27T00:00:00.0000000Z","signature":{"algorithm":"ecdsa-p256-sha256","keyId":"k","value":"v"}}""");
        Assert.Throws<ManagedPrivacyProfileException>(() =>
            ManagedPrivacyProfileCache.Verify(dupPrivacyDoc, "edge-01", [publicPem], null, "k1"));

        string dupLedgerDir = Path.Combine(directory.Path, "dup-ledger");
        Directory.CreateDirectory(dupLedgerDir);
        File.WriteAllText(
            Path.Combine(dupLedgerDir, ManagementCommandLedger.FileName),
            """{"schemaVersion":1,"schemaVersion":1,"entries":[]}""");
        Assert.False(new ManagementCommandLedger(dupLedgerDir, TimeProvider.System).Available);

        string dupCredDir = Path.Combine(directory.Path, "dup-cred");
        Directory.CreateDirectory(dupCredDir);
        File.WriteAllText(
            Path.Combine(dupCredDir, ManagementCredentialStore.FileName),
            """{"schemaVersion":"1","collectorId":"edge-01"}""");
        Assert.Null(new ManagementCredentialStore(dupCredDir).Load());
    }

    [Fact]
    public void CollectorWatchdog_RetryDelay_AndHealthRecord_GuardOverflowAndNonFiniteMetrics()
    {
        // Huge WATCHDOG_USEC (long.MaxValue) must clamp to MaximumInterval without OverflowException.
        SystemdWatchdogOptions watchdog = SystemdWatchdogOptions.FromEnvironment(name => name switch
        {
            "NOTIFY_SOCKET" => "/run/systemd/notify",
            "WATCHDOG_USEC" => long.MaxValue.ToString(CultureInfo.InvariantCulture),
            _ => null
        });
        Assert.True(watchdog.IsEnabled);
        Assert.Equal(SystemdWatchdogOptions.MaximumInterval, watchdog.WatchdogInterval);

        // QueueDeliveryWorker.CalculateRetryDelay guards negative attempt and non-finite jitter samples.
        Assert.True(QueueDeliveryWorker.CalculateRetryDelay(-10, static () => 0.0) >= TimeSpan.FromSeconds(1));
        TimeSpan nanDelay = QueueDeliveryWorker.CalculateRetryDelay(3, static () => double.NaN);
        TimeSpan infDelay = QueueDeliveryWorker.CalculateRetryDelay(3, static () => double.PositiveInfinity);
        TimeSpan negInfDelay = QueueDeliveryWorker.CalculateRetryDelay(3, static () => double.NegativeInfinity);
        Assert.InRange(nanDelay, TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(10));
        Assert.InRange(infDelay, TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(10));
        Assert.InRange(negInfDelay, TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(10));

        // CollectorHealthRecord.CreateJson handles NaN/Infinity in Storage FreePercent and zero-limit QueuePages without throwing.
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);
        QueuePageUsage zeroLimitPages = new(4096, 128, 16, 0, 256);
        foreach (double nonFinitePercent in new[] { double.NaN, double.PositiveInfinity, double.NegativeInfinity })
        {
            QueueStorageStatus nonFiniteStorage = new(
                "normal",
                false,
                now,
                1024,
                2048,
                nonFinitePercent,
                512,
                256,
                null,
                0,
                0,
                1024,
                1024,
                0,
                1024 * 1024,
                0,
                0.0,
                null,
                0,
                null,
                0,
                0,
                null,
                null);
            CollectorHealthSample sample = new(
                now,
                now.AddMinutes(-5),
                1,
                TimeSpan.FromMinutes(5),
                "azure-logs-ingestion",
                "idle",
                now,
                new QueueSnapshot(0, 0, 0, 1, 0, 0, null),
                10 * 1024 * 1024,
                new IntakeMetricsSnapshot(now, 1, 0, 0, 0, 0, 0, null, null),
                new PipelineMetricsSnapshot(now, 1, 1, 0, 0, 0, 0, []),
                false,
                [],
                null,
                null,
                zeroLimitPages,
                null,
                nonFiniteStorage);

            string json = CollectorHealthRecord.CreateJson(sample, "edge-01", "prod");
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement storageEl = doc.RootElement.GetProperty("attributes").GetProperty("storage");
            Assert.Equal(0.0, storageEl.GetProperty("queuePagesUsedPercent").GetDouble());
            Assert.False(storageEl.TryGetProperty("volumeFreePercent", out _));
        }
    }

    private sealed class StaticResponseHandler(
        HttpStatusCode statusCode,
        string body,
        string mediaType = "application/json") : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = new(statusCode)
            {
                Content = new StringContent(body, Encoding.UTF8, mediaType)
            };
            return Task.FromResult(response);
        }
    }

    private sealed class CountingHandler(HttpStatusCode statusCode, string body) : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(statusCode)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class StaticGoogleTokenSource(string token) : IGoogleAccessTokenSource
    {
        public Task<string> GetAccessTokenAsync(CancellationToken cancellationToken) => Task.FromResult(token);
    }

    private sealed class StaticHttpClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private sealed class StaticTokenCredential(string token) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.UtcNow.AddMinutes(5));

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class DummyApplicationLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() { }
    }

    private sealed class StubAzureResponse(int status, params (string Name, string Value)[] headers) : Response
    {
        private readonly Dictionary<string, string> map = headers.ToDictionary(
            item => item.Name,
            item => item.Value,
            StringComparer.OrdinalIgnoreCase);

        public override int Status => status;
        public override string ReasonPhrase => string.Empty;
        public override Stream? ContentStream { get; set; }
        public override string ClientRequestId { get; set; } = string.Empty;

        public override void Dispose()
        {
        }

        protected override bool ContainsHeader(string name) => map.ContainsKey(name);

        protected override IEnumerable<HttpHeader> EnumerateHeaders() =>
            map.Select(pair => new HttpHeader(pair.Key, pair.Value));

        protected override bool TryGetHeader(string name, out string value) =>
            map.TryGetValue(name, out value!);

        protected override bool TryGetHeaderValues(string name, out IEnumerable<string> values)
        {
            if (map.TryGetValue(name, out string? found))
            {
                values = [found];
                return true;
            }

            values = [];
            return false;
        }
    }
}
