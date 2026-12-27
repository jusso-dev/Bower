using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Bower.Abstractions;
using Bower.Agent.Cloud;
using Bower.Agent.Cloud.Gcp;
using Bower.Agent.Docker;
using Bower.Forwarding;
using Bower.Source.Aws;
using Bower.Source.MicrosoftCloud;

namespace Bower.UnitTests;

public sealed class ForwardingAndCloudHardeningTests
{
    [Fact]
    public async Task CollectorClient_RejectsControlToken_PreservesErrorStatusOnStalledDrain_AndParsesBomReceipt()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using HttpClient dummyHttp = new() { BaseAddress = new Uri("http://127.0.0.1:4319/") };
        Assert.Throws<ArgumentException>(() => new CollectorClient(dummyHttp, "token\r\nheader"));
        Assert.Throws<ArgumentException>(() => new CollectorClient(dummyHttp, "token with spaces"));

        // 401 with a broken error body must preserve Unauthorized instead of downgrading to RetryLater.
        using (HttpClient unauthHttp = new(new ThrowingBodyHandler(HttpStatusCode.Unauthorized))
        {
            BaseAddress = new Uri("http://127.0.0.1:4319/")
        })
        {
            CollectorClient unauthClient = new(unauthHttp, "synthetic-token");
            SendOutcome outcome = await unauthClient.SendAsync("""{"eventId":"evt-1"}""", ct);
            Assert.Equal(SendOutcome.Unauthorized, outcome);
        }

        // 429 with a broken error body must preserve Throttled instead of downgrading to RetryLater.
        using (HttpClient throttledHttp = new(new ThrowingBodyHandler(HttpStatusCode.TooManyRequests))
        {
            BaseAddress = new Uri("http://127.0.0.1:4319/")
        })
        {
            CollectorClient throttledClient = new(throttledHttp, "synthetic-token");
            SendOutcome outcome = await throttledClient.SendAsync("""{"eventId":"evt-2"}""", ct);
            Assert.Equal(SendOutcome.Throttled, outcome);
        }

        // UTF-8 BOM-prefixed JSON receipt AND BOM-prefixed outbound JSON event match cleanly.
        using (HttpClient bomHttp = new(new BomJsonHandler(
            HttpStatusCode.Accepted,
            """{"eventId":"evt-bom","decision":"accept","queued":true}"""))
        {
            BaseAddress = new Uri("http://127.0.0.1:4319/")
        })
        {
            CollectorClient bomClient = new(bomHttp, "synthetic-token");
            SendOutcome outcome = await bomClient.SendAsync("\uFEFF" + """{"eventId":"evt-bom"}""", ct);
            Assert.Equal(SendOutcome.Accepted, outcome);
        }
    }

    [Fact]
    public async Task RelayOutput_RejectsControlCollectorId_ParsesBomResponse_AndDisposesIdempotently()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using HttpClient dummy = new() { BaseAddress = new Uri("https://relay.example.test/") };
        Assert.Throws<ArgumentException>(() => new RelayOutput(dummy, "edge\n01"));

        HttpClient bomHttp = new(new BomJsonHandler(
            HttpStatusCode.OK,
            """{"schemaVersion":1,"relayId":"relay-01","ledger":{"sequence":7,"chainHash":"sha256:0000"},"results":[{"eventId":"evt-1","status":"accepted"}]}"""))
        {
            BaseAddress = new Uri("https://relay.example.test/")
        };
        using RelayOutput output = new(bomHttp, "edge-01");
        DeliveryResult result = await output.DeliverAsync(
            [new QueuedEvent("evt-1", "sha256:1", """{"eventId":"evt-1"}""", DateTimeOffset.UnixEpoch)],
            ct);

        Assert.Equal(["evt-1"], result.AcknowledgedEventIds);
        Assert.Empty(result.Failures);
        output.Dispose();
        output.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => output.DeliverAsync([], ct));
    }

    [Fact]
    public async Task AwsSources_QueueBackup_AndRecurringJobs_ValidateBoundsAndControlCharacters()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // FirehoseLogObjectReader tolerates null/empty messages safely.
        Assert.Null(FirehoseLogObjectReader.TryExtractEnvelope(null!));
        Assert.Null(FirehoseLogObjectReader.TryExtractEnvelope(string.Empty));

        // AwsSourceOptions rejects whitespace/control chars in optional Region.
        Assert.Throws<ArgumentException>(() => new AwsSourceOptions
        {
            SourceId = "aws-1",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            Region = "ap-southeast-2\n"
        }.Validate());
        Assert.Throws<ArgumentException>(() => new AwsSourceOptions
        {
            SourceId = "aws-1",
            Kind = AwsTelemetrySourceKind.CloudTrail,
            Region = "ap southeast 2"
        }.Validate());

        // AwsQueueMessageParser rejects path separators/control chars in S3 bucket and control chars in decoded key.
        AwsQueueMessageParser parser = new(new AwsQueueOptions { SourceId = "aws-s3" });
        string badBucketJson = """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"bad/bucket"},"object":{"key":"logs/file.gz"}}}]}""";
        Assert.Throws<AwsTelemetryMalformedRecordException>(() => parser.Parse(badBucketJson, DateTimeOffset.UtcNow));

        string badKeyJson = """{"Records":[{"eventSource":"aws:s3","eventName":"ObjectCreated:Put","s3":{"bucket":{"name":"valid-bucket"},"object":{"key":"logs%0Afile.gz"}}}]}""";
        Assert.Throws<AwsTelemetryMalformedRecordException>(() => parser.Parse(badKeyJson, DateTimeOffset.UtcNow));

        // QueueBackup validates non-empty paths, collectorId control chars, and positive busyTimeout.
        await Assert.ThrowsAsync<ArgumentException>(() => Bower.Persistence.QueueBackup.CreateAsync(" ", "out.db", "col-1", cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentException>(() => Bower.Persistence.QueueBackup.CreateAsync("src.db", "out.db", "col\n1", cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => Bower.Persistence.QueueBackup.CreateAsync("src.db", "out.db", "col-1", busyTimeout: TimeSpan.Zero, cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => Bower.Persistence.QueueBackup.RestoreAsync("bak.db", "dst.db", busyTimeout: TimeSpan.Zero, cancellationToken: ct));

        // RecurringJobRegistry rejects control chars and overlong job IDs.
        Bower.Jobs.RecurringJobRegistry registry = new();
        Assert.Throws<ArgumentException>(() => registry.AddOrUpdate<object>("bad\njob", (_, _) => Task.CompletedTask, "*/5 * * * *"));
        Assert.Throws<ArgumentException>(() => registry.AddOrUpdate<object>(new string('j', 129), (_, _) => Task.CompletedTask, "*/5 * * * *"));
    }

    [Fact]
    public void FirehoseLogObjectReader_StripsUtf8BomAndPreservesCloudWatchOrigins()
    {
        string envelope = """{"schemaVersion":"1.0.0","eventId":"evt-fw-1","eventType":"authentication_failure"}""";
        string subscriptionPayload = $$"""{"messageType":"DATA_MESSAGE","logGroup":"/aws/lambda/auth","logStream":"2026/12/27/stream-1","logEvents":[{"id":"1","timestamp":1735257600000,"message":{{System.Text.Json.JsonSerializer.Serialize(envelope)}}}]}""";
        byte[] withBom = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(subscriptionPayload)];

        using MemoryStream stream = new(withBom);
        FirehoseLogObject result = FirehoseLogObjectReader.Read(
            stream,
            new FirehoseLogObjectOptions { SourceId = "aws:123456789012:ap-southeast-2" });

        Assert.Single(result.Envelopes);
        CloudWatchLogsOrigin? origin = Assert.Single(result.Origins);
        Assert.NotNull(origin);
        Assert.Equal("/aws/lambda/auth", origin.LogGroup);
        Assert.Equal("2026/12/27/stream-1", origin.LogStream);
    }

    [Fact]
    public async Task MicrosoftCloudHttp_RejectsControlCharsInUriAndParsesBomJson()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assert.True(MicrosoftCloudHttp.IsAllowed(new Uri("https://graph.microsoft.com/v1.0/auditLogs/signIns"), "graph.microsoft.com"));
        Assert.False(MicrosoftCloudHttp.IsAllowed(new Uri("https://graph.microsoft.com/v1.0/auditLogs/signIns\t"), "graph.microsoft.com"));

        using HttpClient http = new(new BomJsonHandler(HttpStatusCode.OK, """{"value":[{"id":"rec-1"}]}"""));
        MicrosoftCloudHttp cloudHttp = new(http, new StaticCloudTokenProvider("synthetic-cloud-token"), TimeProvider.System);
        MicrosoftCloudInputOptions input = new(
            "intune-1",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-2222-3333-4444-555555555555",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        using MicrosoftCloudResponse response = await cloudHttp.SendAsync(
            HttpMethod.Get,
            new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
            input,
            "https://graph.microsoft.com/.default",
            "graph.microsoft.com",
            ct);
        Assert.Equal("rec-1", response.Document.RootElement.GetProperty("value")[0].GetProperty("id").GetString());
    }

    [Fact]
    public async Task PubSubMessageSource_RejectsInvalidToken_PreservesErrorStatus_ParsesBom_AndBoundsBodyTimeout()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        const string subscription = "projects/bower-prod/subscriptions/audit";

        using (HttpClient http = new(new BomJsonHandler(HttpStatusCode.OK, """{"receivedMessages":[]}"""))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/")
        })
        {
            PubSubMessageSource badTokenSource = new(http, new StaticGoogleTokenSource("bad\r\ntoken"), subscription);
            await Assert.ThrowsAsync<InvalidOperationException>(() => badTokenSource.ReceiveAsync(5, ct));
        }

        // Non-2xx with a broken body must still report the HTTP status code.
        using (HttpClient errorHttp = new(new ThrowingBodyHandler(HttpStatusCode.ServiceUnavailable))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/")
        })
        {
            PubSubMessageSource errorSource = new(errorHttp, new StaticGoogleTokenSource("synthetic-gcp-token"), subscription);
            HttpRequestException error = await Assert.ThrowsAsync<HttpRequestException>(() => errorSource.ReceiveAsync(5, ct));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, error.StatusCode);
        }

        // UTF-8 BOM-prefixed pull response decodes messages cleanly.
        string data = Convert.ToBase64String("""{"hello":"world"}"""u8);
        using (HttpClient bomHttp = new(new BomJsonHandler(
            HttpStatusCode.OK,
            $$$"""{"receivedMessages":[{"ackId":"ack-1","deliveryAttempt":1,"message":{"messageId":"msg-1","data":"{{{data}}}"}}]}"""))
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/")
        })
        {
            PubSubMessageSource bomSource = new(bomHttp, new StaticGoogleTokenSource("synthetic-gcp-token"), subscription);
            IReadOnlyList<CloudMessage> messages = await bomSource.ReceiveAsync(5, ct);
            CloudMessage message = Assert.Single(messages);
            Assert.Equal("msg-1", message.Id);
            Assert.Equal("ack-1", message.Handle);
        }

        // Stalled response body after headers must abort within HttpClient.Timeout.
        using (HttpClient stalledHttp = new(new StalledBodyHandler())
        {
            BaseAddress = new Uri("https://pubsub.googleapis.com/"),
            Timeout = TimeSpan.FromMilliseconds(100)
        })
        {
            PubSubMessageSource stalledSource = new(stalledHttp, new StaticGoogleTokenSource("synthetic-gcp-token"), subscription);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stalledSource.ReceiveAsync(5, ct));
        }
    }

    [Fact]
    public void CloudAndSidecarSettings_RejectRelativeUrisAndControlCharacters()
    {
        CloudAgentSettings validCloud = new()
        {
            AgentId = "cloud-01",
            CollectorUrl = new Uri("https://collector.example.test/"),
            IngestToken = "synthetic-token-0123456789",
            Aws = new AwsQueueSettings
            {
                QueueUrl = new Uri("https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower"),
                Region = "ap-southeast-2",
                AccountId = "123456789012"
            },
            Gcp = new GcpSubscriptionSettings
            {
                Subscription = "projects/bower-prod/subscriptions/audit",
                Endpoint = new Uri("https://pubsub.googleapis.com/")
            }
        };
        validCloud.Validate();

        InvalidOperationException relCollector = Assert.Throws<InvalidOperationException>(
            () => (validCloud with { CollectorUrl = new Uri("/relative", UriKind.Relative) }).Validate());
        Assert.Contains("BOWER_COLLECTOR_URL", relCollector.Message, StringComparison.Ordinal);

        InvalidOperationException relGcp = Assert.Throws<InvalidOperationException>(
            () => (validCloud with { Gcp = validCloud.Gcp! with { Endpoint = new Uri("/pubsub", UriKind.Relative) } }).Validate());
        Assert.Contains("BOWER_GCP_PUBSUB_ENDPOINT", relGcp.Message, StringComparison.Ordinal);

        InvalidOperationException relAws = Assert.Throws<InvalidOperationException>(
            () => (validCloud with { Aws = validCloud.Aws! with { QueueUrl = new Uri("/sqs", UriKind.Relative) } }).Validate());
        Assert.Contains("BOWER_AWS_SQS_QUEUE_URL", relAws.Message, StringComparison.Ordinal);

        Assert.Throws<InvalidOperationException>(() => (validCloud with { AgentId = "cloud\r\n01" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validCloud with { Environment = "prod\0" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validCloud with { IngestToken = "tok en" }).Validate());

        SidecarSettings validSidecar = new()
        {
            SidecarId = "sidecar-01",
            CollectorUrl = new Uri("https://collector.example.test/"),
            IngestToken = "synthetic-token-0123456789"
        };
        validSidecar.Validate();

        InvalidOperationException relSidecar = Assert.Throws<InvalidOperationException>(
            () => (validSidecar with { CollectorUrl = new Uri("/relative", UriKind.Relative) }).Validate());
        Assert.Contains("BOWER_COLLECTOR_URL", relSidecar.Message, StringComparison.Ordinal);

        Assert.Throws<InvalidOperationException>(() => (validSidecar with { SidecarId = "sidecar\n01" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validSidecar with { Environment = "prod\t" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (validSidecar with { IngestToken = "tok\r\nen" }).Validate());
    }

    private sealed class StaticGoogleTokenSource(string token) : IGoogleAccessTokenSource
    {
        public Task<string> GetAccessTokenAsync(CancellationToken cancellationToken) => Task.FromResult(token);
    }

    private sealed class StalledBodyHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new StalledReadStream())
            });
    }

    private sealed class StalledReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class StaticCloudTokenProvider(string token) : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken) => ValueTask.FromResult(token);
    }

    private sealed class ThrowingBodyHandler(HttpStatusCode statusCode) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = new(statusCode)
            {
                Content = new StreamContent(new BrokenReadStream())
            };
            return Task.FromResult(response);
        }
    }

    private sealed class BrokenReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("broken body");
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("broken body"));
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class BomJsonHandler(HttpStatusCode statusCode, string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            byte[] payload = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(json)];
            HttpResponseMessage response = new(statusCode)
            {
                Content = new ByteArrayContent(payload)
            };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return Task.FromResult(response);
        }
    }
}
