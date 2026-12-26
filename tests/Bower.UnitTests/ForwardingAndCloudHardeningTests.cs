using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Bower.Abstractions;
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

        // UTF-8 BOM-prefixed JSON receipt is parsed cleanly.
        using (HttpClient bomHttp = new(new BomJsonHandler(
            HttpStatusCode.Accepted,
            """{"eventId":"evt-bom","decision":"accept","queued":true}"""))
        {
            BaseAddress = new Uri("http://127.0.0.1:4319/")
        })
        {
            CollectorClient bomClient = new(bomHttp, "synthetic-token");
            SendOutcome outcome = await bomClient.SendAsync("""{"eventId":"evt-bom"}""", ct);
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
