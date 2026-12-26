using System.Net;
using System.Text;
using System.Text.Json;
using Bower.Forwarding;

namespace Bower.UnitTests;

public sealed class ForwardingReceiptTests
{
    internal static HttpResponseMessage Ready() => Json(HttpStatusCode.OK, """{"status":"ready"}""");

    internal static HttpResponseMessage Receipt(string body, HttpStatusCode status)
    {
        if (status is not (HttpStatusCode.OK or HttpStatusCode.Accepted or HttpStatusCode.UnprocessableEntity)) return new HttpResponseMessage(status);
        using JsonDocument sent = JsonDocument.Parse(body);
        return Json(status, JsonSerializer.Serialize(new
        {
            eventId = sent.RootElement.GetProperty("eventId").GetString(),
            decision = status == HttpStatusCode.UnprocessableEntity ? "reject" : "accept",
            queued = status == HttpStatusCode.Accepted,
            duplicate = status == HttpStatusCode.OK
        }));
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    [Theory]
    [InlineData("text/html", "<h1>maintenance</h1>", SendOutcome.InvalidReceipt)]
    [InlineData("application/json", """{"eventId":"other","decision":"accept","queued":true}""", SendOutcome.InvalidReceipt)]
    [InlineData("application/json", """{"eventId":"x","decision":"accept","queued":false}""", SendOutcome.InvalidReceipt)]
    [InlineData("application/json", """{"eventId":"x","decision":"accept","suppressed":true}""", SendOutcome.Accepted)]
    [InlineData("application/json", """{"eventId":"x","decision":"redactandaccept","delivered":true}""", SendOutcome.Accepted)]
    [InlineData("application/json", """{"eventId":"x","decision":"accept","queued":true,"duplicate":true}""", SendOutcome.InvalidReceipt)]
    [InlineData("application/json", """{"eventId":"x","decision":"accept","queued":true,"duplicate":"true"}""", SendOutcome.InvalidReceipt)]
    public async Task RequiresMatchingReceipt(string mediaType, string body, SendOutcome expected)
    {
        using HttpClient http = new(new Handler(mediaType, body)) { BaseAddress = new Uri("https://collector.invalid/") };
        Assert.Equal(expected, await new CollectorClient(http, null).SendAsync("""{"eventId":"x"}""", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task CollectorClient_DrainsBoundedErrorBodyForConnectionReuse()
    {
        TrackingStream stream = new(Encoding.UTF8.GetBytes("""{"error":"busy"}"""));
        using HttpClient http = new(new StreamHandler(HttpStatusCode.ServiceUnavailable, stream))
        {
            BaseAddress = new Uri("https://collector.invalid/")
        };

        SendOutcome outcome = await new CollectorClient(http, null).SendAsync(
            """{"eventId":"x"}""", TestContext.Current.CancellationToken);

        Assert.Equal(SendOutcome.RetryLater, outcome);
        Assert.True(stream.DrainedToEnd);
    }

    [Fact]
    public async Task CollectorClient_ValidatesArgumentsOriginHeaderAndHandlesInfiniteClientTimeout()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        Assert.Throws<ArgumentNullException>(() => new CollectorClient(null!, null));

        using HttpClient http = new(new Handler("application/json", """{"eventId":"x","decision":"accept","queued":true}"""))
        {
            BaseAddress = new Uri("https://collector.invalid/"),
            Timeout = Timeout.InfiniteTimeSpan
        };
        CollectorClient client = new(http, null);

        await Assert.ThrowsAsync<ArgumentNullException>(() => client.SendAsync(null!, cancellation));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.SendAsync("""{"eventId":"x"}""", "cloudwatch-logs\r\nX-Injected: 1", cancellation));

        Assert.Equal(SendOutcome.Accepted, await client.SendAsync("""{"eventId":"x"}""", cancellation));

        string deepJson = new string('{', 24) + new string('}', 24);
        using HttpClient deepHttp = new(new Handler("application/json", deepJson))
        {
            BaseAddress = new Uri("https://collector.invalid/")
        };
        Assert.Equal(
            SendOutcome.InvalidReceipt,
            await new CollectorClient(deepHttp, null).SendAsync("""{"eventId":"x"}""", cancellation));
    }

    private sealed class StreamHandler(HttpStatusCode status, Stream body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = new StreamContent(body) });
    }

    private sealed class TrackingStream(byte[] bytes) : MemoryStream(bytes)
    {
        public bool DrainedToEnd { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await base.ReadAsync(buffer, cancellationToken);
            if (read == 0)
            {
                DrainedToEnd = true;
            }

            return read;
        }
    }

    private sealed class Handler(string type, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent(body, Encoding.UTF8, type) });
    }
}
