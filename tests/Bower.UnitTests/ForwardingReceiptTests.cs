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

    private sealed class Handler(string type, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent(body, Encoding.UTF8, type) });
    }
}
