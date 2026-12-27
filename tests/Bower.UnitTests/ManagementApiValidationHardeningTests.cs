using System.Net;
using System.Text;
using Bower.Management.Api;
using Bower.Pipeline;
using Microsoft.Extensions.Configuration;

namespace Bower.UnitTests;

public sealed class ManagementApiValidationHardeningTests
{
    private static readonly string HighSurrogate = ((char)0xD800).ToString();
    private static readonly string LowSurrogate = ((char)0xDC00).ToString();
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public void AlertNotificationOptions_RejectsUnpairedSurrogatesInSmtpSettings()
    {
        IConfiguration badHost = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = $"smtp-{HighSurrogate}.example.com",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.com",
                [AlertNotificationOptions.EmailToSetting] = "soc@example.com"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badHost));

        IConfiguration badFrom = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.com",
                [AlertNotificationOptions.EmailFromSetting] = $"alerts-{LowSurrogate}@example.com",
                [AlertNotificationOptions.EmailToSetting] = "soc@example.com"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badFrom));

        IConfiguration badRecipient = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.com",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.com",
                [AlertNotificationOptions.EmailToSetting] = $"soc-{HighSurrogate}@example.com"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badRecipient));
    }

    [Fact]
    public async Task CustomLogSampleReader_RejectsUnpairedSurrogateServerPath()
    {
        using TemporaryDirectory directory = new();
        await Assert.ThrowsAsync<CustomLogInputException>(() => CustomLogSampleReader.ReadAsync(
            new CustomLogInput(null, Path.Combine(directory.Path, $"sample-{HighSurrogate}.log")),
            directory.Path,
            Cancellation));
    }

    [Fact]
    public async Task DurableIngestClient_AcceptsExactLimitBomResponseAndRejectsSurrogateReason()
    {
        byte[] baseJson = Encoding.UTF8.GetBytes("""{"queueName":"bower-ingest","activeMessages":1,"deadLetterMessages":0,"scheduledMessages":0,"reasonCounts":[],"items":[]}""");
        int pad = HttpDurableIngestClient.MaximumResponseBytes - baseJson.Length;
        byte[] bomExact = [0xEF, 0xBB, 0xBF, .. baseJson, .. Enumerable.Repeat((byte)' ', pad)];
        byte[] bomOver = [.. bomExact, (byte)' '];

        int call = 0;
        using HttpClient httpClient = new(new DelegateHandler(_ =>
        {
            call++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(call == 1 ? bomExact : bomOver)
            };
        }));

        using HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://durable.example.com/"),
            audience: null,
            credential: null,
            httpClient: httpClient);

        DurableIngestDeadLetterResponse ok = await client.GetDeadLettersAsync(10, Cancellation);
        Assert.True(ok.Configured);
        Assert.Equal("bower-ingest", ok.QueueName);

        await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => client.GetDeadLettersAsync(10, Cancellation));

        await Assert.ThrowsAsync<ArgumentException>(() => client.ReplayDeadLettersAsync(
            new DurableIngestReplayRequest(null, $"bad-{HighSurrogate}", 10, "Valid operator justification."),
            TestEvents.Now,
            Cancellation));
    }

    [Fact]
    public async Task ManagementStore_RejectsUnpairedSurrogatesInAlertMuteAndEndpointControlText()
    {
        using TemporaryDirectory directory = new();
        ManagementStore store = new(Path.Combine(directory.Path, "management.db"));
        await store.InitializeAsync(Cancellation);

        await Assert.ThrowsAsync<ArgumentException>(() => store.MuteAlertAsync(
            "not-sending",
            $"collector-{HighSurrogate}",
            60,
            "Planned maintenance window",
            "op-1",
            "Alex",
            TestEvents.Now,
            Cancellation));

        await Assert.ThrowsAsync<ArgumentException>(() => store.CreateProducerScopeAsync(
            new ProducerScopeRequest(
                $"prod-{LowSurrogate}",
                "producer-a",
                "billing",
                "production",
                "Valid approval reason"),
            "op-1",
            "Alex",
            TestEvents.Now,
            Cancellation));
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
