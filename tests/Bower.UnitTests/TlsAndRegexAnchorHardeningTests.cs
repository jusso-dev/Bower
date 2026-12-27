using System.Net;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using Bower.Agent.Cloud;
using Bower.Agent.Docker;
using Bower.Cli.Commands;
using Bower.Collector;
using Bower.Management.Api;
using Bower.Output.AzureLogsIngestion;
using Bower.Source.Aws;
using Bower.Source.MicrosoftCloud;
using Bower.Source.WindowsEventLog;

namespace Bower.UnitTests;

public sealed class TlsAndRegexAnchorHardeningTests
{
    [Fact]
    public void HttpHandlers_EnforceTls12AndTls13()
    {
        using SocketsHttpHandler cliHandler = CliOptions.CreateDefaultHandler();
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, cliHandler.SslOptions.EnabledSslProtocols);
        Assert.Equal(TimeSpan.FromMinutes(10), cliHandler.PooledConnectionLifetime);
        Assert.True(cliHandler.UseProxy);

        using SocketsHttpHandler msCloudHandler = MicrosoftCloudRoutes.CreateHttpHandler();
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, msCloudHandler.SslOptions.EnabledSslProtocols);
    }

    [Theory]
    [InlineData("http://127.0.0.1:4319/", false)]
    [InlineData("http://bower-collector:4319/", false)]
    [InlineData("https://127.0.0.1:4319/", false)]
    [InlineData("https://localhost:4319/", false)]
    [InlineData("https://collector.example.test:4319/", true)]
    public void HttpHandlers_DisableProxyForCleartextAndLoopbackEndpoints(string rawUrl, bool expectedUseProxy)
    {
        Uri endpoint = new(rawUrl);

        using SocketsHttpHandler cli = CliOptions.CreateDefaultHandler(endpoint);
        Assert.Equal(expectedUseProxy, cli.UseProxy);
        Assert.False(cli.AllowAutoRedirect);

        using SocketsHttpHandler sidecar = SidecarSettings.CreateCollectorHandler(endpoint);
        Assert.Equal(expectedUseProxy, sidecar.UseProxy);
        Assert.False(sidecar.AllowAutoRedirect);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, sidecar.SslOptions.EnabledSslProtocols);

        using SocketsHttpHandler cloud = CloudAgentSettings.CreateHttpHandler(endpoint);
        Assert.Equal(expectedUseProxy, cloud.UseProxy);
        Assert.False(cloud.AllowAutoRedirect);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, cloud.SslOptions.EnabledSslProtocols);

        using SocketsHttpHandler durable = HttpDurableIngestClient.CreateHttpHandler(endpoint);
        Assert.Equal(expectedUseProxy, durable.UseProxy);
        Assert.False(durable.AllowAutoRedirect);

        using SocketsHttpHandler canary = SetupEvidenceClientFactory.CreateHttpHandler(endpoint);
        Assert.Equal(expectedUseProxy, canary.UseProxy);
        Assert.Equal(!expectedUseProxy, SetupEvidenceClientFactory.UsesDirectCollectorClient(endpoint));

        using SocketsHttpHandler azure = AzureLogsIngestionOutput.CreateHttpHandler(endpoint);
        Assert.Equal(expectedUseProxy, azure.UseProxy);
        Assert.False(azure.AllowAutoRedirect);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, azure.SslOptions.EnabledSslProtocols);
    }

    [Fact]
    public async Task AwsAndMicrosoftCloudParsers_RejectDuplicateJsonProperties()
    {
        AwsQueueMessageParser queueParser = new(new AwsQueueOptions { SourceId = "aws-dup-test" });
        const string dupQueueBody = """{"detail-type":"AWS API Call via CloudTrail","detail-type":"GuardDuty Finding","detail":{}}""";
        Assert.Throws<AwsTelemetryMalformedRecordException>(() => queueParser.Parse(dupQueueBody, TestEvents.Now));

        AwsSecurityEventMapper mapper = new(new AwsSourceOptions
        {
            SourceId = "aws-dup-mapper",
            Kind = AwsTelemetrySourceKind.CloudTrail
        });
        const string dupRecord = """{"eventName":"ConsoleLogin","eventName":"AssumeRole","eventSource":"signin.amazonaws.com"}""";
        Assert.Throws<JsonException>(() => mapper.MapJsonDocument(dupRecord, TestEvents.Now));

        using HttpClient dupClient = new(new StaticResponseHandler(
            HttpStatusCode.OK,
            """{"value":[],"value":[]}"""));
        MicrosoftCloudHttp msHttp = new(
            dupClient,
            new StaticTokenProvider("synthetic-token"),
            new FakeClock(TestEvents.Now))
        {
            MaximumAttempts = 1
        };
        MicrosoftCloudInputOptions input = new(
            "ms-dup",
            MicrosoftCloudKinds.IntuneAudit,
            "00000000-0000-0000-0000-000000000001",
            new MicrosoftCloudRoute("microsoft-intune", 0));
        MicrosoftCloudException ex = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
            msHttp.SendAsync(
                HttpMethod.Get,
                new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                input,
                "https://graph.microsoft.com/.default",
                "graph.microsoft.com",
                TestContext.Current.CancellationToken));
        Assert.Equal(MicrosoftCloudFailures.ResponseInvalid, ex.Code);
    }

    private sealed class StaticResponseHandler(HttpStatusCode status, string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
    }

    private sealed class StaticTokenProvider(string token) : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(token);
    }

    [Fact]
    public async Task CanaryEmit_StampsTimeGeneratedFromTimeProvider()
    {
        DateTimeOffset fixedNow = new(2026, 12, 28, 10, 15, 0, TimeSpan.Zero);
        FakeClock clock = new(fixedNow);
        string? capturedBody = null;
        using CapturingHandler handler = new(body => capturedBody = body);
        using StringWriter output = new();

        int exit = await CanaryCommands.EmitAsync(
            ["--endpoint", "http://127.0.0.1:4319"],
            handler,
            output,
            _ => null,
            clock);

        Assert.Equal(0, exit);
        Assert.NotNull(capturedBody);
        using JsonDocument doc = JsonDocument.Parse(capturedBody);
        Assert.Equal(fixedNow, doc.RootElement.GetProperty("timeGenerated").GetDateTimeOffset());
    }

    private sealed class CapturingHandler(Action<string> onBody) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            onBody(await request.Content!.ReadAsStringAsync(cancellationToken));
            return new HttpResponseMessage(HttpStatusCode.Accepted)
            {
                Content = new StringContent("""{"queued":true}""", Encoding.UTF8, "application/json")
            };
        }
    }

    [Fact]
    public void WecAndCloudRegexes_RejectTrailingNewlineBypass()
    {
        WindowsEventSubscriptionOptions subscription = new(
            "security-logon",
            "Security",
            [4624, 4625],
            "windows-security-logon",
            0);

        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            subscription,
            new WecSubscriptionOptions(SubscriptionId: "bower-wec\n")));

        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            subscription,
            new WecSubscriptionOptions(AllowedSourceDomainComputers: WecSubscription.DefaultDomainComputers + "\n")));

        Assert.Throws<ArgumentException>(() => WecSubscription.Generate(
            subscription,
            new WecSubscriptionOptions(IssuerCaThumbprints: ["0123456789abcdef0123456789abcdef01234567\n"])));

        Assert.Throws<InvalidOperationException>(() => CloudAgentSettings.FromEnvironment(name => name switch
        {
            "BOWER_COLLECTOR_URL" => "http://127.0.0.1:4319",
            "BOWER_GCP_PUBSUB_SUBSCRIPTION" => "projects/my-security-proj/subscriptions/audit-sub\n",
            _ => null
        }));
    }
}
