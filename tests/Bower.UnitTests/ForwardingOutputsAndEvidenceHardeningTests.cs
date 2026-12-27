using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Abstractions;
using Bower.Evidence;
using Bower.Forwarding;
using Bower.Output.AmaSpool;
using Bower.Output.AmaSyslog;
using Bower.Output.Http;
using Bower.Output.S3;

namespace Bower.UnitTests;

public sealed class ForwardingOutputsAndEvidenceHardeningTests
{
    [Fact]
    public async Task OriginHeader_AndCollectorClient_RejectControlNonAsciiSurrogatesAndDuplicateSentEventId()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        string[] trusted = ["cloud-forwarder"];

        // Raw CR/LF around delimiters must not be silently stripped by TrimEntries.
        Assert.Null(OriginHeader.Read("cloudwatch-logs\r\n; logGroup=a; logStream=b", "cloud-forwarder", trusted));
        Assert.Null(OriginHeader.Read("cloudwatch-logs; logGroup=a\t; logStream=b", "cloud-forwarder", trusted));
        // Unpaired UTF-16 surrogates in decoded values fail closed.
        Assert.Null(OriginHeader.Read("cloudwatch-logs; logGroup=grp\uD800; logStream=b", "cloud-forwarder", trusted));

        using StubHandler handler = new(_ => new HttpResponseMessage(HttpStatusCode.Accepted)
        {
            Content = new StringContent(
                """{"eventId":"evt-2","decision":"accept"}""",
                Encoding.UTF8,
                "application/json")
        });
        using HttpClient http = new(handler) { BaseAddress = new Uri("https://collector.example.test/") };
        CollectorClient client = new(http, "valid-token");

        // Non-ASCII origin header fails fast instead of retrying forever on HttpRequestException.
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.SendAsync("""{"eventId":"evt-1"}""", "cloudwatch-logs; logGroup=caf\u00e9; logStream=s", cancellationToken));

        // Duplicate eventId in sent JSON returns InvalidReceipt instead of trusting ambiguous receipt.
        SendOutcome dupOutcome = await client.SendAsync(
            """{"eventId":"evt-1","eventId":"evt-2"}""",
            cancellationToken);
        Assert.Equal(SendOutcome.InvalidReceipt, dupOutcome);
    }

    [Fact]
    public async Task RelayOutput_RejectsSurrogateCollectorIdAndDeadLettersNullPayload()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using HttpClient badClient = new() { BaseAddress = new Uri("https://relay.example.test/") };
        Assert.Throws<ArgumentException>(() => new RelayOutput(badClient, "collector-\uD800"));

        using StubHandler handler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"schemaVersion":1,"relayId":"relay-1","ledger":{"sequence":1,"hash":"sha256:00"},"results":[]}""", Encoding.UTF8, "application/json")
        });
        using HttpClient okClient = new(handler) { BaseAddress = new Uri("https://relay.example.test/") };
        using RelayOutput output = new(okClient, "edge-01");

        DeliveryResult result = await output.DeliverAsync(
            [new QueuedEvent("null-payload", "sha256:null", null!, TestEvents.Now)],
            cancellationToken);
        DeliveryFailure failure = Assert.Single(result.Failures);
        Assert.Equal("null-payload", failure.EventId);
        Assert.Equal("payload-invalid-json", failure.Code);
        Assert.False(failure.IsRetryable);
    }

    [Fact]
    public async Task Outputs_RejectControlEndpointsSurrogatesAndNullPayloads()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;

        // HttpOutputOptions rejects control characters in Endpoint.OriginalString and surrogate Id.
        Assert.False(HttpOutputOptions.IsValidEndpoint(new Uri("https://splunk.example.test:8088/\tservices/collector"), allowInsecureLoopback: false));
        Assert.Throws<ArgumentException>(() => new HttpOutputOptions
        {
            Id = "http-\uD800",
            Endpoint = new Uri("https://splunk.example.test:8088/services/collector"),
            HecHost = "collector-01"
        }.Validate());

        // S3ObjectLayout.Plan dead-letters null payload without throwing ArgumentNullException.
        (IReadOnlyList<S3PlannedObject> objects, IReadOnlyList<DeliveryFailure> rejected) = S3ObjectLayout.Plan(
            [new QueuedEvent("s3-null", "sha256:null", null!, TestEvents.Now)],
            "bower",
            "collector-01",
            S3OutputOptions.DefaultMaximumObjectBytes,
            S3OutputOptions.DefaultMaximumObjectEvents,
            gzip: true);
        Assert.Empty(objects);
        Assert.Equal(S3ObjectLayout.InvalidJsonCode, Assert.Single(rejected).Code);

        // AmaSpoolOptions rejects unpaired surrogates.
        using TemporaryDirectory temp = new();
        Assert.Throws<ArgumentException>(() => new AmaSpoolOutput(new AmaSpoolOptions
        {
            Id = "ama-\uD800",
            CollectorId = "collector-01",
            StreamName = "Custom-BowerSecurity",
            ActiveDirectory = Path.Combine(temp.Path, "active"),
            ReadyDirectory = Path.Combine(temp.Path, "ready")
        }));

        // AmaSyslogOutput rejects surrogate Id and dead-letters null payload.
        Assert.Throws<ArgumentException>(() => new AmaSyslogOutput(new AmaSyslogOutputOptions
        {
            Id = "syslog-\uD800",
            SocketPath = "/tmp/nonexistent-bower.sock"
        }));

        using AmaSyslogOutput syslog = new(new AmaSyslogOutputOptions
        {
            Id = "ama-syslog",
            SocketPath = "/tmp/nonexistent-bower.sock"
        });
        DeliveryResult syslogResult = await syslog.DeliverAsync(
            [new QueuedEvent("syslog-null", "sha256:null", null!, TestEvents.Now)],
            cancellationToken);
        DeliveryFailure syslogFailure = Assert.Single(syslogResult.Failures);
        Assert.Equal(AmaSyslogOutput.InvalidPayloadCode, syslogFailure.Code);
        Assert.False(syslogFailure.IsRetryable);
    }

    [Fact]
    public async Task Evidence_RejectsControlCollectorUrlBlankOrSurrogateOptionsAndValidatesQueryInputs()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        EvidenceRunner runner = new(new StubCanarySender(), query: null, arm: null);

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test/\tpath") },
            cancellationToken));

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test"), ApplicationName = "   " },
            cancellationToken));

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test"), Environment = "prod-\uD800" },
            cancellationToken));

        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(
            new EvidenceOptions { CollectorUrl = new Uri("https://collector.example.test"), WorkspaceId = "ws-\uD800" },
            cancellationToken));

        using HttpClient http = new(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        StaticTokenCredential credential = new();
        LogAnalyticsQueryClient queryClient = new(http, credential);
        await Assert.ThrowsAsync<ArgumentException>(() => queryClient.QueryAsync("ws-\uD800", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => queryClient.QueryAsync("ws-1", "BowerSecurity_CL | where x == '\uD800'", TimeSpan.FromMinutes(5), cancellationToken));

        ArmReader arm = new(http, credential);
        await Assert.ThrowsAsync<ArgumentException>(() => arm.GetAsync("/subscriptions/sub-1/resourceGroups/rg-\uD800", "2025-07-01", cancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => arm.GetAsync("/subscriptions/sub-1/resourceGroups/rg", "2025-\uD800", cancellationToken));
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private sealed class StubCanarySender : ICanarySender
    {
        public Task<(int Status, JsonObject? Body)> SendAsync(Uri collector, string? token, string json, CancellationToken cancellationToken) =>
            Task.FromResult<(int, JsonObject?)>((202, null));
    }

    private sealed class StaticTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}
