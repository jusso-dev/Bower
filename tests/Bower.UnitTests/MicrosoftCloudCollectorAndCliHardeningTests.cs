using System.Net;
using System.Text;
using System.Text.Json;
using Bower.Cli.Commands;
using Bower.Collector;
using Bower.Source.MicrosoftCloud;

namespace Bower.UnitTests;

public sealed class MicrosoftCloudCollectorAndCliHardeningTests
{
    private static readonly string HighSurrogate = ((char)0xD800).ToString();
    private static readonly string LowSurrogate = ((char)0xDC00).ToString();

    [Fact]
    public async Task MicrosoftCloudHttp_AcceptsExactLimitBomJsonAndRejectsSurrogateUri()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assert.False(MicrosoftCloudHttp.IsAllowed(
            new Uri($"https://graph.microsoft.com/v1.0/auditLogs/{HighSurrogate}"),
            "graph.microsoft.com"));

        byte[] baseJson = Encoding.UTF8.GetBytes("""{"value":[]}""");
        byte[] exactPayload = [.. baseJson, .. Enumerable.Repeat((byte)' ', 512 - baseJson.Length)];
        byte[] bomExact = [0xEF, 0xBB, 0xBF, .. exactPayload];
        byte[] bomOver = [.. bomExact, (byte)' '];

        MicrosoftCloudInputOptions input = new(
            "intune-1",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        int call = 0;
        using HttpClient client = new(new DelegateHandler(_ =>
        {
            call++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(call == 1 ? bomExact : bomOver)
            };
        }));

        MicrosoftCloudHttp http = new(client, new FixedTokenProvider("synthetic-ms-token"), TimeProvider.System)
        {
            MaximumResponseBytes = 512
        };

        using (MicrosoftCloudResponse ok = await http.SendAsync(
                   HttpMethod.Get,
                   new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                   input,
                   "https://graph.microsoft.com/.default",
                   "graph.microsoft.com",
                   ct))
        {
            Assert.Equal(JsonValueKind.Object, ok.Document.RootElement.ValueKind);
        }

        MicrosoftCloudException tooLarge = await Assert.ThrowsAsync<MicrosoftCloudException>(() => http.SendAsync(
            HttpMethod.Get,
            new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
            input,
            "https://graph.microsoft.com/.default",
            "graph.microsoft.com",
            ct));
        Assert.Equal(MicrosoftCloudFailures.ResponseTooLarge, tooLarge.Code);
    }

    [Fact]
    public void MicrosoftCloudConfigAndCursor_RejectUnpairedSurrogates()
    {
        string certPath = OperatingSystem.IsWindows() ? @"C:\\certs\\app\\uD800.pem" : "/etc/certs/app\\uD800.pem";
        string badPackJson = """
        {
          "apiVersion": "bower.security/v1",
          "kind": "MicrosoftCloudSource",
          "inputs": [
            {
              "id": "intune-1",
              "sourceKind": "intune-audit",
              "tenantId": "11111111-1111-1111-1111-111111111111",
              "route": { "pack": "microsoft-intune\uD800", "parser": 0 }
            }
          ]
        }
        """;
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(badPackJson));

        string badCertJson = $$"""
        {
          "apiVersion": "bower.security/v1",
          "kind": "MicrosoftCloudSource",
          "inputs": [
            {
              "id": "intune-1",
              "sourceKind": "intune-audit",
              "tenantId": "11111111-1111-1111-1111-111111111111",
              "route": { "pack": "microsoft-intune", "parser": 0 },
              "credential": {
                "clientId": "22222222-2222-2222-2222-222222222222",
                "certificatePath": "{{certPath}}"
              }
            }
          ]
        }
        """;
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(badCertJson));

        string badPageCursor = """{"schemaVersion":1,"sourceKind":"intune-audit","windowStart":"2026-12-01T00:00:00Z","windowEnd":"2026-12-01T01:00:00Z","page":"https://graph.microsoft.com/v1.0/\uD800"}""";
        Assert.Null(MicrosoftCloudCursor.Deserialize(badPageCursor, MicrosoftCloudKinds.IntuneAudit));

        string badBlobCursor = """{"schemaVersion":1,"sourceKind":"power-platform-activity","windowStart":"2026-12-01T00:00:00Z","windowEnd":"2026-12-01T01:00:00Z","pendingBlobs":["https://manage.office.com/api/v1.0/\uDC00"]}""";
        Assert.Null(MicrosoftCloudCursor.Deserialize(badBlobCursor, MicrosoftCloudKinds.PowerPlatformActivity));
    }

    [Fact]
    public void CollectorSettingsIdentityAndSettingsFile_RejectUnpairedSurrogates()
    {
        Assert.False(CollectorIdentityFile.IsValid($"collector-{HighSurrogate}"));
        Assert.False(CollectorIdentityFile.IsValid($"collector-{LowSurrogate}"));
        Assert.True(CollectorIdentityFile.IsValid("collector-edge-01"));

        Assert.Throws<InvalidOperationException>(() =>
            CollectorSettingsFile.Parse($"BOWER_COLLECTOR_ID=edge-{HighSurrogate}\n"));

        CollectorSettings baseline = new()
        {
            CollectorId = "collector-1",
            ListenUrl = "http://127.0.0.1:4319",
            QueuePath = "/tmp/queue.db",
            PolicyDirectory = "/tmp/policies"
        };

        Assert.Throws<InvalidOperationException>(() => (baseline with { CollectorId = $"edge-{HighSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseline with { Environment = $"prod-{LowSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseline with { StreamName = $"Custom-{HighSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseline with { PrivacyHmacKeyId = $"key-{LowSurrogate}" }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseline with { TapProducers = [$"tap-{HighSurrogate}"] }).Validate());
        Assert.Throws<InvalidOperationException>(() => (baseline with { OriginProducers = [$"orig-{LowSurrogate}"] }).Validate());
    }

    [Fact]
    public void CliOptionsAndTapTop_RejectUnpairedSurrogatesAndEnforcePostBomStatusLimit()
    {
        Assert.Throws<ArgumentException>(() =>
            CliOptions.ValidateEndpointUrl($"https://collector.example.com/{HighSurrogate}", "--collector"));
        Assert.Throws<ArgumentException>(() =>
            TapAndTopCommands.BuildTapQuery(["--source", $"app-{HighSurrogate}"]));
        Assert.Throws<ArgumentException>(() =>
            TapAndTopCommands.BuildTapQuery(["--event-type", $"auth_{LowSurrogate}"]));

        byte[] baseJson = Encoding.UTF8.GetBytes("""{"ok":true}""");
        byte[] exactPayload = [.. baseJson, .. Enumerable.Repeat((byte)' ', 256 - baseJson.Length)];
        byte[] bomExact = [0xEF, 0xBB, 0xBF, .. exactPayload];
        using (JsonDocument doc = TapAndTopCommands.ParseStatusJson(bomExact, 256))
        {
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
        }

        Assert.Throws<InvalidDataException>(() => TapAndTopCommands.ParseStatusJson([.. bomExact, (byte)' '], 256));
    }

    private sealed class FixedTokenProvider(string token) : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(token);
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
