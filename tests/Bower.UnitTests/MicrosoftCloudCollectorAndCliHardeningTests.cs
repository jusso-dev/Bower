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
    public async Task MicrosoftCloudHttpAndReaders_ClampHugeTimeoutRejectDuplicateNextPageAndMalformedPageUri()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        MicrosoftCloudInputOptions graphInput = new(
            "intune-1",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        // 1. Multi-day HttpClient.Timeout is clamped to 1 day and driven from the injected TimeProvider.
        ManualTimeProvider clock = new(DateTimeOffset.UtcNow);
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using (HttpClient longTimeoutClient = new(new HangingHandler(entered))
        {
            Timeout = TimeSpan.FromDays(20)
        })
        {
            MicrosoftCloudHttp http = new(longTimeoutClient, new FixedTokenProvider("synthetic-ms-token"), clock)
            {
                MaximumAttempts = 1
            };
            Task<MicrosoftCloudResponse> pending = http.SendAsync(
                HttpMethod.Get,
                new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                graphInput,
                "https://graph.microsoft.com/.default",
                "graph.microsoft.com",
                ct);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

            clock.Advance(TimeSpan.FromHours(23));
            Assert.False(pending.IsCompleted);

            clock.Advance(TimeSpan.FromHours(1));
            MicrosoftCloudException timedOut = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
                pending.WaitAsync(TimeSpan.FromSeconds(5), ct));
            Assert.Equal(MicrosoftCloudFailures.Unavailable, timedOut.Code);
        }

        // 2. Duplicate NextPageUri headers fail closed with ResponseInvalid.
        using (HttpClient dupHeaderClient = new(new DelegateHandler(_ =>
        {
            HttpResponseMessage message = new(HttpStatusCode.OK)
            {
                Content = new StringContent("[]", Encoding.UTF8, "application/json")
            };
            message.Headers.TryAddWithoutValidation("NextPageUri", "https://manage.office.com/api/v1.0/p1");
            message.Headers.TryAddWithoutValidation("NextPageUri", "https://manage.office.com/api/v1.0/p2");
            return message;
        })))
        {
            MicrosoftCloudHttp http = new(dupHeaderClient, new FixedTokenProvider("synthetic-ms-token"), TimeProvider.System);
            MicrosoftCloudException error = await Assert.ThrowsAsync<MicrosoftCloudException>(() => http.SendAsync(
                HttpMethod.Get,
                new Uri("https://manage.office.com/api/v1.0/11111111-1111-1111-1111-111111111111/activity/feed/subscriptions/content"),
                graphInput,
                "https://manage.office.com/.default",
                "manage.office.com",
                ct));
            Assert.Equal(MicrosoftCloudFailures.ResponseInvalid, error.Code);
        }

        // 3. Malformed or off-host stored page links fail closed with HostRefused (never raw UriFormatException).
        using HttpClient neverCalledClient = new(new DelegateHandler(_ => throw new InvalidOperationException("Should not be called.")));
        MicrosoftCloudHttp guardedHttp = new(neverCalledClient, new FixedTokenProvider("synthetic-ms-token"), TimeProvider.System);
        MicrosoftCloudSpan span = new(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow);

        MicrosoftCloudReader intuneReader = MicrosoftCloudReader.For(MicrosoftCloudKinds.IntuneAudit);
        foreach (string badPage in new[] { "not a uri", "https://evil.example.test/v1.0/audit" })
        {
            MicrosoftCloudException error = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
                intuneReader.ReadPageAsync(guardedHttp, graphInput, span, badPage, ct));
            Assert.Equal(MicrosoftCloudFailures.HostRefused, error.Code);
        }

        MicrosoftCloudInputOptions ppInput = new(
            "pp-1",
            MicrosoftCloudKinds.PowerPlatformActivity,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-power-platform", 0));
        PowerPlatformActivityReader ppReader = new();
        foreach (string badPage in new[] { "not a uri", "https://evil.example.test/api/v1.0/next" })
        {
            MicrosoftCloudException error = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
                ppReader.ReadListingPageAsync(guardedHttp, ppInput, span, badPage, ct));
            Assert.Equal(MicrosoftCloudFailures.HostRefused, error.Code);
        }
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

        Assert.Throws<ArgumentException>(() => MicrosoftCloudSourceConfigurationLoader.LoadFile("   "));
        Assert.Throws<ArgumentException>(() => MicrosoftCloudSourceConfigurationLoader.LoadFile("mscloud\0.json"));
        Assert.Throws<ArgumentException>(() => MicrosoftCloudSourceConfigurationLoader.LoadFile($"mscloud-{HighSurrogate}.json"));
        Assert.Throws<InvalidDataException>(() => MicrosoftCloudSourceConfigurationLoader.Parse(
            $"{{\"apiVersion\":\"bower.security/v1\",\"kind\":\"MicrosoftCloudSource\",\"inputs\":[{{\"id\":\"a{LowSurrogate}\"}}]}}"));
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

    [Fact]
    public async Task MicrosoftCloudHttp_BoundsHangingTokenAcquisition_AndRetriesAsUnavailable()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        MicrosoftCloudInputOptions input = new(
            "intune-hanging-token",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        // 1. All attempts hang on token acquisition -> bounded by request timeout, retries, then Unavailable.
        using (HttpClient http = new(new DelegateHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)))
        {
            Timeout = TimeSpan.FromMilliseconds(40)
        })
        {
            HangingTokenProvider hanging = new(hangCount: int.MaxValue);
            MicrosoftCloudHttp cloudHttp = new(http, hanging, TimeProvider.System, jitter: () => 0.0);
            MicrosoftCloudException error = await Assert.ThrowsAsync<MicrosoftCloudException>(() =>
                cloudHttp.SendAsync(
                    HttpMethod.Get,
                    new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                    input,
                    "https://graph.microsoft.com/.default",
                    "graph.microsoft.com",
                    ct));
            Assert.Equal(MicrosoftCloudFailures.Unavailable, error.Code);
            Assert.Equal(cloudHttp.MaximumAttempts, hanging.Calls);
        }

        // 2. First attempt hangs on token acquisition, second succeeds -> recovers cleanly.
        using (HttpClient http = new(new DelegateHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"value":[]}""", Encoding.UTF8, "application/json")
        }))
        {
            Timeout = TimeSpan.FromMilliseconds(40)
        })
        {
            HangingTokenProvider flaky = new(hangCount: 1);
            MicrosoftCloudHttp cloudHttp = new(http, flaky, TimeProvider.System, jitter: () => 0.0);
            using MicrosoftCloudResponse response = await cloudHttp.SendAsync(
                HttpMethod.Get,
                new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                input,
                "https://graph.microsoft.com/.default",
                "graph.microsoft.com",
                ct);
            Assert.Equal(2, flaky.Calls);
            Assert.Equal(JsonValueKind.Array, response.Document.RootElement.GetProperty("value").ValueKind);
        }
    }

    [Fact]
    public async Task MicrosoftCloudHttp_PropagatesCallerCancellationWhenTransportOrTokenThrowsAfterCancel()
    {
        MicrosoftCloudInputOptions input = new(
            "intune-cancel-check",
            MicrosoftCloudKinds.IntuneAudit,
            "11111111-1111-1111-1111-111111111111",
            new MicrosoftCloudRoute("microsoft-intune", 0));

        // 1. Token provider throws non-OCE after caller cancellation -> propagates OperationCanceledException, not Unauthorised.
        using (CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken))
        using (HttpClient http = new(new DelegateHandler(_ => new HttpResponseMessage(HttpStatusCode.OK))))
        {
            MicrosoftCloudHttp cloudHttp = new(http, new CancellingTokenProvider(cts), TimeProvider.System, jitter: () => 0.0);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                cloudHttp.SendAsync(
                    HttpMethod.Get,
                    new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                    input,
                    "https://graph.microsoft.com/.default",
                    "graph.microsoft.com",
                    cts.Token));
        }

        // 2. HTTP send throws HttpRequestException after caller cancellation -> propagates OperationCanceledException without retrying.
        using (CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken))
        using (HttpClient http = new(new DelegateHandler(_ =>
        {
            cts.Cancel();
            throw new HttpRequestException("aborted on cancellation");
        })))
        {
            MicrosoftCloudHttp cloudHttp = new(http, new FixedTokenProvider("synthetic-token"), TimeProvider.System, jitter: () => 0.0);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                cloudHttp.SendAsync(
                    HttpMethod.Get,
                    new Uri("https://graph.microsoft.com/v1.0/deviceManagement/auditEvents"),
                    input,
                    "https://graph.microsoft.com/.default",
                    "graph.microsoft.com",
                    cts.Token));
            Assert.Equal(0, cloudHttp.Counters(input.Id).Retries);
        }
    }

    private sealed class CancellingTokenProvider(CancellationTokenSource cts) : IMicrosoftCloudTokenProvider
    {
        public ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new InvalidOperationException("token transport aborted");
        }
    }

    private sealed class HangingTokenProvider(int hangCount) : IMicrosoftCloudTokenProvider
    {
        private int calls;
        public int Calls => calls;

        public async ValueTask<string> GetTokenAsync(
            MicrosoftCloudInputOptions input,
            string scope,
            bool forceRefresh,
            CancellationToken cancellationToken)
        {
            if (Interlocked.Increment(ref calls) <= hangCount)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            return "synthetic-recovered-token";
        }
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

    private sealed class HangingHandler(TaskCompletionSource entered) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        }
    }
}
