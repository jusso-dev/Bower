using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Azure.Core;
using Bower.Management.Api;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Bower.UnitTests;

public sealed class ManagementApiSurrogateAndBomHardeningTests
{
    [Fact]
    public void CollectorEnrolment_ReturnsMalformedForEscapedLoneSurrogatesInAssertionJson()
    {
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);
        string dummySig = Base64Url.EncodeToString(new byte[64]);

        foreach (string badPayload in new[]
        {
            """{"kind":"\uD800","collectorId":"edge-01","credentialId":"0123456789abcdef","issuedAt":"2026-12-27T12:00:00Z","expiresAt":"2026-12-27T12:05:00Z","nonce":"0123456789abcdef0123456789abcdef"}""",
            """{"\uD800":"x","kind":"bower.collector.assertion.v1","collectorId":"edge-01","credentialId":"0123456789abcdef","issuedAt":"2026-12-27T12:00:00Z","expiresAt":"2026-12-27T12:05:00Z"}"""
        })
        {
            string assertion = $"bwc1.{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(badPayload))}.{dummySig}";
            string? refusal = CollectorEnrolment.TryReadAssertion(assertion, now, out CollectorAssertion? parsed);
            Assert.Equal(CredentialRefusals.Malformed, refusal);
            Assert.Null(parsed);
        }
    }

    [Fact]
    public async Task DurableIngestClient_MapsEscapedLoneSurrogateResponsesToUnavailable()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

        using (HttpClient listHttp = new(new StaticJsonHandler(
            HttpStatusCode.OK,
            """{"queueName":"\uD800","activeMessages":0,"deadLetterMessages":0,"scheduledMessages":0,"reasonCounts":[],"items":[]}""")))
        using (HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"),
            audience: null,
            credential: null,
            httpClient: listHttp))
        {
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => client.GetDeadLettersAsync(10, ct));
        }

        using (HttpClient replayHttp = new(new StaticJsonHandler(
            HttpStatusCode.OK,
            """{"\uD800":1,"replayed":0,"skipped":0,"replayedSequenceNumbers":[]}""")))
        using (HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"),
            audience: null,
            credential: null,
            httpClient: replayHttp))
        {
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => client.ReplayDeadLettersAsync(
                new DurableIngestReplayRequest([1], null, 1, "Synthetic audit justification"),
                now,
                ct));
        }
    }

    [Fact]
    public async Task AlertNotificationAndSetupCanary_AcceptExactLimitBomFiles_AndRejectOverLimit()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();

        // AlertNotificationOptions accepts an exact 4096-byte secret password with a 3-byte UTF-8 BOM.
        string exactPassword = new('p', 4096);
        string exactBomPasswordPath = Path.Combine(directory.Path, "smtp-exact-bom.pw");
        File.WriteAllBytes(exactBomPasswordPath, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(exactPassword)]);

        string overLimitPasswordPath = Path.Combine(directory.Path, "smtp-over.pw");
        File.WriteAllBytes(overLimitPasswordPath, Encoding.ASCII.GetBytes(exactPassword + "x"));

        IConfiguration okConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                [AlertNotificationOptions.EmailUsernameSetting] = "alerts",
                [AlertNotificationOptions.EmailPasswordFileSetting] = exactBomPasswordPath
            })
            .Build();
        AlertNotificationOptions loaded = AlertNotificationOptions.FromConfiguration(okConfig);
        Assert.Equal(exactPassword, loaded.EmailPassword);

        IConfiguration overConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                [AlertNotificationOptions.EmailUsernameSetting] = "alerts",
                [AlertNotificationOptions.EmailPasswordFileSetting] = overLimitPasswordPath
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(overConfig));

        // SetupCanaryOptions.ReadBoundedFileAsync accepts an exact-limit token with a 3-byte UTF-8 BOM and rejects limit + 1.
        string exactToken = new('t', SetupCanaryOptions.MaximumTokenBytes);
        string exactBomTokenPath = Path.Combine(directory.Path, "canary-exact-bom.token");
        File.WriteAllBytes(exactBomTokenPath, [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(exactToken)]);

        string overTokenPath = Path.Combine(directory.Path, "canary-over.token");
        File.WriteAllBytes(overTokenPath, Encoding.ASCII.GetBytes(exactToken + "x"));

        string readToken = await SetupCanaryOptions.ReadBoundedFileAsync(
            exactBomTokenPath,
            SetupCanaryOptions.MaximumTokenBytes,
            ct);
        Assert.Equal(exactToken, readToken);

        await Assert.ThrowsAsync<InvalidDataException>(() => SetupCanaryOptions.ReadBoundedFileAsync(
            overTokenPath,
            SetupCanaryOptions.MaximumTokenBytes,
            ct));
    }

    [Fact]
    public async Task ManagementStore_RejectsControlAndSurrogateText_AndSafelyEscapesOnboardingSnippets()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 13, 0, 0, TimeSpan.Zero);
        using TemporaryDirectory directory = new();
        ManagementStore store = new(Path.Combine(directory.Path, "mgmt.db"));
        await store.InitializeAsync(ct);

        string loneHigh = "\uD800";

        // Collector registration rejects control chars and unpaired surrogates via ValidText.
        await Assert.ThrowsAsync<ArgumentException>(() => store.RegisterAsync(
            new CollectorRegistration("edge-01", "host\n01", "prod", "1.0", "cfg", "pol", [], []),
            "principal-1", now, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.RegisterAsync(
            new CollectorRegistration("edge-01", $"host{loneHigh}", "prod", "1.0", "cfg", "pol", [], []),
            "principal-1", now, ct));

        // Valid registration + approval, then heartbeat rejects control chars in LastErrorCode.
        await store.RegisterAsync(
            new CollectorRegistration("edge-01", "host-01", "prod", "1.0", "cfg", "pol", [], []),
            "principal-1", now, ct);
        await store.DecideAsync("edge-01", CollectorStatus.Approved, "approved", "Valid approval", "admin-1", "Admin", now, ct);
        await Assert.ThrowsAsync<ArgumentException>(() => store.ExchangeHeartbeatAsync(
            "edge-01",
            new CollectorHeartbeat(
                "1.0", "cfg", "pol", 0, "degraded", [],
                [new OutputReport("sentinel", "azure-logs-ingestion", "degraded", null, $"err{loneHigh}")],
                []),
            "principal-1", now.AddMinutes(1), ct));

        // Alert mute rejects control chars and unpaired surrogates via RequireText.
        await Assert.ThrowsAsync<ArgumentException>(() => store.MuteAlertAsync(
            AlertCatalogue.Entries[0].ConditionId, null, 60, "Reason\nwith-newline", "op-1", "Operator", now, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.MuteAlertAsync(
            AlertCatalogue.Entries[0].ConditionId, null, 60, $"Reason{loneHigh}", "op-1", "Operator", now, ct));

        // Enrolment token rejects control chars and unpaired surrogates in optional CollectorId.
        await Assert.ThrowsAsync<ArgumentException>(() => store.CreateEnrolmentTokenAsync(
            new EnrolmentTokenRequest("prod", "Valid reason", $"edge{loneHigh}", 24),
            "admin-1", "Admin", now, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.CreateEnrolmentTokenAsync(
            new EnrolmentTokenRequest("prod", "Valid reason", "edge\r\n01", 24),
            "admin-1", "Admin", now, ct));

        // Onboarding snippets escape quotes and backslashes for C# and JSON/POSIX shell.
        ProducerScopeRecord created = await store.CreateProducerScopeAsync(
            new ProducerScopeRequest("prod", "app-producer", "o'brien\"app\\v1", "prod'env", "Onboard tricky app"),
            "op-1", "Operator", now, ct);
        ProducerScopeOnboardingKit? kit = await store.BuildProducerScopeOnboardingKitAsync(created.Id, ct);
        Assert.NotNull(kit);
        Assert.Contains("options.ApplicationName = \"o'brien\\\"app\\\\v1\";", kit.DotNetSnippet, StringComparison.Ordinal);
        Assert.Contains("o\\u0027brien\\u0022app\\\\v1", kit.CurlSnippet, StringComparison.Ordinal);
        Assert.Contains("prod\\u0027env", kit.CurlSnippet, StringComparison.Ordinal);
        Assert.DoesNotContain("o'brien", kit.CurlSnippet, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DurableIngestTeamsWebhookAndSetupCanary_UseInjectedClockAndRejectSurrogatePaths()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 13, 30, 0, TimeSpan.Zero);
        ManualTimeProvider clock = new(now);
        string loneHigh = "\uD800";

        // Programmatic URI with lone surrogate rejected by HttpDurableIngestClient.Create and TeamsWebhookAlertChannel.
        Assert.Throws<InvalidOperationException>(() => HttpDurableIngestClient.Create(
            new Uri($"https://bower-fn.example.test/{loneHigh}"), null, null));

        using HttpClient slowIngestHttp = new(new HangingHandler()) { Timeout = TimeSpan.FromSeconds(5) };
        using HttpDurableIngestClient ingestClient = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"), null, null, slowIngestHttp, clock: clock);
        Task<DurableIngestDeadLetterResponse> ingestTask = ingestClient.GetDeadLettersAsync(10, ct);
        clock.Advance(TimeSpan.FromSeconds(6));
        await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => ingestTask);

        // TeamsWebhookAlertChannel rejects lone surrogate URI and honours injected TimeProvider deadline.
        TeamsWebhookAlertChannel badTeams = new(
            new AlertNotificationOptions { TeamsWebhookUri = new Uri($"https://hooks.example.test/{loneHigh}") },
            new SingleClientFactory(() => new HttpClient(new HangingHandler())),
            clock);
        AlertNotificationMessage alert = new("collector-offline:fleet", "collector-offline", "high", "Summary", "Fix", 1, null, now);
        await Assert.ThrowsAsync<InvalidOperationException>(() => badTeams.SendAsync(alert, ct));

        TeamsWebhookAlertChannel slowTeams = new(
            new AlertNotificationOptions { TeamsWebhookUri = new Uri("https://hooks.example.test/webhook") },
            new SingleClientFactory(() => new HttpClient(new HangingHandler()) { Timeout = TimeSpan.FromSeconds(5) }),
            clock);
        Task teamsTask = slowTeams.SendAsync(alert, ct);
        clock.Advance(TimeSpan.FromSeconds(6));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => teamsTask);

        // SetupCanaryOptions rejects control chars / unpaired surrogates in file paths.
        IConfiguration badTokenPathConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{SetupCanaryOptions.Section}:CollectorUrl"] = "https://collector.example.test",
                [$"{SetupCanaryOptions.Section}:IngestTokenFile"] = $"/etc/bower/token{loneHigh}"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => SetupCanaryOptions.FromConfiguration(badTokenPathConfig));

        IConfiguration badSigningKeyConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{SetupCanaryOptions.Section}:SigningKeyFile"] = "/etc/bower/key\n.pem"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => SetupCanaryOptions.FromConfiguration(badSigningKeyConfig));
    }

    [Fact]
    public async Task EndpointControlsAndEnrolment_ReturnNotFoundForMalformedNonHexIds()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = ManagementApplication.Build(
            [
                "--BOWER_AUTH_MODE=development",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(directory.Path, "mgmt.db")}",
                "--BOWER_MANAGEMENT_LISTEN_URL=http://127.0.0.1:0"
            ],
            environmentName: "Development");
        await ManagementApplication.InitializeAsync(app, ct);
        await app.StartAsync(ct);

        using HttpClient client = new() { BaseAddress = new Uri(app.Urls.First()) };
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/producer-scopes/not-hex-id/onboarding", ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/endpoint-configs/not-hex-id/env", ct)).StatusCode);
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.PostAsJsonAsync("/api/enrolment-tokens/not-hex/revoke", new ApprovalRequest("Cleanup"), ct)).StatusCode);
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await client.PostAsJsonAsync("/api/collectors/edge-01/credentials/not-hex/revoke", new ApprovalRequest("Cleanup"), ct)).StatusCode);
    }

    [Fact]
    public async Task DurableIngestTokenAcquisitionBounds_MalformedDlqItems_AndSmtpUsername_AreHardened()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = new(2026, 12, 27, 14, 0, 0, TimeSpan.Zero);
        ManualTimeProvider clock = new(now);
        string loneHigh = "\uD800";

        // 1. Hanging managed-identity token acquisition honours the injected TimeProvider deadline on both GET and replay.
        TaskCompletionSource listEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using (HttpClient http = new(new StaticJsonHandler(HttpStatusCode.OK, "{}")) { Timeout = TimeSpan.FromSeconds(5) })
        using (HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"),
            "api://bower-ingest",
            new HangingTokenCredential(listEntered),
            http,
            clock: clock))
        {
            Task<DurableIngestDeadLetterResponse> pending = client.GetDeadLettersAsync(10, ct);
            await listEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            clock.Advance(TimeSpan.FromSeconds(6));
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => pending.WaitAsync(TimeSpan.FromSeconds(5), ct));
        }

        TaskCompletionSource replayEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using (HttpClient http = new(new StaticJsonHandler(HttpStatusCode.OK, "{}")) { Timeout = TimeSpan.FromSeconds(5) })
        using (HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"),
            "api://bower-ingest",
            new HangingTokenCredential(replayEntered),
            http,
            clock: clock))
        {
            Task<DurableIngestReplayResponse> pending = client.ReplayDeadLettersAsync(
                new DurableIngestReplayRequest([1], null, 1, "Synthetic audit reason"), now, ct);
            await replayEntered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            clock.Advance(TimeSpan.FromSeconds(6));
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => pending.WaitAsync(TimeSpan.FromSeconds(5), ct));
        }

        // 2. Malformed DLQ snapshot fields (null entries, negative counts/sizes, control characters) and bad sequence numbers fail closed.
        foreach (string badPayload in new[]
        {
            """{"queueName":"bower\nevents","activeMessages":0,"deadLetterMessages":0,"scheduledMessages":0,"reasonCounts":[],"items":[]}""",
            """{"queueName":"bower-events","activeMessages":0,"deadLetterMessages":1,"scheduledMessages":0,"reasonCounts":[null],"items":[]}""",
            """{"queueName":"bower-events","activeMessages":0,"deadLetterMessages":1,"scheduledMessages":0,"reasonCounts":[{"reason":"bad","count":-1}],"items":[]}""",
            """{"queueName":"bower-events","activeMessages":0,"deadLetterMessages":1,"scheduledMessages":0,"reasonCounts":[],"items":[{"sequenceNumber":1,"messageId":"m1","eventId":"e1","eventType":"auth","reason":"bad\nreason","enqueuedAtUtc":"2026-12-27T00:00:00Z","deliveryCount":1,"sizeBytes":10}]}""",
            """{"queueName":"bower-events","activeMessages":0,"deadLetterMessages":1,"scheduledMessages":0,"reasonCounts":[],"items":[{"sequenceNumber":1,"messageId":"m1","eventId":"e1","eventType":"auth","reason":"ok","enqueuedAtUtc":"2026-12-27T00:00:00Z","deliveryCount":1,"sizeBytes":-5}]}"""
        })
        {
            using HttpClient badHttp = new(new StaticJsonHandler(HttpStatusCode.OK, badPayload));
            using HttpDurableIngestClient client = HttpDurableIngestClient.Create(
                new Uri("https://bower-fn.example.test/"), null, null, badHttp);
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => client.GetDeadLettersAsync(10, ct));
        }

        using (HttpClient okHttp = new(new StaticJsonHandler(HttpStatusCode.OK, """{"replayed":0,"skipped":0,"replayedSequenceNumbers":[]}""")))
        using (HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn.example.test/"), null, null, okHttp))
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.ReplayDeadLettersAsync(
                new DurableIngestReplayRequest([-1], null, 1, "Negative sequence"), now, ct));
            await Assert.ThrowsAsync<ArgumentException>(() => client.ReplayDeadLettersAsync(
                new DurableIngestReplayRequest(Enumerable.Range(1, 201).Select(i => (long)i).ToArray(), null, 1, "Too many"), now, ct));
        }

        // 3. AlertNotificationOptions rejects control chars, lone surrogates and overlong SMTP usernames.
        using TemporaryDirectory directory = new();
        string pwFile = Path.Combine(directory.Path, "smtp.pw");
        File.WriteAllText(pwFile, "synthetic-smtp-password");
        foreach (string badUser in new[] { "user\nname", $"user{loneHigh}", new string('u', 321) })
        {
            IConfiguration badConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                    [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                    [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                    [AlertNotificationOptions.EmailUsernameSetting] = badUser,
                    [AlertNotificationOptions.EmailPasswordFileSetting] = pwFile
                })
                .Build();
            Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badConfig));
        }
    }

    private sealed class HangingTokenCredential(TaskCompletionSource entered) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public override async ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        }
    }

    private sealed class HangingHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable.");
        }
    }

    private sealed class SingleClientFactory(Func<HttpClient> create) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => create();
    }

    private sealed class StaticJsonHandler(HttpStatusCode statusCode, string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = new(statusCode)
            {
                Content = new ByteArrayContent(Encoding.UTF8.GetBytes(json))
            };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            return Task.FromResult(response);
        }
    }
}
