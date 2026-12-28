using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using Azure.Core;
using Bower.Management.Api;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace Bower.UnitTests;

public sealed class DurableIngestManagementTests
{
    [Fact]
    public async Task Dead_letter_listing_is_metadata_only_and_replay_is_role_gated_and_audited()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory temp = new();
        FixedTimeProvider clock = new(new DateTimeOffset(2026, 12, 5, 12, 0, 0, TimeSpan.Zero));
        FakeDurableIngestClient fakeClient = new();

        await using WebApplication app = await StartManagementAsync(temp.Path, clock, fakeClient, ct);
        using HttpClient client = app.GetTestClient();

        // 1. Viewer can inspect metadata-only DLQ counts and reason codes.
        using (HttpRequestMessage listReq = Request(HttpMethod.Get, "/api/durable-ingest/dead-letters?maxCount=25", "v1", "Viewer One", BowerRoles.Viewer))
        {
            HttpResponseMessage listResp = await client.SendAsync(listReq, ct);
            Assert.Equal(HttpStatusCode.OK, listResp.StatusCode);
            DurableIngestDeadLetterResponse body =
                (await listResp.Content.ReadFromJsonAsync(ManagementJsonContext.Default.DurableIngestDeadLetterResponse, ct))!;
            Assert.True(body.Configured);
            Assert.Equal("bower-fn-prod.azurewebsites.net", body.CollectorHost);
            Assert.Equal("bower-events", body.QueueName);
            Assert.Equal(12, body.ActiveMessages);
            Assert.Equal(2, body.DeadLetterMessages);
            Assert.Contains(body.ReasonCounts, item => item.Reason == "azure-http-400-isolated" && item.Count == 1);
            Assert.Equal(2, body.Items.Count);
        }

        // 2. Viewer is refused replay (403).
        using (HttpRequestMessage viewerReplay = Request(HttpMethod.Post, "/api/durable-ingest/dead-letters/replay", "v1", "Viewer One", BowerRoles.Viewer))
        {
            viewerReplay.Content = JsonContent.Create(
                new DurableIngestReplayRequest([101], null, 10, "Should be refused"),
                ManagementJsonContext.Default.DurableIngestReplayRequest);
            HttpResponseMessage resp = await client.SendAsync(viewerReplay, ct);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        // 3. Operator without justification gets 400.
        using (HttpRequestMessage badReplay = Request(HttpMethod.Post, "/api/durable-ingest/dead-letters/replay", "op-1", "Operator One", BowerRoles.Operator))
        {
            badReplay.Content = JsonContent.Create(
                new DurableIngestReplayRequest([101], null, 10, "  "),
                ManagementJsonContext.Default.DurableIngestReplayRequest);
            HttpResponseMessage resp = await client.SendAsync(badReplay, ct);
            Assert.Equal(HttpStatusCode.BadRequest, resp.StatusCode);
        }

        // 4. Operator with justification succeeds and writes an audit log entry.
        using (HttpRequestMessage opReplay = Request(HttpMethod.Post, "/api/durable-ingest/dead-letters/replay", "op-1", "Operator One", BowerRoles.Operator))
        {
            opReplay.Content = JsonContent.Create(
                new DurableIngestReplayRequest([101], "destination-azure-http-503", 10, "DCR outage recovered; safe to replay"),
                ManagementJsonContext.Default.DurableIngestReplayRequest);
            HttpResponseMessage resp = await client.SendAsync(opReplay, ct);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            DurableIngestReplayResponse replayed =
                (await resp.Content.ReadFromJsonAsync(ManagementJsonContext.Default.DurableIngestReplayResponse, ct))!;
            Assert.Equal(1, replayed.Replayed);
            Assert.Equal([101L], replayed.ReplayedSequenceNumbers);
            Assert.Equal(clock.GetUtcNow(), replayed.AuditedAtUtc);
            Assert.True(replayed.OutcomeAuditRecorded);
        }

        // 5. Collector outage during replay returns 503 and still audits the failed attempt with redacted justification
        //    and redacted target reason (stripping cloud access keys and embedded Authorization: Bearer credentials
        //    before truncation while preserving ordinary reasons).
        fakeClient.FailReplay = true;
        using (HttpRequestMessage failedReplay = Request(HttpMethod.Post, "/api/durable-ingest/dead-letters/replay", "op-1", "Operator One", BowerRoles.Operator))
        {
            failedReplay.Content = JsonContent.Create(
                new DurableIngestReplayRequest(
                    [102],
                    "destination-azure-http-503 Authorization: Bearer secret-reason-token-1234567890",
                    10,
                    "Retry after fix AKIAIOSFODNN7EXAMPLE Authorization: Bearer opaque-example-credential"),
                ManagementJsonContext.Default.DurableIngestReplayRequest);
            HttpResponseMessage resp = await client.SendAsync(failedReplay, ct);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, resp.StatusCode);
        }

        // 6. Verify pre-dispatch attempt (with stored, redacted justification) AND post-dispatch outcome entries exist in /api/audit.
        using (HttpRequestMessage auditReq = Request(HttpMethod.Get, "/api/audit", "v1", "Viewer One", BowerRoles.Viewer))
        {
            HttpResponseMessage auditResp = await client.SendAsync(auditReq, ct);
            Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
            List<AuditRecord> audit = (await auditResp.Content.ReadFromJsonAsync(ManagementJsonContext.Default.ListAuditRecord, ct))!;
            Assert.Equal(2, audit.Count(entry =>
                entry.Action == "durable-ingest.dlq.replay-attempt"
                && entry.ActorObjectId == "op-1"));
            Assert.Contains(audit, entry =>
                entry.Action == "durable-ingest.dlq.replay-attempt"
                && entry.Justification == "DCR outage recovered; safe to replay");
            AuditRecord redactedEntry = Assert.Single(audit, entry =>
                entry.Action == "durable-ingest.dlq.replay-attempt"
                && entry.Justification is not null
                && entry.Justification.Contains("Retry after fix", StringComparison.Ordinal));
            Assert.DoesNotContain("AKIAIOSFODNN7EXAMPLE", redactedEntry.Justification!, StringComparison.Ordinal);
            Assert.DoesNotContain("opaque-example-credential", redactedEntry.Justification!, StringComparison.Ordinal);
            Assert.DoesNotContain("secret-reason-token", redactedEntry.TargetId, StringComparison.Ordinal);
            Assert.Contains("destination-azure-http-503", redactedEntry.TargetId, StringComparison.Ordinal);
            Assert.Contains(audit, entry =>
                entry.Action == "durable-ingest.dlq.replay"
                && entry.ActorObjectId == "op-1"
                && entry.TargetId.Contains("replayed=1", StringComparison.Ordinal)
                && entry.TargetId.Contains("reason=destination-azure-http-503", StringComparison.Ordinal)
                && entry.Justification == "DCR outage recovered; safe to replay");
            AuditRecord failedEntry = Assert.Single(audit, entry =>
                entry.Action == "durable-ingest.dlq.replay-failed"
                && entry.ActorObjectId == "op-1");
            Assert.DoesNotContain("secret-reason-token", failedEntry.TargetId, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Http_durable_ingest_client_enforces_https_and_attaches_managed_identity_bearer()
    {
        Assert.Throws<InvalidOperationException>(() =>
            HttpDurableIngestClient.Create(new Uri("http://bower-fn.azurewebsites.net"), "api://app", null, allowLoopbackHttp: false));

        string? capturedAuth = null;
        string? capturedPath = null;
        StubHandler handler = new(request =>
        {
            capturedAuth = request.Headers.Authorization?.ToString();
            capturedPath = request.RequestUri?.PathAndQuery;
            return request.Method == HttpMethod.Get
                ? new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """{"queueName":"bower-events","activeMessages":7,"deadLetterMessages":1,"scheduledMessages":0,"reasonCounts":[{"reason":"azure-http-400-isolated","count":1}],"items":[{"sequenceNumber":9,"messageId":"sha256:v2:abc","eventId":"ev-9","eventType":"authentication_failure","reason":"azure-http-400-isolated","enqueuedAtUtc":"2026-12-05T10:00:00Z","deliveryCount":1,"sizeBytes":300}]}""",
                        Encoding.UTF8,
                        "application/json")
                }
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """{"replayed":1,"skipped":0,"replayedSequenceNumbers":[9]}""",
                        Encoding.UTF8,
                        "application/json")
                };
        });

        using HttpClient http = new(handler);
        using HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://bower-fn-prod.azurewebsites.net"),
            "api://bower-ingest",
            new StaticTokenCredential(),
            http);

        CancellationToken ct = TestContext.Current.CancellationToken;
        DurableIngestDeadLetterResponse listed = await client.GetDeadLettersAsync(20, ct);
        Assert.True(listed.Configured);
        Assert.Equal("Bearer mi-token", capturedAuth);
        Assert.Equal("/v1/dead-letters?maxCount=20", capturedPath);
        Assert.Equal(7, listed.ActiveMessages);
        Assert.Single(listed.Items);

        DateTimeOffset now = new(2026, 12, 5, 12, 0, 0, TimeSpan.Zero);
        DurableIngestReplayResponse replayed = await client.ReplayDeadLettersAsync(
            new DurableIngestReplayRequest([9], null, 10, "Audited replay"), now, ct);
        Assert.Equal(1, replayed.Replayed);
        Assert.Equal("/v1/dead-letters/replay", capturedPath);
    }

    private static async Task<WebApplication> StartManagementAsync(
        string dir,
        TimeProvider clock,
        IDurableIngestClient durableClient,
        CancellationToken ct)
    {
        WebApplication app = ManagementApplication.Build(
            [
                "--Bower:Entra:TenantId=11111111-1111-1111-1111-111111111111",
                "--Bower:Entra:Audience=api://bower-test",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(dir, "management.db")}"
            ],
            builder =>
            {
                builder.Logging.ClearProviders();
                builder.WebHost.UseTestServer();
                builder.Services.AddSingleton(clock);
                builder.Services.AddSingleton(durableClient);
                builder.Services.AddAuthentication(options =>
                {
                    options.DefaultAuthenticateScheme = "Test";
                    options.DefaultChallengeScheme = "Test";
                    options.DefaultScheme = "Test";
                }).AddScheme<AuthenticationSchemeOptions, HeaderAuthHandler>("Test", _ => { });
            });
        await ManagementApplication.InitializeAsync(app, ct);
        await app.StartAsync(ct);
        return app;
    }

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static HttpRequestMessage Request(HttpMethod method, string path, string oid, string name, string role)
    {
        HttpRequestMessage req = new(method, path);
        req.Headers.Add("X-Test-Oid", oid);
        req.Headers.Add("X-Test-Name", name);
        req.Headers.Add("X-Test-Role", role);
        return req;
    }

    private sealed class FakeDurableIngestClient : IDurableIngestClient
    {
        public bool FailReplay { get; set; }
        public bool Configured => true;
        public string? CollectorHost => "bower-fn-prod.azurewebsites.net";

        public Task<DurableIngestDeadLetterResponse> GetDeadLettersAsync(int maxCount, CancellationToken cancellationToken) =>
            Task.FromResult(new DurableIngestDeadLetterResponse(
                Configured: true,
                CollectorHost: CollectorHost,
                QueueName: "bower-events",
                ActiveMessages: 12,
                DeadLetterMessages: 2,
                ScheduledMessages: 0,
                ReasonCounts:
                [
                    new DurableIngestReasonCount("azure-http-400-isolated", 1),
                    new DurableIngestReasonCount("destination-azure-http-503", 1)
                ],
                Items:
                [
                    new DurableIngestDeadLetterItem(101, "sha256:v2:a", "ev-101", "authentication_failure", "destination-azure-http-503",
                        new DateTimeOffset(2026, 12, 5, 11, 0, 0, TimeSpan.Zero), 10, 480),
                    new DurableIngestDeadLetterItem(102, "sha256:v2:b", "ev-102", "privilege_escalation", "azure-http-400-isolated",
                        new DateTimeOffset(2026, 12, 5, 11, 5, 0, TimeSpan.Zero), 1, 512)
                ]));

        public Task<DurableIngestReplayResponse> ReplayDeadLettersAsync(
            DurableIngestReplayRequest request,
            DateTimeOffset auditedAtUtc,
            CancellationToken cancellationToken)
        {
            if (FailReplay)
            {
                throw new DurableIngestUnavailableException("Collector unavailable.");
            }

            long[] replayed = request.SequenceNumbers?.ToArray() ?? [101L];
            return Task.FromResult(new DurableIngestReplayResponse(replayed.Length, 0, replayed, auditedAtUtc));
        }
    }

    private sealed class StaticTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("mi-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    [Fact]
    public async Task DurableIngestClient_PropagatesCallerCancellationWhenTransportOrTokenThrowsAfterCancel()
    {
        using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using HttpClient abortedHttp = new(new StubHandler(_ =>
        {
            cts.Cancel();
            throw new HttpRequestException("aborted on cancellation");
        }));
        using HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://func.example.test"),
            audience: null,
            credential: null,
            httpClient: abortedHttp);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetDeadLettersAsync(10, cts.Token));

        using CancellationTokenSource tokenCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using HttpClient unusedHttp = new(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        using HttpDurableIngestClient tokenClient = HttpDurableIngestClient.Create(
            new Uri("https://func.example.test"),
            audience: "api://bower-func",
            credential: new CancellingTokenCredential(tokenCts),
            httpClient: unusedHttp);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => tokenClient.GetDeadLettersAsync(10, tokenCts.Token));

        IConfiguration badConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.TeamsWebhookFileSetting] = "/tmp/bad\0webhook"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badConfig));

        // Nested case-insensitive duplicate JSON properties in dead-letter items or reasonCounts fail closed.
        string nestedDupJson = """{"queueName":"bower-events","activeMessages":0,"deadLetterMessages":1,"scheduledMessages":0,"reasonCounts":[{"reason":"a","Reason":"b","count":1}],"items":[]}""";
        using HttpClient dupHttp = new(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(nestedDupJson, Encoding.UTF8, "application/json")
        }));
        using HttpDurableIngestClient dupClient = HttpDurableIngestClient.Create(
            new Uri("https://func.example.test"),
            audience: null,
            credential: null,
            httpClient: dupHttp);
        await Assert.ThrowsAsync<DurableIngestUnavailableException>(() =>
            dupClient.GetDeadLettersAsync(10, TestContext.Current.CancellationToken));
    }

    private sealed class CancellingTokenCredential(CancellationTokenSource cts) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new InvalidOperationException("token aborted");
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            cts.Cancel();
            throw new InvalidOperationException("token aborted");
        }
    }

    private sealed class HeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            string oid = Request.Headers["X-Test-Oid"].FirstOrDefault() ?? "anon";
            string name = Request.Headers["X-Test-Name"].FirstOrDefault() ?? "Anon";
            string role = Request.Headers["X-Test-Role"].FirstOrDefault() ?? BowerRoles.Viewer;
            ClaimsIdentity identity = new(
                [new Claim("oid", oid), new Claim("name", name), new Claim("roles", role)],
                Scheme.Name,
                "name",
                "roles");
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name)));
        }
    }
}
