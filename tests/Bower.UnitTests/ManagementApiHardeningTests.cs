using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using Bower.Integrity;
using Bower.Management.Api;
using Bower.Pipeline;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Bower.UnitTests;

/// <summary>
/// Management API security and boundary hardening tests: bounded/validated trusted key PEM
/// loading, enrolled-collector deployment identity binding, fragment rejection and error-body
/// draining in the durable ingest client, and accurate command error messages.
/// </summary>
public sealed class ManagementApiHardeningTests
{
    [Fact]
    public void OfflineSiteTrustKeys_RejectsMissingInvalidAndOversizedPemFiles()
    {
        using SqliteTemporaryDirectory temp = new();
        (string _, string validPublicPem, _) = DetachedSigner.GenerateKeyPair();
        string validPath = Path.Combine(temp.Path, "valid.pub.pem");
        string garbagePath = Path.Combine(temp.Path, "garbage.pub.pem");
        string oversizedPath = Path.Combine(temp.Path, "oversized.pub.pem");
        File.WriteAllText(validPath, validPublicPem);
        File.WriteAllText(garbagePath, "not-a-pem-key");
        File.WriteAllText(oversizedPath, new string('A', 70_000));

        IConfiguration validConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { [OfflineSiteTrustKeys.SettingName] = validPath })
            .Build();
        OfflineSiteTrustKeys loaded = OfflineSiteTrustKeys.FromConfiguration(validConfig);
        Assert.True(loaded.IsConfigured);
        Assert.Single(loaded.PublicKeyPems);

        foreach (string badPath in new[] { Path.Combine(temp.Path, "missing.pem"), garbagePath, oversizedPath })
        {
            IConfiguration badConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { [OfflineSiteTrustKeys.SettingName] = badPath })
                .Build();
            Assert.Throws<InvalidOperationException>(() => OfflineSiteTrustKeys.FromConfiguration(badConfig));
        }
    }

    [Fact]
    public void PackGalleryService_SkipsOversizedAndInvalidKeysAndFailsClosedWhenNoneValid()
    {
        using SqliteTemporaryDirectory temp = new();
        string galleryDir = Path.Combine(temp.Path, "gallery");
        Directory.CreateDirectory(galleryDir);

        string oversizedKey = Path.Combine(temp.Path, "oversized.pub.pem");
        string badKey = Path.Combine(temp.Path, "bad.pub.pem");
        File.WriteAllText(oversizedKey, new string('X', 70_000));
        File.WriteAllText(badKey, "-----BEGIN PUBLIC KEY-----\nnot-valid\n-----END PUBLIC KEY-----");

        PackGalleryService service = new(galleryDir, [oversizedKey, badKey]);
        (_, int trustedCount) = service.List(TimeProvider.System);
        Assert.Equal(0, trustedCount);
        (var resolved, string? refusal) = service.ResolveTrusted("linux-ssh-gateway", "1.0.0");
        Assert.Null(resolved);
        Assert.Contains("No trusted pack signing keys", refusal, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DurableIngestClient_RejectsFragmentAndDrainsNonSuccessResponses()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        Assert.Throws<InvalidOperationException>(() =>
            HttpDurableIngestClient.Create(new Uri("https://ingest.example.test/#frag"), null, null));

        DrainingHandler handler = new();
        using HttpClient http = new(handler);
        using HttpDurableIngestClient client = HttpDurableIngestClient.Create(
            new Uri("https://ingest.example.test"),
            null,
            null,
            httpClient: http);

        await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => client.GetDeadLettersAsync(10, ct));
        Assert.True(handler.BodyDrained);
    }

    [Fact]
    public async Task EndpointControl_SignedDeployments_ForbidCrossCollectorEnrolledIdentity_AndUnknownCommandListsAll()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory temp = new();
        (string privateKey, _, _) = DetachedSigner.GenerateKeyPair();
        string keyPath = Path.Combine(temp.Path, "cmd.key.pem");
        File.WriteAllText(keyPath, privateKey);

        await using WebApplication app = ManagementApplication.Build(
            [
                "--BOWER_AUTH_MODE=development",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "mgmt.db")}",
                $"--{ManagementCommandSigner.KeyFileSetting}={keyPath}"
            ],
            builder =>
            {
                builder.WebHost.UseTestServer();
                builder.Services.AddAuthentication(HardeningAuthHandler.SchemeName)
                    .AddScheme<AuthenticationSchemeOptions, HardeningAuthHandler>(HardeningAuthHandler.SchemeName, _ => { });
                builder.Services.PostConfigure<AuthenticationOptions>(options =>
                {
                    options.DefaultAuthenticateScheme = HardeningAuthHandler.SchemeName;
                    options.DefaultChallengeScheme = HardeningAuthHandler.SchemeName;
                });
            },
            environmentName: "Development");

        await ManagementApplication.InitializeAsync(app, ct);
        await app.StartAsync(ct);

        using HttpClient client = app.GetTestClient();

        // Enrolled collector bound to "col-a" targeting "col-b" signed deployments must receive 403 Forbidden immediately.
        foreach (string path in new[]
        {
            "/api/collectors/col-b/producer-scopes/deployment",
            "/api/collectors/col-b/endpoint-config/deployment"
        })
        {
            using HttpRequestMessage req = new(HttpMethod.Get, path);
            req.Headers.Add("X-Test-Roles", BowerRoles.Collector);
            req.Headers.Add("X-Test-Oid", "enrolled:col-a");
            req.Headers.Add("X-Test-CollectorId", "col-a");
            using HttpResponseMessage resp = await client.SendAsync(req, ct);
            Assert.Equal(HttpStatusCode.Forbidden, resp.StatusCode);
        }

        // Unknown command lists every command in CollectorCommandTypes.All (including pause-intake/drain-queue).
        using HttpRequestMessage cmdReq = new(HttpMethod.Post, "/api/collectors/col-a/commands");
        cmdReq.Headers.Add("X-Test-Roles", BowerRoles.Administrator);
        cmdReq.Headers.Add("X-Test-Oid", "admin-oid");
        cmdReq.Content = JsonContent.Create(
            new CollectorCommandRequest("invalid-cmd", "reason", 5),
            ManagementJsonContext.Default.CollectorCommandRequest);
        using HttpResponseMessage cmdResp = await client.SendAsync(cmdReq, ct);
        Assert.Equal(HttpStatusCode.BadRequest, cmdResp.StatusCode);
        string body = await cmdResp.Content.ReadAsStringAsync(ct);
        foreach (string command in CollectorCommandTypes.All)
        {
            Assert.Contains(command, body, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task AlertNotificationOptions_AndChannels_HandleBomSecretsValidateUrlsAndDrainResponses()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory temp = new();
        byte[] bom = [0xEF, 0xBB, 0xBF];

        string webhookPath = Path.Combine(temp.Path, "teams.url");
        File.WriteAllBytes(webhookPath, [.. bom, .. Encoding.UTF8.GetBytes("https://hooks.example.test/workflows?api-version=1&sig=test\n")]);
        string passwordPath = Path.Combine(temp.Path, "smtp.pass");
        File.WriteAllBytes(passwordPath, [.. bom, .. Encoding.UTF8.GetBytes("smtp-secret-value\r\n")]);

        IConfiguration validConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.TeamsWebhookFileSetting] = webhookPath,
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                [AlertNotificationOptions.EmailUsernameSetting] = "mailer",
                [AlertNotificationOptions.EmailPasswordFileSetting] = passwordPath,
                [AlertNotificationOptions.ConsoleUrlSetting] = "https://console.example.test/bower"
            })
            .Build();
        AlertNotificationOptions options = AlertNotificationOptions.FromConfiguration(validConfig);
        Assert.Equal("https://hooks.example.test/workflows?api-version=1&sig=test", options.TeamsWebhookUri!.AbsoluteUri);
        Assert.Equal("smtp-secret-value", options.EmailPassword);

        // Reject embedded credentials or fragments on webhook URLs.
        foreach (string badWebhook in new[] { "https://user:pass@hooks.example.test/hook", "https://hooks.example.test/hook#frag" })
        {
            string badPath = Path.Combine(temp.Path, $"bad-{Guid.NewGuid():N}.url");
            File.WriteAllText(badPath, badWebhook);
            IConfiguration badConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { [AlertNotificationOptions.TeamsWebhookFileSetting] = badPath })
                .Build();
            Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badConfig));
        }

        // Reject credentials, query strings, or fragments on ConsoleBaseUrl.
        foreach (string badConsole in new[]
        {
            "https://user:pass@console.example.test",
            "https://console.example.test/?q=1",
            "https://console.example.test/#frag"
        })
        {
            IConfiguration badConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { [AlertNotificationOptions.ConsoleUrlSetting] = badConsole })
                .Build();
            Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badConfig));
        }

        // Teams webhook channel uses ResponseHeadersRead and drains response bodies even on failures.
        DrainingHandler handler = new();
        TeamsWebhookAlertChannel channel = new(options, new SingleClientFactory(handler));
        AlertNotificationMessage message = new(
            "offline:red",
            "offline",
            "red",
            "Collector offline",
            "Restart service",
            1,
            "https://console.example.test/alerts",
            TestEvents.Now);
        await Assert.ThrowsAsync<HttpRequestException>(() => channel.SendAsync(message, ct));
        Assert.True(handler.BodyDrained);

        // SMTP header sanitisation strips CRLF/control chars and clamps length.
        string cleaned = SmtpEmailAlertChannel.SanitizeHeaderValue("Alert\r\nBcc: evil@example.test\t\0  " + new string('x', 250));
        Assert.DoesNotContain('\r', cleaned);
        Assert.DoesNotContain('\n', cleaned);
        Assert.DoesNotContain('\0', cleaned);
        Assert.True(cleaned.Length <= 200);
    }

    [Fact]
    public async Task EnrolmentHasAssertion_RejectsDuplicateAuthorizationHeaders_AndSampleReaderRejectsNulPaths()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DefaultHttpContext single = new();
        single.Request.Headers.Authorization = "Bearer bwc1.payload.sig";
        Assert.True(CollectorEnrolment.HasAssertion(single.Request));

        DefaultHttpContext duplicate = new();
        duplicate.Request.Headers.Append("Authorization", "Bearer bwc1.payload.sig");
        duplicate.Request.Headers.Append("Authorization", "Bearer second-token");
        Assert.False(CollectorEnrolment.HasAssertion(duplicate.Request));

        using SqliteTemporaryDirectory temp = new();
        await Assert.ThrowsAsync<CustomLogInputException>(() =>
            CustomLogSampleReader.ReadAsync(
                new CustomLogInput(null, Path.Combine(temp.Path, "bad\0path.log")),
                temp.Path,
                ct));
    }

    private sealed class SingleClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class DrainingHandler : HttpMessageHandler
    {
        public bool BodyDrained { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            TrackingStream stream = new(Encoding.UTF8.GetBytes("{\"error\":\"service unavailable\"}"), () => BodyDrained = true);
            HttpResponseMessage response = new(HttpStatusCode.ServiceUnavailable)
            {
                Content = new StreamContent(stream)
            };
            return Task.FromResult(response);
        }
    }

    private sealed class TrackingStream(byte[] payload, Action onDrained) : MemoryStream(payload)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await base.ReadAsync(buffer, cancellationToken);
            if (read == 0)
            {
                onDrained();
            }

            return read;
        }
    }

    private sealed class HardeningAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public const string SchemeName = "HardeningTest";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            string roles = Request.Headers["X-Test-Roles"].ToString();
            string oid = Request.Headers["X-Test-Oid"].ToString();
            if (string.IsNullOrWhiteSpace(roles) || string.IsNullOrWhiteSpace(oid))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            List<Claim> claims = [new("oid", oid), new("name", "Hardening Test")];
            foreach (string role in roles.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                claims.Add(new Claim("roles", role));
            }

            string collectorId = Request.Headers["X-Test-CollectorId"].ToString();
            if (!string.IsNullOrWhiteSpace(collectorId))
            {
                claims.Add(new Claim(CollectorEnrolment.CollectorIdClaim, collectorId));
            }

            ClaimsPrincipal principal = new(new ClaimsIdentity(claims, SchemeName, "name", "roles"));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, SchemeName)));
        }
    }
}
