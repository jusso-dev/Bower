using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using Azure.Core;
using Bower.Integrity;
using Bower.Management.Api;
using Bower.Pipeline;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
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
        InvalidOperationException relativeError = Assert.Throws<InvalidOperationException>(() =>
            HttpDurableIngestClient.Create(new Uri("/relative/path", UriKind.Relative), null, null));
        Assert.Contains(HttpDurableIngestClient.UrlSetting, relativeError.Message, StringComparison.Ordinal);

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

        // A response that stalls while streaming the body after headers must time out via the linked deadline.
        using HttpClient stalledHttp = new(new StallingBodyHandler()) { Timeout = TimeSpan.FromMilliseconds(150) };
        using HttpDurableIngestClient stalledClient = HttpDurableIngestClient.Create(
            new Uri("https://ingest.example.test"),
            null,
            null,
            httpClient: stalledHttp);
        await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => stalledClient.GetDeadLettersAsync(10, ct));
        stalledClient.Dispose();

        // Disposed client fails closed with ObjectDisposedException on both operations.
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stalledClient.GetDeadLettersAsync(10, ct));
        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            stalledClient.ReplayDeadLettersAsync(new DurableIngestReplayRequest([1], null, 1, "test"), TestEvents.Now, ct));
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
            Assert.Equal("no-store", resp.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(resp.Headers.GetValues("X-Content-Type-Options")));
        }

        using (HttpResponseMessage healthResp = await client.GetAsync("/health", ct))
        {
            Assert.Equal(HttpStatusCode.OK, healthResp.StatusCode);
            Assert.Equal("no-store", healthResp.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(healthResp.Headers.GetValues("X-Content-Type-Options")));
        }

        using (HttpRequestMessage accessReq = new(HttpMethod.Get, "/api/access/me"))
        {
            accessReq.Headers.Add("X-Test-Roles", BowerRoles.Viewer);
            accessReq.Headers.Add("X-Test-Oid", "viewer-oid");
            using HttpResponseMessage accessResp = await client.SendAsync(accessReq, ct);
            Assert.Equal(HttpStatusCode.OK, accessResp.StatusCode);
            Assert.Equal("no-store", accessResp.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(accessResp.Headers.GetValues("X-Content-Type-Options")));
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
        Assert.Equal("no-store", cmdResp.Headers.CacheControl?.ToString());
        Assert.Equal("nosniff", Assert.Single(cmdResp.Headers.GetValues("X-Content-Type-Options")));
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

        // Teams webhook channel uses ResponseHeadersRead, drains response bodies, validates programmatic URLs,
        // and preserves HTTP status failures even when an error response body breaks while draining.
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

        foreach (Uri invalidWebhookUri in new[]
        {
            new Uri("/relative/hook", UriKind.Relative),
            new Uri("http://hooks.example.test/insecure")
        })
        {
            TeamsWebhookAlertChannel badChannel = new(
                new AlertNotificationOptions { TeamsWebhookUri = invalidWebhookUri },
                new SingleClientFactory(handler));
            await Assert.ThrowsAsync<InvalidOperationException>(() => badChannel.SendAsync(message, ct));
        }

        TeamsWebhookAlertChannel brokenErrorChannel = new(
            options,
            new SingleClientFactory(new BrokenErrorBodyHandler(HttpStatusCode.BadGateway)));
        HttpRequestException statusError = await Assert.ThrowsAsync<HttpRequestException>(() => brokenErrorChannel.SendAsync(message, ct));
        Assert.Equal(HttpStatusCode.BadGateway, statusError.StatusCode);

        // Reject control characters or whitespace in SMTP host and control characters in addresses.
        foreach (Dictionary<string, string?> badSmtp in new[]
        {
            new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp\r\n.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test"
            },
            new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test"
            },
            new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts\0@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test"
            }
        })
        {
            IConfiguration badConfig = new ConfigurationBuilder().AddInMemoryCollection(badSmtp).Build();
            Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badConfig));
        }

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
        await Assert.ThrowsAsync<CustomLogInputException>(() =>
            CustomLogSampleReader.ReadAsync(
                new CustomLogInput(null, Path.Combine(temp.Path, "bad\npath.log")),
                temp.Path,
                ct));

        // Multibyte UTF-8 sample whose UTF-16 char count is below the limit but UTF-8 byte length exceeds it must fail closed.
        string utf8OversizedPath = Path.Combine(temp.Path, "utf8-big.log");
        string multibyte = new('\u4E2D', (CustomLogParser.MaximumSampleBytes / 2) + 16);
        File.WriteAllText(utf8OversizedPath, multibyte, Encoding.UTF8);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            CustomLogSampleReader.ReadAsync(new CustomLogInput(null, utf8OversizedPath), temp.Path, ct));
    }

    [Fact]
    public async Task ManagementHandlersAndForms_RejectControlCharsAndTrailingNewlines_AndHandleUtf8Bom()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Durable ingest client accepts UTF-8 BOM JSON responses, rejects control-char replay reasons and control-char bearer tokens.
        using (HttpClient bomHttp = new(new StaticJsonHandler("""{"queueName":"dlq","activeMessages":0,"deadLetterMessages":1,"scheduledMessages":0,"reasonCounts":[],"items":[]}""", prependBom: true)))
        using (HttpDurableIngestClient bomClient = HttpDurableIngestClient.Create(new Uri("https://ingest.example.test"), null, null, httpClient: bomHttp))
        {
            DurableIngestDeadLetterResponse deadLetters = await bomClient.GetDeadLettersAsync(10, ct);
            Assert.Equal("dlq", deadLetters.QueueName);
            Assert.Equal(1, deadLetters.DeadLetterMessages);
            await Assert.ThrowsAsync<ArgumentException>(() => bomClient.ReplayDeadLettersAsync(
                new DurableIngestReplayRequest(null, "bad\r\nreason", 10),
                TestEvents.Now,
                ct));
        }

        using (HttpClient okHttp = new(new StaticJsonHandler("{}", prependBom: false)))
        {
            foreach (string badToken in new[] { "token-with\u0007control", "token with space" })
            {
                using HttpDurableIngestClient badTokenClient = HttpDurableIngestClient.Create(
                    new Uri("https://ingest.example.test"),
                    "api://bower-functions",
                    new FixedTokenCredential(badToken),
                    httpClient: okHttp);
                await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => badTokenClient.GetDeadLettersAsync(5, ct));
            }
        }

        // AlertNotificationOptions rejects control characters inside secret files.
        using SqliteTemporaryDirectory temp = new();
        string badPass = Path.Combine(temp.Path, "bad-smtp.pass");
        File.WriteAllText(badPass, "secret\u0007value\n");
        IConfiguration badAlertConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                [AlertNotificationOptions.EmailUsernameSetting] = "mailer",
                [AlertNotificationOptions.EmailPasswordFileSetting] = badPass
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badAlertConfig));

        // Policy form, privacy profile form, and source setup handle BOM-prefixed YAML and reject control chars / trailing newlines.
        await using WebApplication app = ManagementApplication.Build(
            [
                "--BOWER_AUTH_MODE=development",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "mgmt-bom.db")}"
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
        using HttpClient api = app.GetTestClient();

        const string bomPolicyYaml = "\uFEFFapiVersion: bower.security/v1\nkind: TelemetryPolicy\nmetadata:\n  id: BWR-POL-BOM\n  name: BOM test\n  version: 1.0.0\n  owner: Security Operations\nmatch:\n  eventCategories:\n    - authentication\n  eventTypes:\n    - authentication_failure\nrequirements:\n  requiredFields:\n    - timeGenerated\n    - eventType\n    - eventResult\n    - application.name\n  atLeastOne:\n    - actor.username\n  recommendedFields:\n    - source.ipAddress\ndecision:\n  action: accept\n  minimumValueScore: 70\n  neverSample: true\n";
        using (HttpRequestMessage req = new(HttpMethod.Post, "/api/policies/form"))
        {
            req.Headers.Add("X-Test-Roles", BowerRoles.Operator);
            req.Headers.Add("X-Test-Oid", "op-1");
            req.Content = JsonContent.Create(
                new PolicyFormRequest(
                    bomPolicyYaml,
                    new PolicyForm("BWR-POL-BOM", "BOM test", "1.0.1", "Security Operations", ["authentication"], ["authentication_failure"], ["timeGenerated", "eventType", "eventResult", "application.name"], ["actor.username"], ["source.ipAddress"], "accept", 70, true, null)),
                ManagementJsonContext.Default.PolicyFormRequest);
            using HttpResponseMessage resp = await api.SendAsync(req, ct);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            PolicyFormResult? result = await resp.Content.ReadFromJsonAsync(ManagementJsonContext.Default.PolicyFormResult, ct);
            Assert.NotNull(result);
            Assert.True(result.Valid);
        }

        using (HttpRequestMessage badReq = new(HttpMethod.Post, "/api/policies/form"))
        {
            badReq.Headers.Add("X-Test-Roles", BowerRoles.Operator);
            badReq.Headers.Add("X-Test-Oid", "op-1");
            badReq.Content = JsonContent.Create(
                new PolicyFormRequest(
                    bomPolicyYaml,
                    new PolicyForm("BWR-POL\nBAD", "BOM test", "1.0.1", "Security Operations", ["authentication"], ["authentication_failure"], ["timeGenerated", "eventType", "eventResult", "application.name"], ["actor.username"], ["source.ipAddress"], "accept", 70, true, null)),
                ManagementJsonContext.Default.PolicyFormRequest);
            using HttpResponseMessage badResp = await api.SendAsync(badReq, ct);
            Assert.Equal(HttpStatusCode.OK, badResp.StatusCode);
            PolicyFormResult? badResult = await badResp.Content.ReadFromJsonAsync(ManagementJsonContext.Default.PolicyFormResult, ct);
            Assert.NotNull(badResult);
            Assert.False(badResult.Valid);
            Assert.Contains(badResult.Errors, err => err.Contains("control characters", StringComparison.OrdinalIgnoreCase));
        }

        const string privacyYaml = "apiVersion: bower.security/v1\nkind: PrivacyProfile\nmetadata:\n  id: guided-clean\n  version: 1.0.0\n  description: Example\ndetectors:\n  id.email: hmac\nfields:\n  - path: attributes.message\n    action: truncate\n    maxLength: 24\n";
        using (HttpRequestMessage privacyReq = new(HttpMethod.Post, "/api/privacy-profiles/form"))
        {
            privacyReq.Headers.Add("X-Test-Roles", BowerRoles.Operator);
            privacyReq.Headers.Add("X-Test-Oid", "op-1");
            privacyReq.Content = JsonContent.Create(
                new PrivacyFormRequest(privacyYaml, null),
                ManagementJsonContext.Default.PrivacyFormRequest);
            using HttpResponseMessage privacyResp = await api.SendAsync(privacyReq, ct);
            Assert.Equal(HttpStatusCode.OK, privacyResp.StatusCode);
        }

        using (HttpRequestMessage badPrivacyReq = new(HttpMethod.Post, "/api/privacy-profiles/form"))
        {
            badPrivacyReq.Headers.Add("X-Test-Roles", BowerRoles.Operator);
            badPrivacyReq.Headers.Add("X-Test-Oid", "op-1");
            badPrivacyReq.Content = JsonContent.Create(
                new PrivacyFormRequest(privacyYaml, new PrivacyForm("bad\nid", "1.0.0", "desc", [])),
                ManagementJsonContext.Default.PrivacyFormRequest);
            using HttpResponseMessage badPrivacyResp = await api.SendAsync(badPrivacyReq, ct);
            Assert.Equal(HttpStatusCode.BadRequest, badPrivacyResp.StatusCode);
        }

        // Source setup rejects trailing-newline injection (\z regex anchor).
        using (HttpRequestMessage planReq = new(HttpMethod.Post, "/api/sources/plan"))
        {
            planReq.Headers.Add("X-Test-Roles", BowerRoles.Operator);
            planReq.Headers.Add("X-Test-Oid", "op-1");
            planReq.Content = JsonContent.Create(
                new SourceSetupDraft(
                    "syslog",
                    "edge-01",
                    new Dictionary<string, string>
                    {
                        ["protocol"] = "tls",
                        ["address"] = "0.0.0.0",
                        ["port"] = "6514",
                        ["allowedSenders"] = "10.20.0.0/24",
                        ["certificateFile"] = "/etc/bower/syslog/server.pem",
                        ["privateKeyFile"] = "/etc/bower/syslog/server-key.pem",
                        ["appName"] = "sshd\n",
                        ["collectorHost"] = "collector.example.org"
                    }),
                ManagementJsonContext.Default.SourceSetupDraft);
            using HttpResponseMessage planResp = await api.SendAsync(planReq, ct);
            Assert.Equal(HttpStatusCode.OK, planResp.StatusCode);
            SourceSetupPlanResult? plan = await planResp.Content.ReadFromJsonAsync(
                ManagementJsonContext.Default.SourceSetupPlanResult, ct);
            Assert.NotNull(plan);
            Assert.False(plan.Valid);
        }
    }

    [Fact]
    public async Task AllPostEndpoints_CarryExplicitBoundedRequestSizeLimitMetadata()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory temp = new();
        await using WebApplication app = ManagementApplication.Build(
            [
                "--BOWER_AUTH_MODE=development",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "mgmt.db")}"
            ],
            builder => builder.WebHost.UseTestServer(),
            environmentName: "Development");

        await ManagementApplication.InitializeAsync(app, ct);
        await app.StartAsync(ct);

        EndpointDataSource dataSource = app.Services.GetRequiredService<EndpointDataSource>();
        List<RouteEndpoint> postEndpoints = dataSource.Endpoints
            .OfType<RouteEndpoint>()
            .Where(endpoint => endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods
                .Contains(HttpMethods.Post, StringComparer.OrdinalIgnoreCase) == true)
            .ToList();

        Assert.NotEmpty(postEndpoints);
        foreach (RouteEndpoint endpoint in postEndpoints)
        {
            IRequestSizeLimitMetadata? limit = endpoint.Metadata.GetMetadata<IRequestSizeLimitMetadata>();
            Assert.True(
                limit is { MaxRequestBodySize: > 0 and <= 1_048_576 },
                $"POST endpoint '{endpoint.RoutePattern.RawText}' must declare an explicit bounded RequestSizeLimitAttribute (<= 1 MiB).");
        }
    }

    [Fact]
    public async Task ManagementApplication_AndEndpoints_ValidateEntraListenUrlReplayPolicyFormMuteAndBomPreview()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using SqliteTemporaryDirectory temp = new();

        // Listen URL rejects embedded credentials, queries, and fragments.
        foreach (string badListen in new[]
        {
            "http://user:pass@127.0.0.1:4320",
            "http://127.0.0.1:4320/?x=1",
            "http://127.0.0.1:4320/#frag"
        })
        {
            Assert.Throws<InvalidOperationException>(() => ManagementApplication.Build(
                [
                    "--BOWER_AUTH_MODE=development",
                    $"--BOWER_MANAGEMENT_LISTEN_URL={badListen}",
                    $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "bad-listen.db")}"
                ],
                environmentName: "Development"));
        }

        // Entra mode rejects empty GUID tenant ID and wildcard/whitespace/control audiences.
        Assert.Throws<InvalidOperationException>(() => ManagementApplication.Build(
            [
                "--BOWER_AUTH_MODE=entra",
                $"--Bower:Entra:TenantId={Guid.Empty}",
                "--Bower:Entra:Audience=api://bower",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "bad-tenant.db")}"
            ],
            environmentName: "Production"));

        foreach (string badAudience in new[] { "api://*", "api://bower bad", "api://bower\nbad" })
        {
            Assert.Throws<InvalidOperationException>(() => ManagementApplication.Build(
                [
                    "--BOWER_AUTH_MODE=entra",
                    $"--Bower:Entra:TenantId={Guid.NewGuid()}",
                    $"--Bower:Entra:Audience={badAudience}",
                    $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "bad-aud.db")}"
                ],
                environmentName: "Production"));
        }

        // PrivacyProfileInspector.Preview handles UTF-8 BOM prefixed JSON samples cleanly.
        string validProfile = """
            apiVersion: bower.security/v1
            kind: PrivacyProfile
            metadata:
              id: bom-preview-profile
              version: 1.0.0
            """;
        PrivacyProfilePreview bomPreview = PrivacyProfileInspector.Preview(
            validProfile,
            "\uFEFF" + """{"email":"alex.example@example.com"}""");
        Assert.True(bomPreview.Valid);
        Assert.NotNull(bomPreview.Redacted);
        Assert.DoesNotContain("alex.example@example.com", bomPreview.Redacted, StringComparison.Ordinal);

        // Endpoints reject control characters in durable replay reason/justification, alert mute collectorId,
        // pack install target/id, and policy form list items.
        await using WebApplication app = ManagementApplication.Build(
            [
                "--BOWER_AUTH_MODE=development",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "endpoints.db")}"
            ],
            builder =>
            {
                builder.WebHost.UseTestServer();
                builder.Services.AddSingleton<IDurableIngestClient>(new ConfiguredNoOpDurableIngestClient());
            },
            environmentName: "Development");

        await ManagementApplication.InitializeAsync(app, ct);
        await app.StartAsync(ct);
        using HttpClient client = app.GetTestClient();

        using HttpResponseMessage badReplayReason = await client.PostAsJsonAsync(
            "/api/durable-ingest/dead-letters/replay",
            new DurableIngestReplayRequest([1], "bad\nreason", 1, "Valid operator justification"),
            ManagementJsonContext.Default.DurableIngestReplayRequest,
            ct);
        Assert.Equal(HttpStatusCode.BadRequest, badReplayReason.StatusCode);

        using HttpResponseMessage controlOnlyJust = await client.PostAsJsonAsync(
            "/api/durable-ingest/dead-letters/replay",
            new DurableIngestReplayRequest([1], null, 1, "\u0001\u0002\u0003"),
            ManagementJsonContext.Default.DurableIngestReplayRequest,
            ct);
        Assert.Equal(HttpStatusCode.BadRequest, controlOnlyJust.StatusCode);

        using HttpResponseMessage badMute = await client.PostAsJsonAsync(
            "/api/alerts/mute",
            new AlertMuteRequest("offline", "col\nbad", 60, "Scheduled maintenance"),
            ManagementJsonContext.Default.AlertMuteRequest,
            ct);
        Assert.Equal(HttpStatusCode.BadRequest, badMute.StatusCode);

        using HttpResponseMessage badPackInstall = await client.PostAsJsonAsync(
            "/api/packs/install-requests",
            new PackInstallSubmission("bad\npack", "1.0.0", "prod", null, "Install pack"),
            ManagementJsonContext.Default.PackInstallSubmission,
            ct);
        Assert.Equal(HttpStatusCode.BadRequest, badPackInstall.StatusCode);

        string templateYaml = (await client.GetFromJsonAsync<PolicyTemplateItem[]>(
            "/api/policies/templates",
            ManagementJsonContext.Default.PolicyTemplateItemArray,
            ct))![0].Content;
        PolicyForm badForm = new(
            "BWR-POL-TEST",
            "Test policy",
            "1.0.0",
            "Security",
            ["authentication"],
            ["bad\nevent"],
            ["eventType"],
            [],
            [],
            "accept",
            50,
            true,
            null);
        using HttpResponseMessage badFormResp = await client.PostAsJsonAsync(
            "/api/policies/form",
            new PolicyFormRequest(templateYaml, badForm),
            ManagementJsonContext.Default.PolicyFormRequest,
            ct);
        Assert.Equal(HttpStatusCode.OK, badFormResp.StatusCode);
        PolicyFormResult? formResult = await badFormResp.Content.ReadFromJsonAsync(
            ManagementJsonContext.Default.PolicyFormResult, ct);
        Assert.NotNull(formResult);
        Assert.False(formResult.Valid);
        Assert.Contains(formResult.Errors, e => e.Contains("control characters", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Connectivity_DurableClient_AlertOptions_AndSetupCanary_HardenOverflowGuidsDuplicateJsonAndStrictUtf8()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // CollectorConnectivity.Evaluate clamps negative, zero, and int.MaxValue heartbeat intervals without overflowing.
        DateTimeOffset now = TestEvents.Now;
        CollectorRecord baseRecord = new(
            "col-1",
            "host-1",
            "production",
            "1.0.0",
            CollectorStatus.Active,
            "oid-1",
            now.AddHours(-1),
            now.AddSeconds(-1),
            "cfg",
            "pol",
            0,
            "healthy",
            [],
            []);
        Assert.Equal(CollectorConnectivity.Online, CollectorConnectivity.Evaluate(baseRecord with { HeartbeatIntervalSeconds = int.MaxValue }, now));
        Assert.Equal(CollectorConnectivity.Online, CollectorConnectivity.Evaluate(baseRecord with { HeartbeatIntervalSeconds = 0 }, now));
        Assert.Equal(CollectorConnectivity.Online, CollectorConnectivity.Evaluate(baseRecord with { HeartbeatIntervalSeconds = -60 }, now));

        // HttpDurableIngestClient validates BOWER_AZURE_INGEST_CLIENT_ID as a non-empty GUID.
        foreach (string badClientId in new[] { "not-a-guid", Guid.Empty.ToString() })
        {
            IConfiguration badConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    [HttpDurableIngestClient.UrlSetting] = "https://ingest.example.test",
                    [HttpDurableIngestClient.AudienceSetting] = "api://bower-functions",
                    [HttpDurableIngestClient.ClientIdSetting] = badClientId
                })
                .Build();
            Assert.Throws<InvalidOperationException>(() => HttpDurableIngestClient.FromConfiguration(badConfig, isDevelopment: false));
        }

        // HttpDurableIngestClient rejects >128-char replay reasons, duplicate-key responses, and non-ASCII/oversized bearer tokens.
        using (HttpClient dupHttp = new(new StaticJsonHandler(
            """{"queueName":"dlq","queueName":"dlq2","activeMessages":0,"deadLetterMessages":0,"scheduledMessages":0,"reasonCounts":[],"items":[]}""",
            prependBom: false)))
        using (HttpDurableIngestClient dupClient = HttpDurableIngestClient.Create(new Uri("https://ingest.example.test"), null, null, httpClient: dupHttp))
        {
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => dupClient.GetDeadLettersAsync(5, ct));
            await Assert.ThrowsAsync<ArgumentException>(() => dupClient.ReplayDeadLettersAsync(
                new DurableIngestReplayRequest(null, new string('r', 129), 5),
                now,
                ct));
        }

        using (HttpClient okHttp = new(new StaticJsonHandler("{}", prependBom: false)))
        {
            foreach (string badToken in new[] { "tok\u00E9n", new string('a', (16 * 1024) + 1) })
            {
                using HttpDurableIngestClient badTokenClient = HttpDurableIngestClient.Create(
                    new Uri("https://ingest.example.test"),
                    "api://bower-functions",
                    new FixedTokenCredential(badToken),
                    httpClient: okHttp);
                await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => badTokenClient.GetDeadLettersAsync(5, ct));
            }
        }

        // AlertNotificationOptions rejects invalid UTF-8 secret files, overlong SMTP hosts, and >100 recipients.
        using SqliteTemporaryDirectory temp = new();
        string invalidUtf8Pass = Path.Combine(temp.Path, "invalid-utf8.pass");
        File.WriteAllBytes(invalidUtf8Pass, [0xFF, 0xFE, 0xFD]);
        IConfiguration invalidUtf8Config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test",
                [AlertNotificationOptions.EmailUsernameSetting] = "mailer",
                [AlertNotificationOptions.EmailPasswordFileSetting] = invalidUtf8Pass
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(invalidUtf8Config));

        IConfiguration longHostConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = new string('a', 256),
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = "ops@example.test"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(longHostConfig));

        IConfiguration tooManyRecipientsConfig = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.EmailHostSetting] = "smtp.example.test",
                [AlertNotificationOptions.EmailFromSetting] = "alerts@example.test",
                [AlertNotificationOptions.EmailToSetting] = string.Join(",", Enumerable.Range(0, 101).Select(i => $"u{i}@example.test"))
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(tooManyRecipientsConfig));

        // SetupCanaryOptions rejects invalid or zero-GUID ClientId.
        foreach (string badClientId in new[] { "not-a-guid", Guid.Empty.ToString() })
        {
            IConfiguration badCanaryConfig = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    [$"{SetupCanaryOptions.Section}:ClientId"] = badClientId
                })
                .Build();
            Assert.Throws<InvalidOperationException>(() => SetupCanaryOptions.FromConfiguration(badCanaryConfig));
        }
    }

    [Fact]
    public async Task Assertions_Surrogates_StrictUtf8Samples_NumericStatusAndTimeoutBounds_AreHardened()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset now = TestEvents.Now;

        // CollectorEnrolment.TryReadAssertion returns Malformed (never unhandled InvalidDataException)
        // when collectorId contains an unpaired UTF-16 surrogate, and handles DateTimeOffset.MaxValue safely.
        string issuedText = CollectorEnrolment.FormatTimestamp(now);
        string expiresText = CollectorEnrolment.FormatTimestamp(now.AddMinutes(2));
        string surrogatePayloadJson =
            $$"""{"collectorId":"col-\uD800","credentialId":"0123456789abcdef","expiresAt":"{{expiresText}}","issuedAt":"{{issuedText}}","kind":"bower.collector.assertion/v1","nonce":"0123456789abcdef0123456789abcdef"}""";
        string surrogateToken = "bwc1."
            + System.Buffers.Text.Base64Url.EncodeToString(Encoding.UTF8.GetBytes(surrogatePayloadJson))
            + "."
            + System.Buffers.Text.Base64Url.EncodeToString(new byte[64]);
        Assert.Equal(
            CredentialRefusals.Malformed,
            CollectorEnrolment.TryReadAssertion(surrogateToken, now, out CollectorAssertion? parsedSurrogate));
        Assert.Null(parsedSurrogate);

        (string _, _, _) = DetachedSigner.GenerateKeyPair();
        byte[] validPayload = CollectorEnrolment.AssertionBytes(
            "col-max-time",
            "0123456789abcdef",
            issuedText,
            expiresText,
            "0123456789abcdef0123456789abcdef");
        string validShapeToken = "bwc1."
            + System.Buffers.Text.Base64Url.EncodeToString(validPayload)
            + "."
            + System.Buffers.Text.Base64Url.EncodeToString(new byte[64]);
        Assert.Equal(
            CredentialRefusals.Expired,
            CollectorEnrolment.TryReadAssertion(validShapeToken, DateTimeOffset.MaxValue, out _));

        // SmtpEmailAlertChannel.SanitizeHeaderValue handles unpaired surrogates and never splits valid surrogate pairs.
        string headerBoundary = SmtpEmailAlertChannel.SanitizeHeaderValue(new string('x', 199) + "\U0001F600tail");
        Assert.Equal(199, headerBoundary.Length);
        Assert.False(ContainsUnpairedSurrogate(headerBoundary));
        string headerLone = SmtpEmailAlertChannel.SanitizeHeaderValue("alert \uD800 offline");
        Assert.False(ContainsUnpairedSurrogate(headerLone));

        // Control characters in configured URLs and unsafe audiences fail closed.
        IConfiguration badIngestUrl = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [HttpDurableIngestClient.UrlSetting] = "https://ingest.ex\r\nample.test"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => HttpDurableIngestClient.FromConfiguration(badIngestUrl, isDevelopment: false));

        foreach (string badAudience in new[] { "api://wild*", "api://bad\naud", "api://bad aud", "api://bad\uD800" })
        {
            Assert.Throws<InvalidOperationException>(() =>
                HttpDurableIngestClient.Create(new Uri("https://ingest.example.test"), badAudience, null));
        }

        IConfiguration badConsoleUrl = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [AlertNotificationOptions.ConsoleUrlSetting] = "https://console.ex\tample.test/"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(badConsoleUrl));

        IConfiguration badCanaryUrl = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [$"{SetupCanaryOptions.Section}:CollectorUrl"] = "https://collector.ex\r\nample.test",
                [$"{SetupCanaryOptions.Section}:IngestTokenFile"] = "/tmp/fake-token"
            })
            .Build();
        Assert.Throws<InvalidOperationException>(() => SetupCanaryOptions.FromConfiguration(badCanaryUrl));

        Assert.Throws<InvalidOperationException>(() => ManagementApplication.Build(
            ["--BOWER_AUTH_MODE=development", "--BOWER_MANAGEMENT_LISTEN_URL=http://127.0.0.1\r\n:4320"],
            environmentName: "Development"));

        // HttpDurableIngestClient rejects case-insensitive duplicate keys and missing required fields,
        // and clamps huge HttpClient.Timeout values safely instead of throwing in CancelAfter.
        foreach (string malformedWire in new[]
        {
            """{"queueName":"dlq","QueueName":"dlq2","activeMessages":0,"deadLetterMessages":0,"scheduledMessages":0,"reasonCounts":[],"items":[]}""",
            """{"activeMessages":0,"deadLetterMessages":0,"scheduledMessages":0}"""
        })
        {
            using HttpClient badWireHttp = new(new StaticJsonHandler(malformedWire, prependBom: false));
            using HttpDurableIngestClient badWireClient = HttpDurableIngestClient.Create(
                new Uri("https://ingest.example.test"), null, null, httpClient: badWireHttp);
            await Assert.ThrowsAsync<DurableIngestUnavailableException>(() => badWireClient.GetDeadLettersAsync(5, ct));
        }

        using (HttpClient maxTimeoutHttp = new(new StaticJsonHandler(
            """{"queueName":"dlq","activeMessages":0,"deadLetterMessages":0,"scheduledMessages":0,"reasonCounts":[],"items":[]}""",
            prependBom: false))
        { Timeout = TimeSpan.FromMilliseconds(int.MaxValue) })
        using (HttpDurableIngestClient maxTimeoutClient = HttpDurableIngestClient.Create(
            new Uri("https://ingest.example.test"), null, null, httpClient: maxTimeoutHttp))
        {
            DurableIngestDeadLetterResponse ok = await maxTimeoutClient.GetDeadLettersAsync(5, ct);
            Assert.Equal("dlq", ok.QueueName);
        }

        // CustomLogSampleReader rejects invalid UTF-8 bytes and strips UTF-8 BOM without overcounting.
        using SqliteTemporaryDirectory temp = new();
        string invalidUtf8Log = Path.Combine(temp.Path, "corrupt.log");
        File.WriteAllBytes(invalidUtf8Log, [0xFF, 0xFE, 0xFD]);
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            CustomLogSampleReader.ReadAsync(new CustomLogInput(null, invalidUtf8Log), temp.Path, ct));

        string bomExactLog = Path.Combine(temp.Path, "bom-exact.log");
        byte[] bomExactBytes = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(new string('a', CustomLogParser.MaximumSampleBytes))];
        File.WriteAllBytes(bomExactLog, bomExactBytes);
        string readBomExact = await CustomLogSampleReader.ReadAsync(new CustomLogInput(null, bomExactLog), temp.Path, ct);
        Assert.Equal(CustomLogParser.MaximumSampleBytes, readBomExact.Length);

        // PrivacyProfileInspector.Preview handles null and oversized samples without throwing.
        string validProfile = PrivacyProfileApiTests.Profile("1.0.0");
        PrivacyProfilePreview nullPreview = PrivacyProfileInspector.Preview(validProfile, null);
        Assert.False(nullPreview.Valid);
        Assert.Contains("empty", nullPreview.Errors[0], StringComparison.OrdinalIgnoreCase);

        string hugeSample = "{\"msg\":\"" + new string('x', PrivacyProfileInspector.MaximumSampleBytes) + "\"}";
        PrivacyProfilePreview oversizedPreview = PrivacyProfileInspector.Preview(validProfile, hugeSample);
        Assert.False(oversizedPreview.Valid);
        Assert.Contains("too large", oversizedPreview.Errors[0], StringComparison.OrdinalIgnoreCase);

        // GET /api/collectors rejects numeric enum ordinals (?status=0), accepts named statuses,
        // and POST /api/durable-ingest/dead-letters/replay handles lone surrogates in justification cleanly.
        await using WebApplication app = ManagementApplication.Build(
            [
                "--BOWER_AUTH_MODE=development",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(temp.Path, "status-enum.db")}"
            ],
            builder =>
            {
                builder.WebHost.UseTestServer();
                builder.Services.AddSingleton<IDurableIngestClient>(new ConfiguredNoOpDurableIngestClient());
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

        using HttpClient apiClient = app.GetTestClient();
        using HttpRequestMessage numericStatusReq = new(HttpMethod.Get, "/api/collectors?status=0");
        numericStatusReq.Headers.Add("X-Test-Roles", BowerRoles.Viewer);
        numericStatusReq.Headers.Add("X-Test-Oid", "viewer-oid");
        using HttpResponseMessage numericStatusResp = await apiClient.SendAsync(numericStatusReq, ct);
        Assert.Equal(HttpStatusCode.BadRequest, numericStatusResp.StatusCode);

        using HttpRequestMessage namedStatusReq = new(HttpMethod.Get, "/api/collectors?status=active");
        namedStatusReq.Headers.Add("X-Test-Roles", BowerRoles.Viewer);
        namedStatusReq.Headers.Add("X-Test-Oid", "viewer-oid");
        using HttpResponseMessage namedStatusResp = await apiClient.SendAsync(namedStatusReq, ct);
        Assert.Equal(HttpStatusCode.OK, namedStatusResp.StatusCode);

        using HttpRequestMessage surrogateReplayReq = new(HttpMethod.Post, "/api/durable-ingest/dead-letters/replay")
        {
            Content = new StringContent(
                """{"sequenceNumbers":[1],"maxCount":1,"justification":"operator \uD800 replay note"}""",
                Encoding.UTF8,
                "application/json")
        };
        surrogateReplayReq.Headers.Add("X-Test-Roles", BowerRoles.Operator);
        surrogateReplayReq.Headers.Add("X-Test-Oid", "operator-oid");
        using HttpResponseMessage surrogateReplayResp = await apiClient.SendAsync(surrogateReplayReq, ct);
        Assert.Equal(HttpStatusCode.BadRequest, surrogateReplayResp.StatusCode);

        // A valid surrogate pair spanning the 64-char audit reason truncation boundary must not split into a lone surrogate.
        string boundaryReason = new string('r', 63) + "\U0001F600tail";
        using HttpRequestMessage boundaryReplayReq = new(HttpMethod.Post, "/api/durable-ingest/dead-letters/replay")
        {
            Content = JsonContent.Create(
                new DurableIngestReplayRequest([1], boundaryReason, 1, "Operator replay after transient outage"),
                ManagementJsonContext.Default.DurableIngestReplayRequest)
        };
        boundaryReplayReq.Headers.Add("X-Test-Roles", BowerRoles.Operator);
        boundaryReplayReq.Headers.Add("X-Test-Oid", "operator-oid");
        using HttpResponseMessage boundaryReplayResp = await apiClient.SendAsync(boundaryReplayReq, ct);
        Assert.Equal(HttpStatusCode.OK, boundaryReplayResp.StatusCode);

        using HttpRequestMessage auditReq = new(HttpMethod.Get, "/api/audit");
        auditReq.Headers.Add("X-Test-Roles", BowerRoles.Viewer);
        auditReq.Headers.Add("X-Test-Oid", "viewer-oid");
        using HttpResponseMessage auditResp = await apiClient.SendAsync(auditReq, ct);
        Assert.Equal(HttpStatusCode.OK, auditResp.StatusCode);
        List<AuditRecord>? auditRows = await auditResp.Content.ReadFromJsonAsync(
            ManagementJsonContext.Default.ListAuditRecord, ct);
        Assert.NotNull(auditRows);
        Assert.NotEmpty(auditRows);
        Assert.All(auditRows, row =>
        {
            Assert.False(ContainsUnpairedSurrogate(row.TargetId));
            if (row.Justification is not null)
            {
                Assert.False(ContainsUnpairedSurrogate(row.Justification));
            }
        });
    }

    private static bool ContainsUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(current))
            {
                return true;
            }
        }

        return false;
    }

    private sealed class ConfiguredNoOpDurableIngestClient : IDurableIngestClient
    {
        public bool Configured => true;

        public string? CollectorHost => "ingest.example.test";

        public Task<DurableIngestDeadLetterResponse> GetDeadLettersAsync(int maxCount, CancellationToken cancellationToken) =>
            Task.FromResult(new DurableIngestDeadLetterResponse(true, CollectorHost, "bower-events", 0, 0, 0, [], []));

        public Task<DurableIngestReplayResponse> ReplayDeadLettersAsync(
            DurableIngestReplayRequest request, DateTimeOffset requestedAtUtc, CancellationToken cancellationToken) =>
            Task.FromResult(new DurableIngestReplayResponse(0, 0, [], requestedAtUtc));
    }

    private sealed class FixedTokenCredential(string value) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new(value, DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new AccessToken(value, DateTimeOffset.UtcNow.AddHours(1)));
    }

    private sealed class StaticJsonHandler(string json, bool prependBom) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(json);
            byte[] payload = prependBom ? [0xEF, 0xBB, 0xBF, .. utf8] : utf8;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(payload)
            });
        }
    }

    private sealed class StallingBodyHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = new(HttpStatusCode.OK)
            {
                Content = new StreamContent(new StallingStream())
            };
            return Task.FromResult(response);
        }
    }

    private sealed class StallingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            return 0;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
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

    private sealed class BrokenErrorBodyHandler(HttpStatusCode statusCode) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(statusCode)
            {
                Content = new StreamContent(new ThrowingReadStream())
            });
    }

    private sealed class ThrowingReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("connection reset");
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("connection reset"));
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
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

    [Fact]
    public void SetupCanary_TryReadSentId_RejectsDuplicateKeysAndExcessiveDepth()
    {
        Assert.Equal("evt-123", SetupCanaryService.TryReadSentId("""{"eventId":"evt-123"}""", "eventId"));
        Assert.Null(SetupCanaryService.TryReadSentId("""{"eventId":"first","eventId":"second"}""", "eventId"));
        string deep = new string('[', 40) + new string(']', 40);
        Assert.Null(SetupCanaryService.TryReadSentId(deep, "eventId"));
    }

    [Fact]
    public void PackGalleryService_ResolveTrusted_IgnoresUnreadableOrCorruptSiblingArchive()
    {
        using TemporaryDirectory temp = new();
        string galleryDir = Path.Combine(temp.Path, "gallery");
        string sourceDir = Path.Combine(temp.Path, "pack-src");
        Directory.CreateDirectory(galleryDir);
        Directory.CreateDirectory(Path.Combine(sourceDir, "policies"));

        (string privatePem, string publicPem, _) = Bower.Integrity.DetachedSigner.GenerateKeyPair();
        string pubKeyPath = Path.Combine(temp.Path, "pub.pem");
        File.WriteAllText(pubKeyPath, publicPem);

        File.WriteAllText(Path.Combine(sourceDir, "pack.yaml"), """
            apiVersion: bower.security/v1
            kind: Pack
            metadata:
              id: gallery-test
              version: 1.0.0
              name: Gallery Test
              description: Signed pack for gallery resolution testing
              owner: Security
            policies:
              - policies/auth.yaml
            """);

        File.WriteAllText(Path.Combine(sourceDir, "policies", "auth.yaml"), """
            apiVersion: bower.security/v1
            kind: TelemetryPolicy
            metadata:
              id: BWR-POL-GALLERY-TEST
              name: Gallery test
              version: 1.0.0
              owner: Security
            match:
              eventCategories: [authentication]
              eventTypes: [authentication_failure]
            requirements:
              requiredFields: [timeGenerated, eventType, eventResult, application.name]
            decision:
              action: accept
              minimumValueScore: 50
            """);

        _ = Bower.Packs.PackArchive.Build(sourceDir, privatePem, galleryDir);

        // Place an alphabetically earlier unreadable archive (and a corrupt archive) beside it.
        string corruptArchive = Path.Combine(galleryDir, "00-corrupt.bowerpack");
        File.WriteAllText(corruptArchive, "not a zip archive");

        string lockedArchive = Path.Combine(galleryDir, "01-locked.bowerpack");
        File.WriteAllText(lockedArchive, "locked");
        using FileStream exclusiveLock = new(lockedArchive, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        bool chmodApplied = false;
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(lockedArchive, UnixFileMode.None);
            chmodApplied = true;
        }

        try
        {
            PackGalleryService service = new(galleryDir, [pubKeyPath]);
            (Bower.Packs.LoadedPack? pack, string? refusal) = service.ResolveTrusted("gallery-test", "1.0.0");
            Assert.NotNull(pack);
            Assert.Null(refusal);
            Assert.Equal("gallery-test", pack.Manifest.Id);
        }
        finally
        {
            if (chmodApplied && !OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(lockedArchive, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
    }
}
