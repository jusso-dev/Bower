using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Bower.Jobs;
using Bower.Management.Api;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Bower.UnitTests;

[Collection(SerialHostTests.Name)]
public sealed class ManagementApiTests
{
    [Theory]
    [InlineData("/api/overview", "")]
    [InlineData("/api/collectors", "Bower.Collector")]
    [InlineData("/api/jobs", "Bower.Collector")]
    public async Task ReadEndpoints_RequireInteractiveRole(string path, string roles)
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(directory, cancellationToken);
        HttpClient client = Client(app, roles);

        using HttpResponseMessage response = await client.GetAsync(path, cancellationToken);

        Assert.True(
            response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden,
            $"{path} returned {response.StatusCode}");
    }

    [Fact]
    public async Task Jobs_ListsRecurringManagementJobsForViewers()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(directory, cancellationToken);

        BackgroundJobStatus[]? jobs = await Client(app, BowerRoles.Viewer)
            .GetFromJsonAsync<BackgroundJobStatus[]>("/api/jobs", cancellationToken);

        Assert.Equal(["alert-notifications", "collector-inactivity", "collector-staleness"], jobs!.Select(job => job.Id));
        Assert.Equal("*/5 * * * *", jobs!.Single(job => job.Id == "collector-staleness").Schedule);
    }

    [Fact]
    public async Task TriggerJob_RequiresAdministratorAndIsAudited()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(directory, cancellationToken);

        using HttpResponseMessage asOperator = await Client(app, BowerRoles.Operator)
            .PostAsync("/api/jobs/collector-staleness/trigger", null, cancellationToken);
        using HttpResponseMessage unknown = await Client(app, BowerRoles.Administrator)
            .PostAsync("/api/jobs/not-a-job/trigger", null, cancellationToken);
        using HttpResponseMessage asAdministrator = await Client(app, BowerRoles.Administrator)
            .PostAsync("/api/jobs/collector-staleness/trigger", null, cancellationToken);
        AuditRecord[]? audit = await Client(app, BowerRoles.Viewer)
            .GetFromJsonAsync<AuditRecord[]>("/api/audit", cancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, asOperator.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, asAdministrator.StatusCode);
        Assert.Contains(audit!, item => item.Action == "job.triggered" && item.TargetId == "collector-staleness");
    }

    [Fact]
    public async Task Heartbeat_StoresCollectorJobReports()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(directory, cancellationToken);
        HttpClient collector = Client(app, BowerRoles.Collector);
        HttpClient administrator = Client(app, BowerRoles.Administrator);

        using HttpResponseMessage registered = await collector.PostAsJsonAsync(
            "/api/collectors/register",
            new CollectorRegistration("edge-01", "edge-01", "test", "0.1.0", "c", "p", [], []),
            cancellationToken);
        using HttpResponseMessage approved = await administrator.PostAsJsonAsync(
            "/api/approvals/edge-01/approve",
            new ApprovalRequest("Expected test collector"),
            cancellationToken);
        using HttpResponseMessage heartbeat = await collector.PostAsJsonAsync(
            "/api/collectors/edge-01/heartbeat",
            new CollectorHeartbeat(
                "0.1.0", "c", "p", 3, "healthy", [], [],
                [new BackgroundJobStatus("queue-retention", "0 * * * *", TestEvents.Now, "Succeeded", null)]),
            cancellationToken);
        CollectorRecord? record = await administrator.GetFromJsonAsync<CollectorRecord>(
            "/api/collectors/edge-01",
            ApiJson,
            cancellationToken);

        Assert.Equal(HttpStatusCode.Accepted, registered.StatusCode);
        Assert.Equal(HttpStatusCode.OK, approved.StatusCode);
        Assert.Equal(HttpStatusCode.OK, heartbeat.StatusCode);
        BackgroundJobStatus job = Assert.Single(record!.Jobs!);
        Assert.Equal("queue-retention", job.Id);
        Assert.Equal("Succeeded", job.LastState);
    }

    [Fact]
    public async Task Register_ReturnsFixedErrorWithoutInternalDetail()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(directory, cancellationToken);

        using HttpResponseMessage response = await Client(app, BowerRoles.Collector).PostAsJsonAsync(
            "/api/collectors/register",
            new CollectorRegistration("", "", "test", "0.1.0", "c", "p", [], []),
            cancellationToken);
        string body = await response.Content.ReadAsStringAsync(cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Collector registration is invalid.", body, StringComparison.Ordinal);
        Assert.DoesNotContain("Parameter", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fleet_DesiredPolicyDriftLedgerWitnessAndReinstate()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(directory, cancellationToken);
        HttpClient collector = Client(app, BowerRoles.Collector);
        HttpClient admin = Client(app, BowerRoles.Administrator);
        await collector.PostAsJsonAsync("/api/collectors/register",
            new CollectorRegistration("edge-02", "edge-02", "test", "0.1.0", "c", "sha256:running", [], []), cancellationToken);
        await admin.PostAsJsonAsync("/api/approvals/edge-02/approve", new ApprovalRequest("ok"), cancellationToken);

        async Task<CollectorRecord> HeartbeatAsync(long sequence, string hash)
        {
            using HttpResponseMessage response = await collector.PostAsJsonAsync(
                "/api/collectors/edge-02/heartbeat",
                new CollectorHeartbeat("0.1.0", "c", "sha256:running", 0, "healthy", [], [], null, new LedgerReport(sequence, hash), 0),
                cancellationToken);
            return (await response.Content.ReadFromJsonAsync<CollectorRecord>(ApiJson, cancellationToken))!;
        }

        using HttpResponseMessage desired = await admin.PostAsJsonAsync(
            "/api/collectors/edge-02/desired-policy",
            new DesiredPolicyRequest("sha256:approved-bundle", "Roll out pack 1.1.0"),
            cancellationToken);
        CollectorRecord drifted = await HeartbeatAsync(10, "hash-10");
        CollectorRecord advanced = await HeartbeatAsync(12, "hash-12");
        CollectorRecord regressed = await HeartbeatAsync(11, "rewritten");
        using HttpResponseMessage suspend = await admin.PostAsJsonAsync(
            "/api/collectors/edge-02/suspend", new ApprovalRequest("maintenance"), cancellationToken);
        using HttpResponseMessage reinstate = await admin.PostAsJsonAsync(
            "/api/collectors/edge-02/reinstate", new ApprovalRequest("back in service"), cancellationToken);
        using HttpResponseMessage asOperator = await Client(app, BowerRoles.Operator).PostAsJsonAsync(
            "/api/collectors/edge-02/desired-policy", new DesiredPolicyRequest(null, "clear"), cancellationToken);
        AuditRecord[]? audit = await admin.GetFromJsonAsync<AuditRecord[]>("/api/audit", cancellationToken);
        CollectorRecord? final = await admin.GetFromJsonAsync<CollectorRecord>("/api/collectors/edge-02", ApiJson, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, desired.StatusCode);
        Assert.False(drifted.PolicyInSync);
        Assert.Equal("healthy", advanced.DeliveryStatus);
        Assert.Equal("ledger-regression", regressed.DeliveryStatus);
        Assert.Equal(12, final!.LedgerSequence);
        Assert.Equal(HttpStatusCode.OK, suspend.StatusCode);
        Assert.Equal(HttpStatusCode.OK, reinstate.StatusCode);
        Assert.Equal(CollectorStatus.Approved, final.Status);
        Assert.Equal(HttpStatusCode.Forbidden, asOperator.StatusCode);
        Assert.Contains(audit!, item => item.Action == "collector.ledger-regression");
        Assert.Contains(audit!, item => item.Action == "collector.desired-policy-set");
        Assert.Contains(audit!, item => item.Action == "collector.reinstated");
    }

    [Fact]
    public async Task InactivityJob_SuspendsSilentCollectors()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        ManagementStore store = new(Path.Combine(directory.Path, "management.db"));
        await store.InitializeAsync(cancellationToken);
        await store.RegisterAsync(
            new CollectorRegistration("old-01", "old-01", "test", "0.1.0", "c", "p", [], []),
            "principal", TestEvents.Now, cancellationToken);
        await store.DecideAsync("old-01", CollectorStatus.Approved, "approved", "ok", "admin", "Admin", TestEvents.Now, cancellationToken);

        int suspended = await store.SuspendInactiveAsync(TestEvents.Now.AddDays(1), TestEvents.Now.AddDays(31), cancellationToken);
        CollectorRecord? record = await store.GetAsync("old-01", cancellationToken);

        Assert.Equal(1, suspended);
        Assert.Equal(CollectorStatus.Suspended, record!.Status);
        await Assert.ThrowsAsync<CollectorStateException>(() => store.HeartbeatAsync(
            "old-01", new CollectorHeartbeat("0.1.0", "c", "p", 0, "healthy", [], []), "principal", TestEvents.Now.AddDays(32), cancellationToken));
    }

    [Fact]
    public async Task ConsoleConfig_IsServedAnonymouslyFromSettings()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(
            directory,
            cancellationToken,
            "--Bower:Console:ClientId=11111111-1111-1111-1111-111111111111",
            "--Bower:Console:ApiScope=api://bower/Bower.Access",
            "--Bower:Console:RedirectUri=https://bower.example.test/</script>");

        using HttpResponseMessage response = await app.GetTestClient()
            .GetAsync("/config.js", cancellationToken);
        string body = await response.Content.ReadAsStringAsync(cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith("window.__BOWER_CONFIG__ = {", body, StringComparison.Ordinal);
        Assert.Contains("\"entraClientId\":\"11111111-1111-1111-1111-111111111111\"", body, StringComparison.Ordinal);
        Assert.Contains("\"entraTenantId\":\"00000000-0000-0000-0000-000000000000\"", body, StringComparison.Ordinal);
        Assert.DoesNotContain("</script>", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ConsoleAssets_LoadWithoutSignInWhileApiStaysProtected()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        string webRoot = Path.Combine(directory.Path, "wwwroot");
        Directory.CreateDirectory(Path.Combine(webRoot, "assets"));
        File.WriteAllText(Path.Combine(webRoot, "index.html"), "<!doctype html><div id=\"root\"></div>");
        File.WriteAllText(Path.Combine(webRoot, "assets", "app.js"), "console.log('bower');");
        await using WebApplication app = await StartAsync(directory, cancellationToken, $"--webroot={webRoot}");
        HttpClient anonymous = app.GetTestClient();

        using HttpResponseMessage asset = await anonymous.GetAsync("/assets/app.js", cancellationToken);
        using HttpResponseMessage index = await anonymous.GetAsync("/", cancellationToken);
        using HttpResponseMessage deepLink = await anonymous.GetAsync("/jobs", cancellationToken);
        using HttpResponseMessage api = await anonymous.GetAsync("/api/overview", cancellationToken);

        Assert.Equal(HttpStatusCode.OK, asset.StatusCode);
        Assert.Equal(HttpStatusCode.OK, index.StatusCode);
        Assert.Equal(HttpStatusCode.OK, deepLink.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, api.StatusCode);
    }

    [Fact]
    public async Task ConsoleConfig_IsNotGeneratedWhenUnset()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        await using WebApplication app = await StartAsync(directory, cancellationToken);

        using HttpResponseMessage response = await app.GetTestClient()
            .GetAsync("/config.js", cancellationToken);

        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task StalenessJob_MarksSilentCollectorsOnceAndAudits()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        ManagementStore store = new(Path.Combine(directory.Path, "management.db"));
        await store.InitializeAsync(cancellationToken);
        await store.RegisterAsync(
            new CollectorRegistration("quiet-01", "quiet-01", "test", "0.1.0", "c", "p", [], []),
            "collector-principal",
            TestEvents.Now,
            cancellationToken);
        await store.DecideAsync(
            "quiet-01", CollectorStatus.Approved, "approved", "ok", "admin", "Admin",
            TestEvents.Now, cancellationToken);

        int first = await store.MarkStaleAsync(
            TestEvents.Now.AddMinutes(30), TestEvents.Now.AddMinutes(45), cancellationToken);
        int second = await store.MarkStaleAsync(
            TestEvents.Now.AddMinutes(30), TestEvents.Now.AddMinutes(50), cancellationToken);
        CollectorRecord? record = await store.GetAsync("quiet-01", cancellationToken);
        IReadOnlyList<AuditRecord> audit = await store.ListAuditAsync(cancellationToken);

        Assert.Equal(1, first);
        Assert.Equal(0, second);
        Assert.Equal("stale", record!.DeliveryStatus);
        Assert.Single(audit, item => item.Action == "collector.stale");
    }

    [Theory]
    [InlineData("--Bower:Entra:TenantId=", "--Bower:Entra:Audience=api://bower-test")]
    [InlineData("--Bower:Entra:TenantId=common", "--Bower:Entra:Audience=api://bower-test")]
    [InlineData("--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=")]
    [InlineData("--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=*")]
    [InlineData("--BOWER_AUTH_MODE=invalid-mode", "--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=api://bower-test")]
    [InlineData("--BOWER_MANAGEMENT_RATE_PER_MINUTE=0", "--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=api://bower-test")]
    [InlineData("--BOWER_MANAGEMENT_ENROLMENT_RATE_PER_MINUTE=not-a-number", "--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=api://bower-test")]
    [InlineData("--BOWER_COLLECTOR_INACTIVE_DAYS=0", "--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=api://bower-test")]
    [InlineData("--BOWER_MANAGEMENT_TRUSTED_PROXIES=not-an-ip", "--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=api://bower-test")]
    [InlineData("--BOWER_MANAGEMENT_LISTEN_URL=ftp://127.0.0.1:4320", "--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000", "--Bower:Entra:Audience=api://bower-test")]
    public void Startup_RejectsInvalidEntraRateLimitProxyAndListenConfiguration(params string[] args)
    {
        using TemporaryDirectory directory = new();
        string[] fullArgs = [$"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(directory.Path, "management.db")}", .. args];

        Assert.Throws<InvalidOperationException>(() =>
            ManagementApplication.Build(fullArgs, environmentName: "Production"));
    }

    [Fact]
    public void StartupOptions_RejectUnsafeCanaryAndIncompleteOrCleartextAlertEmailConfig()
    {
        using TemporaryDirectory directory = new();
        string passwordFile = Path.Combine(directory.Path, "smtp.pass");
        File.WriteAllText(passwordFile, "fake-test-password");

        IConfiguration BuildConfig(Dictionary<string, string?> values) =>
            new ConfigurationBuilder().AddInMemoryCollection(values).Build();

        // Non-loopback http:// canary URL is refused; half-configured canary is refused.
        Assert.Throws<InvalidOperationException>(() => SetupCanaryOptions.FromConfiguration(BuildConfig(new()
        {
            ["Bower:Setup:Canary:CollectorUrl"] = "http://collector.internal:4319",
            ["Bower:Setup:Canary:IngestTokenFile"] = passwordFile
        })));
        Assert.Throws<InvalidOperationException>(() => SetupCanaryOptions.FromConfiguration(BuildConfig(new()
        {
            ["Bower:Setup:Canary:CollectorUrl"] = "https://collector.internal:4319"
        })));

        // Incomplete SMTP, invalid email address, and cleartext SMTP credentials are refused.
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(BuildConfig(new()
        {
            ["BOWER_ALERT_EMAIL_HOST"] = "smtp.example.test"
        })));
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(BuildConfig(new()
        {
            ["BOWER_ALERT_EMAIL_HOST"] = "smtp.example.test",
            ["BOWER_ALERT_EMAIL_FROM"] = "not-an-email",
            ["BOWER_ALERT_EMAIL_TO"] = "ops@example.test"
        })));
        Assert.Throws<InvalidOperationException>(() => AlertNotificationOptions.FromConfiguration(BuildConfig(new()
        {
            ["BOWER_ALERT_EMAIL_HOST"] = "smtp.example.test",
            ["BOWER_ALERT_EMAIL_FROM"] = "alerts@example.test",
            ["BOWER_ALERT_EMAIL_TO"] = "ops@example.test",
            ["BOWER_ALERT_EMAIL_USERNAME"] = "alerts",
            ["BOWER_ALERT_EMAIL_PASSWORD_FILE"] = passwordFile,
            ["BOWER_ALERT_EMAIL_USE_TLS"] = "false"
        })));
    }

    internal static readonly System.Text.Json.JsonSerializerOptions ApiJson =
        new(System.Text.Json.JsonSerializerDefaults.Web)
        {
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
        };

    internal static Task<WebApplication> StartAsync(
        TemporaryDirectory directory,
        CancellationToken cancellationToken,
        params string[] extraArgs) =>
        StartAsync(directory, null, cancellationToken, extraArgs);

    internal static Task<WebApplication> StartAsync(
        TemporaryDirectory directory,
        TimeProvider? clock,
        CancellationToken cancellationToken,
        params string[] extraArgs) =>
        StartAsync(directory, null, clock, cancellationToken, extraArgs);

    internal static async Task<WebApplication> StartAsync(
        TemporaryDirectory directory,
        Action<IServiceCollection>? services,
        TimeProvider? clock,
        CancellationToken cancellationToken,
        params string[] extraArgs)
    {
        WebApplication app = ManagementApplication.Build(
            [
                "--Bower:Entra:TenantId=00000000-0000-0000-0000-000000000000",
                "--Bower:Entra:Audience=api://bower-test",
                $"--BOWER_MANAGEMENT_DB_PATH={Path.Combine(directory.Path, "management.db")}",
                .. extraArgs
            ],
            builder =>
            {
                builder.WebHost.UseTestServer();
                builder.Services
                    .AddAuthentication(HeaderAuthenticationHandler.SchemeName)
                    .AddScheme<AuthenticationSchemeOptions, HeaderAuthenticationHandler>(
                        HeaderAuthenticationHandler.SchemeName,
                        _ => { });
                if (clock is not null)
                {
                    builder.Services.AddSingleton(clock);
                }

                services?.Invoke(builder.Services);
            },
            environmentName: "Production");
        await ManagementApplication.InitializeAsync(app, cancellationToken);
        await app.StartAsync(cancellationToken);
        return app;
    }

    internal static HttpClient Client(WebApplication app, string roles, string? objectId = null)
    {
        HttpClient client = app.GetTestClient();
        if (!string.IsNullOrEmpty(roles))
        {
            client.DefaultRequestHeaders.Add(HeaderAuthenticationHandler.RolesHeader, roles);
        }

        if (objectId is not null)
        {
            client.DefaultRequestHeaders.Add(HeaderAuthenticationHandler.ObjectIdHeader, objectId);
        }

        return client;
    }

    /// <summary>Test-only scheme: authenticates when the roles header is present.</summary>
    private sealed class HeaderAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public const string SchemeName = "BowerTest";
        public const string RolesHeader = "X-Test-Roles";

        /// <summary>Optional: overrides the default <c>principal-{roles}</c> object id.</summary>
        public const string ObjectIdHeader = "X-Test-Oid";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue(RolesHeader, out Microsoft.Extensions.Primitives.StringValues roles))
            {
                // As the production selector: enrolled-collector assertions use the real credential scheme.
                return CollectorEnrolment.HasAssertion(Request)
                    ? Context.AuthenticateAsync(CollectorCredentialAuthenticationHandler.SchemeName)
                    : Task.FromResult(AuthenticateResult.NoResult());
            }

            List<Claim> claims =
            [
                new("oid", Request.Headers.TryGetValue(ObjectIdHeader, out Microsoft.Extensions.Primitives.StringValues oid)
                    ? oid.ToString()
                    : $"principal-{roles}"),
                new("name", "Test principal")
            ];
            claims.AddRange(roles.ToString()
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(role => new Claim("roles", role)));
            ClaimsIdentity identity = new(claims, SchemeName, "name", "roles");
            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
        }
    }
}
