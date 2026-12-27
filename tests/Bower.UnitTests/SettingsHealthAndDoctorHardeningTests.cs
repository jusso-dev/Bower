using System.Net;
using System.Text;
using System.Text.Json;
using Bower.Abstractions;
using Bower.Agent.Cloud;
using Bower.Agent.Docker;
using Bower.Cli.Commands;
using Bower.Collector;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Packs;
using Bower.Persistence;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Bower.UnitTests;

public sealed class SettingsHealthAndDoctorHardeningTests
{
    private static Dictionary<string, string> MinimalCollectorEnv() => new(StringComparer.Ordinal)
    {
        ["BOWER_COLLECTOR_ID"] = "edge-01",
        ["BOWER_OUTPUT"] = "none"
    };

    [Theory]
    [InlineData("BOWER_DCE_ENDPOINT", "http://example.ingest.monitor.azure.com")]
    [InlineData("BOWER_DCE_ENDPOINT", "https://user:pass@example.ingest.monitor.azure.com")]
    [InlineData("BOWER_DCE_ENDPOINT", "https://example.ingest.monitor.azure.com?sig=abc")]
    [InlineData("BOWER_DCE_ENDPOINT", "https://example.ingest.monitor.azure.com#frag")]
    [InlineData("BOWER_DCE_ENDPOINT", "not-a-url")]
    [InlineData("BOWER_MANAGEMENT_ENDPOINT", "ftp://mgmt.example")]
    [InlineData("BOWER_MANAGEMENT_ENDPOINT", "https://user:pass@mgmt.example")]
    [InlineData("BOWER_MANAGEMENT_ENDPOINT", "https://mgmt.example?token=1")]
    [InlineData("BOWER_MANAGEMENT_ENDPOINT", "https://mgmt.example#section")]
    [InlineData("BOWER_MANAGEMENT_ENDPOINT", "not-a-url")]
    public void CollectorSettings_RejectsInvalidOrUnsafeEndpointUrls(string name, string value)
    {
        Dictionary<string, string> env = MinimalCollectorEnv();
        env[name] = value;

        Assert.Throws<InvalidOperationException>(() =>
            CollectorSettings.FromEnvironment(key => env.GetValueOrDefault(key)));
    }

    [Theory]
    [InlineData("BOWER_SINGLE_TRUST_DOMAIN", "yes")]
    [InlineData("BOWER_SINGLE_TRUST_DOMAIN", "1")]
    [InlineData("BOWER_MANAGED_PRIVACY_ALLOW_DEFAULT", "maybe")]
    [InlineData("BOWER_ALLOW_UNAUTHENTICATED_INGEST", "enabled")]
    [InlineData("BOWER_MANAGEMENT_ENROLMENT_TOKEN_REMOVE_AFTER_USE", "nope")]
    public void CollectorSettings_RejectsInvalidBooleanValues(string name, string value)
    {
        Dictionary<string, string> env = MinimalCollectorEnv();
        env[name] = value;

        InvalidOperationException error = Assert.Throws<InvalidOperationException>(() =>
            CollectorSettings.FromEnvironment(key => env.GetValueOrDefault(key)));
        Assert.Contains($"{name} must be true or false", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("BOWER_QUEUE_RETENTION_HOURS", "2147483647")]
    [InlineData("BOWER_QUEUE_PRESSURE_RETENTION_MINUTES", "999999999999999999")]
    [InlineData("BOWER_DELIVERY_LEASE_SECONDS", "999999999999999999")]
    public void CollectorSettings_RejectsOverflowingTimeSpansWithoutOverflowException(string name, string value)
    {
        Dictionary<string, string> env = MinimalCollectorEnv();
        env[name] = value;

        Assert.Throws<InvalidOperationException>(() =>
            CollectorSettings.FromEnvironment(key => env.GetValueOrDefault(key)));
    }

    [Fact]
    public void CollectorSettings_BlankStringEnvVarsFallBackToDefaultsAndOversizedTokenFileIsRejected()
    {
        Dictionary<string, string> env = MinimalCollectorEnv();
        env["BOWER_POLICY_DIRECTORY"] = "   ";
        env["BOWER_QUEUE_PATH"] = "";
        env["BOWER_STREAM_NAME"] = "   ";

        CollectorSettings parsed = CollectorSettings.FromEnvironment(key => env.GetValueOrDefault(key));
        Assert.False(string.IsNullOrWhiteSpace(parsed.PolicyDirectory));
        Assert.False(string.IsNullOrWhiteSpace(parsed.QueuePath));
        Assert.Equal("Custom-BowerSecurity", parsed.StreamName);

        using TemporaryDirectory dir = new();
        string bigTokenFile = Path.Combine(dir.Path, "token.txt");
        File.WriteAllText(bigTokenFile, new string('t', 5000));
        env["BOWER_INGEST_TOKEN_FILE"] = bigTokenFile;

        InvalidOperationException error = Assert.Throws<InvalidOperationException>(() =>
            CollectorSettings.FromEnvironment(key => env.GetValueOrDefault(key)));
        Assert.Contains("at most 4096 bytes", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void HttpOutputSettings_RejectsUnresolvedSettingReferenceAndOversizedTokenFile()
    {
        Dictionary<string, string> env = new(StringComparer.Ordinal)
        {
            ["BOWER_HTTP_URL"] = "https://hec.example.test/services/collector/event",
            ["BOWER_HTTP_TOKEN"] = "@Microsoft.KeyVault(SecretUri=https://vault.example/secrets/hec)"
        };

        HttpOutputSettings? inlineLoaded = HttpOutputSettings.FromEnvironment(key => env.GetValueOrDefault(key));
        Assert.NotNull(inlineLoaded);
        InvalidOperationException inlineError = Assert.Throws<InvalidOperationException>(() =>
            HttpOutputSettings.Validate("http", inlineLoaded, "edge-01"));
        Assert.DoesNotContain("vault.example", inlineError.Message, StringComparison.Ordinal);

        using TemporaryDirectory dir = new();
        string refFile = Path.Combine(dir.Path, "hec-ref.txt");
        File.WriteAllText(refFile, "@Microsoft.KeyVault(SecretUri=https://vault.example/secrets/hec)");
        env.Remove("BOWER_HTTP_TOKEN");
        env["BOWER_HTTP_TOKEN_FILE"] = refFile;

        HttpOutputSettings? loadedRef = HttpOutputSettings.FromEnvironment(key => env.GetValueOrDefault(key));
        Assert.NotNull(loadedRef);
        InvalidOperationException fileRefError = Assert.Throws<InvalidOperationException>(() => loadedRef.ReadToken());
        Assert.DoesNotContain("vault.example", fileRefError.Message, StringComparison.Ordinal);

        string bigFile = Path.Combine(dir.Path, "hec-big.txt");
        File.WriteAllText(bigFile, new string('a', 5000));
        env["BOWER_HTTP_TOKEN_FILE"] = bigFile;

        HttpOutputSettings? loadedBig = HttpOutputSettings.FromEnvironment(key => env.GetValueOrDefault(key));
        Assert.NotNull(loadedBig);
        InvalidOperationException bigError = Assert.Throws<InvalidOperationException>(() => loadedBig.ReadToken());
        Assert.Contains("at most 4096 bytes", bigError.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CollectorStartupSources_RejectsInvalidManagedPrivacyTrustedKeyAtStartup()
    {
        using TemporaryDirectory dir = new();
        string badKey = Path.Combine(dir.Path, "bad-key.pem");
        File.WriteAllText(badKey, "not-a-valid-pem-key");
        string policyDir = Path.Combine(AppContext.BaseDirectory, "policies", "default");

        CollectorSettings settings = new()
        {
            CollectorId = "edge-01",
            ListenUrl = "http://127.0.0.1:4319",
            PolicyDirectory = policyDir,
            QueuePath = Path.Combine(dir.Path, "queue.db"),
            OutputType = "none",
            PrivacyProfileSource = "management",
            ManagedPrivacyTrustedKeyFiles = [badKey],
            ManagementEndpoint = new Uri("https://mgmt.example")
        };
        PolicyBundle bundle = PolicyBundle.Load(new PolicyBundleSources { PolicyDirectory = policyDir });

        InvalidOperationException error = Assert.Throws<InvalidOperationException>(
            () => CollectorStartupSources.Load(settings, bundle));
        Assert.Contains("BOWER_MANAGED_PRIVACY_TRUSTED_KEYS", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CollectorHealthEndpoints_Return503WithNoStoreWhenQueueStoreFails()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory dir = new();
        string policyDir = Path.Combine(AppContext.BaseDirectory, "policies", "default");
        CollectorSettings settings = new()
        {
            CollectorId = "health-fault-01",
            Environment = "test",
            ListenUrl = "http://127.0.0.1:4319",
            PolicyDirectory = policyDir,
            QueuePath = Path.Combine(dir.Path, "queue.db"),
            OutputType = "none",
            IngestToken = "health-test-token-0123456789abcdef",
            SingleTrustDomain = true
        };

        FailingSnapshotStore failingStore = new();
        await using WebApplication app = CollectorApplication.Build(
            settings,
            configure: builder =>
            {
                builder.WebHost.UseTestServer();
                builder.Services.AddSingleton<IDurableEventStore>(failingStore);
            });
        await app.StartAsync(cancellation);

        try
        {
            using HttpClient client = app.GetTestClient();

            using HttpResponseMessage health = await client.GetAsync("/health", cancellation);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, health.StatusCode);
            Assert.Equal("no-store", health.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(health.Headers.GetValues("X-Content-Type-Options")));
            using JsonDocument healthDoc = JsonDocument.Parse(await health.Content.ReadAsStringAsync(cancellation));
            Assert.Equal("degraded", healthDoc.RootElement.GetProperty("status").GetString());

            using HttpResponseMessage live = await client.GetAsync("/health/live", cancellation);
            Assert.Equal(HttpStatusCode.OK, live.StatusCode);
            Assert.Equal("no-store", live.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(live.Headers.GetValues("X-Content-Type-Options")));

            using HttpResponseMessage unauthenticatedStatus = await client.GetAsync("/v1/status", cancellation);
            Assert.Equal(HttpStatusCode.Unauthorized, unauthenticatedStatus.StatusCode);
            Assert.Equal("no-store", unauthenticatedStatus.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(unauthenticatedStatus.Headers.GetValues("X-Content-Type-Options")));

            using HttpRequestMessage intakeRequest = new(HttpMethod.Get, "/health/intake");
            intakeRequest.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.IngestToken);
            using HttpResponseMessage intake = await client.SendAsync(intakeRequest, cancellation);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, intake.StatusCode);
            Assert.Equal("no-store", intake.Headers.CacheControl?.ToString());
            Assert.Equal("nosniff", Assert.Single(intake.Headers.GetValues("X-Content-Type-Options")));
            using JsonDocument intakeDoc = JsonDocument.Parse(await intake.Content.ReadAsStringAsync(cancellation));
            Assert.Equal("unavailable", intakeDoc.RootElement.GetProperty("status").GetString());
        }
        finally
        {
            await app.StopAsync(cancellation);
        }
    }

    [Fact]
    public void ManagedEndpointControlVerifier_ReturnsNullOnWrongJsonValueTypesInsteadOfThrowing()
    {
        (_, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        DateTimeOffset now = new(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);

        byte[] badEndpointJson = Encoding.UTF8.GetBytes("""
            {
              "kind": "bower.collector-endpoint-config/v1",
              "collectorId": 12345,
              "environment": true,
              "configId": "cfg-1",
              "configHash": "sha256:abc",
              "outputMode": 999,
              "intakePaused": "yes",
              "issuedAt": "2026-12-01T09:59:00Z",
              "expiresAt": "2026-12-01T12:00:00Z",
              "signature": { "algorithm": 1, "keyId": "k1", "value": "abc" }
            }
            """);
        byte[] badScopesJson = Encoding.UTF8.GetBytes("""
            {
              "kind": "bower.producer-scopes/v1",
              "collectorId": ["edge-01"],
              "environment": "production",
              "issuedAt": "2026-12-01T09:59:00Z",
              "expiresAt": "2026-12-01T12:00:00Z",
              "scopesHash": "sha256:abc",
              "scopes": [],
              "signature": { "algorithm": "ecdsa-p256-sha256", "keyId": 42, "value": "abc" }
            }
            """);

        Assert.Null(ManagedEndpointControlVerifier.VerifyEndpointConfig(badEndpointJson, "edge-01", [publicPem], now));
        Assert.Null(ManagedEndpointControlVerifier.VerifyProducerScopes(badScopesJson, "edge-01", [publicPem], now));
    }

    [Theory]
    [InlineData("1000000", 500)]
    [InlineData("200000", 100)]
    [InlineData("50000", 100)]
    [InlineData("10000000", 5000)]
    public void SystemdWatchdogOptions_HonoursSubTwoSecondWatchdogUsec(string usec, int expectedMs)
    {
        Dictionary<string, string> env = new(StringComparer.Ordinal)
        {
            ["NOTIFY_SOCKET"] = "/run/systemd/notify",
            ["WATCHDOG_USEC"] = usec
        };

        SystemdWatchdogOptions options = SystemdWatchdogOptions.FromEnvironment(key => env.GetValueOrDefault(key));
        Assert.True(options.IsEnabled);
        Assert.Equal(TimeSpan.FromMilliseconds(expectedMs), options.WatchdogInterval);
    }

    [Fact]
    public void CloudAgentAndSidecarSettings_ValidateStrictBooleansUrlsAndBoundedTokenFiles()
    {
        Dictionary<string, string> cloudEnv = new(StringComparer.Ordinal)
        {
            ["BOWER_AWS_SQS_QUEUE_URL"] = "https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower-events",
            ["BOWER_ENVIRONMENT"] = "   ",
            ["BOWER_CLOUD_HEARTBEAT_DIR"] = "  ",
            ["BOWER_REQUIRE_AU_REGION"] = "true"
        };
        CloudAgentSettings cloud = CloudAgentSettings.FromEnvironment(key => cloudEnv.GetValueOrDefault(key));
        Assert.Equal("production", cloud.Environment);
        Assert.Equal("/tmp/bower-cloud", cloud.HeartbeatDirectory);
        Assert.True(cloud.RequireAustralianRegion);

        cloudEnv["BOWER_REQUIRE_AU_REGION"] = "yes";
        Assert.Throws<InvalidOperationException>(() =>
            CloudAgentSettings.FromEnvironment(key => cloudEnv.GetValueOrDefault(key)));

        cloudEnv["BOWER_REQUIRE_AU_REGION"] = "true";
        cloudEnv["BOWER_COLLECTOR_URL"] = "https://collector.example?leak=1";
        Assert.Throws<InvalidOperationException>(() =>
            CloudAgentSettings.FromEnvironment(key => cloudEnv.GetValueOrDefault(key)));

        Dictionary<string, string> sidecarEnv = new(StringComparer.Ordinal)
        {
            ["BOWER_DOCKER_ROOT"] = "  ",
            ["BOWER_SIDECAR_STATE"] = "",
            ["BOWER_SIDECAR_HEARTBEAT"] = " ",
            ["BOWER_ENVIRONMENT"] = "  "
        };
        SidecarSettings sidecar = SidecarSettings.FromEnvironment(key => sidecarEnv.GetValueOrDefault(key));
        Assert.Equal("/var/lib/docker/containers", sidecar.DockerRoot);
        Assert.Equal("/var/lib/bower-sidecar/cursors.db", sidecar.StatePath);
        Assert.Equal("/tmp/bower-sidecar/heartbeat", sidecar.HeartbeatPath);
        Assert.Equal("production", sidecar.Environment);

        sidecarEnv["BOWER_DOCKER_READ_EXISTING"] = "1";
        Assert.Throws<InvalidOperationException>(() =>
            SidecarSettings.FromEnvironment(key => sidecarEnv.GetValueOrDefault(key)));

        sidecarEnv["BOWER_DOCKER_READ_EXISTING"] = "false";
        sidecarEnv["BOWER_COLLECTOR_URL"] = "not-a-url";
        Assert.Throws<InvalidOperationException>(() =>
            SidecarSettings.FromEnvironment(key => sidecarEnv.GetValueOrDefault(key)));
    }

    [Fact]
    public void CliOptions_IntAndLongThrowArgumentExceptionOnMalformedInputAndParse64BitSequences()
    {
        Assert.Throws<ArgumentException>(() => CliOptions.Int(["--max-events", "abc"], "--max-events", 10));
        Assert.Throws<ArgumentException>(() => CliOptions.Long(["--expect-sequence", "abc"], "--expect-sequence", 0));
        Assert.Equal(5_000_000_000L, CliOptions.Long(["--expect-sequence", "5000000000"], "--expect-sequence", 0));
    }

    [Fact]
    public async Task DoctorCheckCollector_ReportsDegradedHealthStatusDetailsAndTokenFileAuth()
    {
        using TemporaryDirectory dir = new();
        string tokenFile = Path.Combine(dir.Path, "ingest.token");
        File.WriteAllText(tokenFile, "doctor-file-token-123\n");
        string? observedAuth = null;

        StubHandler handler = new(request =>
        {
            if (request.RequestUri!.AbsolutePath == "/health")
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"status":"degraded"}""", Encoding.UTF8, "application/json")
                };
            }

            observedAuth = request.Headers.Authorization?.ToString();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""
                    {
                      "intakePaused": true,
                      "storage": { "state": "full" },
                      "recovery": { "ledgerIntact": false },
                      "queue": { "deadLettered": 2 },
                      "sources": [ { "application": "payroll", "state": "silent" } ],
                      "policy": { "hash": "sha256:pol123" }
                    }
                    """, Encoding.UTF8, "application/json")
            };
        });

        List<(string Status, string Detail)> checks = [];
        await DoctorCommand.CheckCollectorAsync(
            "https://collector.example:4319",
            TimeSpan.FromSeconds(5),
            (_, detail) => checks.Add(("PASS", detail)),
            (_, detail) => checks.Add(("WARN", detail)),
            (_, detail) => checks.Add(("FAIL", detail)),
            handler,
            name => name == "BOWER_INGEST_TOKEN_FILE" ? tokenFile : null);

        Assert.Equal("Bearer doctor-file-token-123", observedAuth);
        Assert.Contains(checks, c => c.Status == "WARN" && c.Detail.Contains("degraded", StringComparison.Ordinal));
        Assert.Contains(checks, c => c.Status == "WARN" && c.Detail.Contains("paused", StringComparison.Ordinal));
        Assert.Contains(checks, c => c.Status == "FAIL" && c.Detail.Contains("full", StringComparison.Ordinal));
        Assert.Contains(checks, c => c.Status == "FAIL" && c.Detail.Contains("ledger integrity", StringComparison.Ordinal));
        Assert.Contains(checks, c => c.Status == "WARN" && c.Detail.Contains("2 dead-lettered", StringComparison.Ordinal));
        Assert.Contains(checks, c => c.Status == "WARN" && c.Detail.Contains("1 expected source", StringComparison.Ordinal));
        Assert.Contains(checks, c => c.Status == "PASS" && c.Detail.Contains("sha256:pol123", StringComparison.Ordinal));

        // Invalid collector URL emits FAIL instead of throwing UriFormatException.
        List<(string Status, string Detail)> invalidChecks = [];
        await DoctorCommand.CheckCollectorAsync(
            ":::invalid-url",
            TimeSpan.FromSeconds(5),
            (_, detail) => invalidChecks.Add(("PASS", detail)),
            (_, detail) => invalidChecks.Add(("WARN", detail)),
            (_, detail) => invalidChecks.Add(("FAIL", detail)),
            handler,
            _ => null);
        Assert.Single(invalidChecks, c => c.Status == "FAIL" && c.Detail.Contains("not a valid HTTP(S) URL", StringComparison.Ordinal));

        // Base OperationCanceledException wrapping TimeoutException is reported as unreachable rather than crashing doctor.
        using BaseTimeoutHandler timeoutHandler = new();
        List<(string Status, string Detail)> timeoutChecks = [];
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (_, detail) => timeoutChecks.Add(("PASS", detail)),
            (_, detail) => timeoutChecks.Add(("WARN", detail)),
            (_, detail) => timeoutChecks.Add(("FAIL", detail)),
            timeoutHandler,
            _ => null);
        Assert.Single(timeoutChecks, c => c.Status == "FAIL" && c.Detail.Contains("Unreachable:", StringComparison.Ordinal));
    }

    private sealed class BaseTimeoutHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new OperationCanceledException("Request timed out.", new TimeoutException("Simulated timeout."));
    }

    [Fact]
    public async Task BundleImport_ReturnsNonZeroExitCodeWhenCollectorOrManagementReturnsNon2xx()
    {
        using TemporaryDirectory dir = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string pubPath = Path.Combine(dir.Path, "pub.pem");
        File.WriteAllText(pubPath, publicPem);
        string bundlePath = Path.Combine(dir.Path, "site.bowerbundle");

        AirGappedBundle.Create(
            bundlePath,
            new AirGappedBundleManifest(
                AirGappedBundleManifest.CurrentKind,
                "bundle-fail-1",
                "site-01",
                "host-01",
                "air-gapped",
                "1.0.1",
                "sha256:pol",
                "default",
                1,
                AirGappedBundleManifest.GenesisBundleHash,
                1,
                1,
                "sha256:head",
                1,
                0,
                0,
                string.Empty,
                false,
                new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero).ToString("O")),
            ["""{"eventId":"e1"}"""],
            privatePem);

        using StubHandler failingCollector = new(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        using StringWriter stdout = new();
        using StringWriter stderr = new();

        int exitCode = await BundleCommands.ImportAsync(
            ["--bundle", bundlePath, "--trusted-key", pubPath, "--collector-url", "https://collector.example"],
            failingCollector,
            stdout,
            stderr);

        Assert.Equal(1, exitCode);
        using JsonDocument importDoc = JsonDocument.Parse(stdout.ToString());
        Assert.Equal(1L, importDoc.RootElement.GetProperty("collectorResponses").GetProperty("503").GetInt64());
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    private sealed class FailingSnapshotStore : IDurableEventStore
    {
        public Task InitializeAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<EnqueueResult> EnqueueAsync(QueuedEvent candidate, CancellationToken cancellationToken = default) =>
            throw new IOException("simulated disk fault");

        public Task<IReadOnlyList<QueuedEvent>> LeaseAsync(int maximumCount, TimeSpan leaseDuration, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<QueuedEvent>>([]);

        public Task MarkDeliveredAsync(string eventId, string acknowledgement, string? leaseToken, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<string>> MarkDeliveredBatchAsync(IReadOnlyList<string> eventIds, string acknowledgement, IReadOnlyDictionary<string, string>? leaseTokens, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<string>>([]);

        public Task MarkRetryingAsync(string eventId, string failureCode, DateTimeOffset retryAfter, string? leaseToken, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task MarkDeadLetteredAsync(string eventId, string failureCode, string? leaseToken, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<string>> MarkFailedBatchAsync(IReadOnlyList<FailureSettlement> failures, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<string>>([]);

        public Task<QueueSnapshot> GetSnapshotAsync(CancellationToken cancellationToken = default) =>
            throw new IOException("simulated sqlite disk fault");

        public Task<int> PurgeDeliveredAsync(DateTimeOffset deliveredBefore, int maximumCount, CancellationToken cancellationToken = default) =>
            Task.FromResult(0);

        public Task<int> PurgeDeliveredAsync(DateTimeOffset deliveredBefore, int maximumCount, long archivedThroughSequence, CancellationToken cancellationToken = default) =>
            Task.FromResult(0);

        public Task MaintainAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<IReadOnlyList<DeadLetterRecord>> ListDeadLetteredAsync(int maximumCount, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<DeadLetterRecord>>([]);

        public Task<int> ReplayDeadLetteredAsync(string? failureCodePrefix, IReadOnlyCollection<string>? eventIds, int maximumCount, CancellationToken cancellationToken = default) =>
            Task.FromResult(0);

        public Task<LedgerHead> GetLedgerHeadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new LedgerHead(0, string.Empty));

        public Task<LedgerVerification> VerifyLedgerAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new LedgerVerification(true, 0, 0, string.Empty, []));

        public Task<int> CloseExpiredSuppressionWindowsAsync(DateTimeOffset now, Func<SuppressionWindow, QueuedEvent> createSummary, CancellationToken cancellationToken = default) =>
            Task.FromResult(0);

        public Task<IReadOnlyList<SourceActivity>> GetSourceActivityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<SourceActivity>>([]);

        public Task UpsertSourceActivityAsync(IReadOnlyCollection<SourceActivity> activity, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<SourceMonitoring>> GetSourceMonitoringAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<SourceMonitoring>>([]);

        public Task<IReadOnlyList<SourceMonitoring>> StartSourceMonitoringAsync(IReadOnlyCollection<SourceMonitoring> expected, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<SourceMonitoring>>([]);
    }
}
