using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Dcr;
using Bower.Detection;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Jobs;
using Bower.Packs;
using Bower.Sdk;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Bower.UnitTests;

public sealed class SdkEvidenceIntegrityAndJobsHardeningTests
{
    [Theory]
    [InlineData("http://user:pass@127.0.0.1:4319")]
    [InlineData("http://127.0.0.1:4319?key=secret")]
    [InlineData("http://127.0.0.1:4319#frag")]
    public void SdkOptions_RejectsEndpointWithCredentialsQueryOrFragment(string endpoint)
    {
        ServiceCollection services = new();
        Assert.Throws<ArgumentException>(() => services.AddBower(options =>
        {
            options.Application.Name = "app";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = endpoint;
        }));
    }

    [Theory]
    [InlineData("   ")]
    [InlineData("tok\r\nX-Injected: 1")]
    [InlineData("tok\0null")]
    public void SdkOptions_RejectsWhitespaceOrControlCharactersInIngestToken(string token)
    {
        ServiceCollection services = new();
        Assert.Throws<ArgumentException>(() => services.AddBower(options =>
        {
            options.Application.Name = "app";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = "https://collector.example.test";
            options.LocalCollector.IngestToken = token;
        }));
    }

    [Fact]
    public async Task SdkDelivery_HonoursRetryAfterHeaderAndDrainsErrorBodies()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        int attempts = 0;
        List<DateTimeOffset> timestamps = [];
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        await using WebApplication server = builder.Build();
        server.Urls.Add("http://127.0.0.1:0");
        server.MapPost("/v1/events", async context =>
        {
            timestamps.Add(DateTimeOffset.UtcNow);
            if (Interlocked.Increment(ref attempts) == 1)
            {
                context.Response.StatusCode = 429;
                context.Response.Headers.RetryAfter = "1";
                await context.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("""{"error":"rate-limited"}"""), context.RequestAborted);
                return;
            }

            context.Response.StatusCode = 202;
            await context.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("""{"queued":true}"""), context.RequestAborted);
        });
        await server.StartAsync(cancellation);

        ServiceCollection services = new();
        services.AddBower(options =>
        {
            options.Application.Name = "sdk-retry";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = server.Urls.Single();
            options.RetryDelay = TimeSpan.FromMilliseconds(5);
            options.MaximumSendAttempts = 2;
        });

        await using ServiceProvider provider = services.BuildServiceProvider();
        IBowerTelemetry client = provider.GetRequiredService<IBowerTelemetry>();
        IBowerTelemetryDiagnostics diagnostics = provider.GetRequiredService<IBowerTelemetryDiagnostics>();

        EmitResult emitted = await client.AuthenticationFailedAsync(new AuthenticationFailedEvent
        {
            Username = "alice",
            FailureReason = "bad-password",
            CorrelationId = Guid.NewGuid().ToString()
        }, cancellation);
        Assert.True(emitted.AcceptedForDelivery);

        using CancellationTokenSource wait = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        wait.CancelAfter(TimeSpan.FromSeconds(10));
        while (diagnostics.DeliveryStatus.Pending > 0)
        {
            await Task.Delay(20, wait.Token);
        }

        Assert.Equal(2, attempts);
        Assert.Equal(1, diagnostics.DeliveryStatus.Delivered);
        Assert.Equal(1, diagnostics.DeliveryStatus.Retries);
        Assert.True((timestamps[1] - timestamps[0]) >= TimeSpan.FromMilliseconds(750));
    }

    [Fact]
    public void Cron_Finds29FebruaryAcrossCenturyNonLeapGap()
    {
        CronSchedule leapDay = CronSchedule.Parse("0 0 29 2 *");
        DateTimeOffset after2096 = new(2096, 3, 1, 0, 0, 0, TimeSpan.Zero);

        DateTimeOffset next = leapDay.GetNextOccurrence(after2096);

        Assert.Equal(new DateTimeOffset(2104, 2, 29, 0, 0, 0, TimeSpan.Zero), next);
    }

    [Fact]
    public void BackgroundJobs_AddOrUpdatePreservesRunningGuardAndRejectsNonPositivePollingInterval()
    {
        FakeClock clock = new(new DateTimeOffset(2026, 7, 26, 2, 0, 0, TimeSpan.Zero));
        RecurringJobRegistry registry = new(clock);
        registry.AddOrUpdate<object>("maintenance", (_, _) => Task.CompletedTask, Cron.Hourly());

        Assert.True(registry.Trigger("maintenance"));
        RecurringJobRegistry.RecurringJob active = Assert.Single(registry.ClaimDue(clock.GetUtcNow()));

        // Updating schedule while running must not allow overlapping execution.
        registry.AddOrUpdate<object>("maintenance", (_, _) => Task.CompletedTask, Cron.Minutely());
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Empty(registry.ClaimDue(clock.GetUtcNow()));

        registry.Complete(active, BackgroundJobStates.Succeeded);
        Assert.Equal(BackgroundJobStates.Succeeded, Assert.Single(registry.List()).LastState);
        Assert.Single(registry.ClaimDue(clock.GetUtcNow()));

        ServiceCollection services = new();
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Throws<ArgumentOutOfRangeException>(() => new RecurringJobScheduler(
            registry,
            new BackgroundJobOptions("test", 1) { PollingInterval = TimeSpan.Zero },
            provider.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<RecurringJobScheduler>.Instance));
        Assert.Equal(TimeSpan.FromSeconds(15), RecurringJobScheduler.RetryDelay(0));
    }

    [Fact]
    public void DetachedSigner_RejectsOversizedPemFilesAndOversizedOrTruncatedSignatures()
    {
        using TemporaryDirectory directory = new();
        string hugePem = Path.Combine(directory.Path, "huge.pem");
        File.WriteAllBytes(hugePem, new byte[70 * 1024]);

        InvalidOperationException privateError = Assert.Throws<InvalidOperationException>(
            () => DetachedSigner.LoadOptionalPrivateKey(hugePem, "TEST_SIGNING_KEY"));
        Assert.Contains("TEST_SIGNING_KEY", privateError.Message, StringComparison.Ordinal);

        List<string> trusted = DetachedSigner.LoadTrustedPublicKeys([hugePem], out string? failureType);
        Assert.Empty(trusted);
        Assert.Equal(nameof(InvalidDataException), failureType);

        (string privatePem, string publicPem, string keyId) = DetachedSigner.GenerateKeyPair();
        byte[] content = Encoding.UTF8.GetBytes("payload");
        _ = DetachedSigner.Sign(content, privatePem);

        DetachedSignature hugeSig = new(DetachedSignature.EcdsaP256Sha256, keyId, new string('A', 200));
        DetachedSignature shortSig = new(DetachedSignature.EcdsaP256Sha256, keyId, Convert.ToBase64String(new byte[32]));
        Assert.False(DetachedSigner.Verify(content, hugeSig, [publicPem]));
        Assert.False(DetachedSigner.Verify(content, shortSig, [publicPem]));
    }

    [Fact]
    public void AirGappedBundle_RejectsOversizedKeyFileAndDuplicateArchiveEntries()
    {
        using TemporaryDirectory directory = new();
        string hugeKey = Path.Combine(directory.Path, "huge.key");
        File.WriteAllBytes(hugeKey, new byte[8 * 1024]);

        Assert.Throws<ArgumentException>(() => AirGappedBundle.ReadEncryptionKeyFile(hugeKey));

        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string bundlePath = Path.Combine(directory.Path, "dup.bowerbundle");
        AirGappedBundle.Create(
            bundlePath,
            new AirGappedBundleManifest(
                AirGappedBundleManifest.CurrentKind, "b-dup", "site-1", "host-1", "env",
                "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
                1, 1, "sha256:h", 1, 0, 0, string.Empty, false, "2026-11-22T09:00:00Z"),
            ["{\"eventId\":\"e1\"}"],
            privatePem);

        using (ZipArchive zip = ZipFile.Open(bundlePath, ZipArchiveMode.Update))
        {
            ZipArchiveEntry duplicate = zip.CreateEntry("manifest.json");
            using StreamWriter writer = new(duplicate.Open(), Encoding.UTF8);
            writer.Write("{}");
        }

        AirGappedBundleVerification verification = AirGappedBundle.Verify(bundlePath, [publicPem]);
        Assert.False(verification.Valid);
        Assert.Contains("duplicate", verification.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("/subscriptions/s/resourceGroups/r?extra=1")]
    [InlineData("/subscriptions/s/resourceGroups/r#frag")]
    [InlineData("/subscriptions/s/../other")]
    [InlineData("/subscriptions//s")]
    public async Task ArmReader_RejectsUnsafeResourceIdsAndHandlesInvalidJson(string unsafeResourceId)
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using HttpClient http = new(new StaticResponseHandler(HttpStatusCode.OK, "<html>not-json</html>"));
        ArmReader reader = new(http, new StaticTokenCredential());

        await Assert.ThrowsAsync<ArgumentException>(() => reader.GetAsync(unsafeResourceId, "2025-07-01", cancellation));

        JsonObject? nonJson = await reader.GetAsync(
            "/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/w",
            "2025-07-01",
            cancellation);
        Assert.Null(nonJson);
    }

    [Fact]
    public async Task Evidence_LogAnalyticsDuplicateKeyErrorAndNonJsonCanaryResponseDoNotCrash()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using HttpClient queryHttp = new(new StaticResponseHandler(HttpStatusCode.BadRequest, """{"error":1,"error":{"code":"x"}}"""));
        LogAnalyticsQueryClient queryClient = new(queryHttp, new StaticTokenCredential());

        QueryRows rows = await queryClient.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromHours(1), cancellation);
        Assert.Equal("http-400", rows.Error);
        Assert.Empty(rows.Rows);

        using HttpClient collectorHttp = new(new StaticResponseHandler(HttpStatusCode.BadGateway, "<html>502 Bad Gateway</html>", "text/html"));
        HttpCanarySender sender = new(collectorHttp);
        (int status, JsonObject? body) = await sender.SendAsync(new Uri("http://collector.test:4319/prefix"), null, "{}", cancellation);
        Assert.Equal(502, status);
        Assert.Null(body);
    }

    [Fact]
    public async Task EvidenceRunner_ToleratesTransientPollFailureAndUnexpectedCollectorJsonShapes()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        FakeClock clock = new(TestEvents.Now);
        FlakyOnceQuery query = new();
        EvidenceRunner runner = new(new OddJsonSender(), query, new ThrowingArmReader(), clock);

        EvidenceBundle bundle = await runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("http://collector.test:4319/"),
            WorkspaceId = "ws-1",
            WorkspaceResourceId = "/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/w",
            Timeout = TimeSpan.FromSeconds(10),
            PollInterval = TimeSpan.Zero
        }, cancellation);

        Assert.Equal(EvidenceModes.Verified, bundle.Mode);
        Assert.True(bundle.Arrival.Found);
        Assert.Equal(2, bundle.Arrival.Attempts);
        Assert.Null(bundle.Canary.CollectorDecision);
        Assert.Null(bundle.Canary.PolicyId);
        Assert.Null(bundle.Retention);
        Assert.Null(bundle.IngestionErrorsLastHour);
    }

    [Fact]
    public void DcrDrift_RejectsDuplicateKeysAndHandlesNonStringFieldsWithoutCrashing()
    {
        string duplicateRule = """{"kind":"Direct","kind":"Standard"}""";
        Assert.Throws<InvalidDataException>(() => DcrDrift.CompareRule(duplicateRule, SentinelSchema.Default));

        string oddRule = """
            {
              "kind": 123,
              "properties": {
                "streamDeclarations": {
                  "Custom-BowerSecurity": {
                    "columns": [
                      { "name": 42, "type": "string" }
                    ]
                  }
                },
                "dataFlows": [
                  { "streams": [123, "Custom-BowerSecurity"], "outputStream": {}, "transformKql": 999 }
                ]
              }
            }
            """;

        IReadOnlyList<DcrFinding> findings = DcrDrift.CompareRule(oddRule, SentinelSchema.Default);
        Assert.Contains(findings, finding => finding.Code == "rule-not-direct");
        Assert.Contains(findings, finding => finding.Code == "output-stream");
    }

    [Fact]
    public void SigmaRuleLoader_AndPackArchive_RejectOversizedFilesBeforeParsing()
    {
        using TemporaryDirectory directory = new();
        string bigSigma = Path.Combine(directory.Path, "big.yaml");
        File.WriteAllBytes(bigSigma, new byte[300 * 1024]);
        Assert.Throws<InvalidDataException>(() => SigmaRuleLoader.LoadFile(bigSigma));

        string packDir = Path.Combine(directory.Path, "pack");
        Directory.CreateDirectory(packDir);
        File.WriteAllBytes(Path.Combine(packDir, "pack.yaml"), new byte[1_100_000]);
        (string privatePem, _, _) = DetachedSigner.GenerateKeyPair();
        Assert.Throws<InvalidDataException>(() => PackArchive.Build(packDir, privatePem, directory.Path));
    }

    private sealed class StaticTokenCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("synthetic-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new AccessToken("synthetic-token", DateTimeOffset.UtcNow.AddHours(1)));
    }

    private sealed class StaticResponseHandler(HttpStatusCode status, string body, string mediaType = "application/json") : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, mediaType)
            });
    }

    private sealed class OddJsonSender : ICanarySender
    {
        public Task<(int Status, JsonObject? Body)> SendAsync(Uri collector, string? token, string json, CancellationToken cancellationToken) =>
            Task.FromResult<(int, JsonObject?)>((202, new JsonObject
            {
                ["decision"] = 123,
                ["policy"] = "unexpected-string"
            }));
    }

    private sealed class FlakyOnceQuery : ILogAnalyticsQuery
    {
        private int canaryCalls;

        public Task<QueryRows> QueryAsync(string workspaceId, string kql, TimeSpan timespan, CancellationToken cancellationToken)
        {
            if (kql.StartsWith("DCRLogErrors", StringComparison.Ordinal))
            {
                throw new HttpRequestException("transient-dcr-error-query");
            }

            if (++canaryCalls == 1)
            {
                throw new HttpRequestException("transient-network-blip");
            }

            return Task.FromResult(new QueryRows(
                [new Dictionary<string, JsonNode?>
                {
                    ["TimeGenerated"] = "2026-07-26T02:14:19Z",
                    ["IngestionTime"] = "2026-07-26T02:15:19Z",
                    ["PolicyHash"] = "sha256:ok"
                }],
                null));
        }
    }

    private sealed class ThrowingArmReader : IArmReader
    {
        public Task<JsonObject?> GetAsync(string resourceId, string apiVersion, CancellationToken cancellationToken) =>
            throw new HttpRequestException("transient-arm-outage");
    }
}
