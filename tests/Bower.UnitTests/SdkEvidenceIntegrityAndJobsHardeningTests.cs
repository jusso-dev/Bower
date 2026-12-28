using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Contracts;
using Bower.Core;
using Bower.Dcr;
using Bower.Detection;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Jobs;
using Bower.Output.Http;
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
    [InlineData("tok en")]
    [InlineData("tok\ttab")]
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
    public void SdkOptions_RejectsOversizedIngestToken()
    {
        ServiceCollection services = new();
        Assert.Throws<ArgumentException>(() => services.AddBower(options =>
        {
            options.Application.Name = "app";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = "https://collector.example.test";
            options.LocalCollector.IngestToken = new string('a', 4097);
        }));
    }

    [Fact]
    public void SdkOptions_RejectsControlCharactersInOptionalApplicationMetadata()
    {
        foreach (Action<BowerApplicationOptions> mutate in new Action<BowerApplicationOptions>[]
        {
            app => app.Version = "1.0\n0",
            app => app.Instance = "host\0name",
            app => app.TenantId = "tenant\r\nid"
        })
        {
            ServiceCollection services = new();
            Assert.Throws<ArgumentException>(() => services.AddBower(options =>
            {
                options.Application.Name = "app";
                options.Application.Environment = "test";
                mutate(options.Application);
            }));
        }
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
            options.LocalCollector.RequestTimeout = TimeSpan.FromSeconds(15);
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
        DetachedSignature upperKeyIdSig = new(DetachedSignature.EcdsaP256Sha256, keyId.ToUpperInvariant(), DetachedSigner.Sign(content, privatePem).Value);
        Assert.False(DetachedSigner.Verify(content, hugeSig, [publicPem]));
        Assert.False(DetachedSigner.Verify(content, shortSig, [publicPem]));
        Assert.False(DetachedSigner.Verify(content, upperKeyIdSig, [publicPem]));

        string hugePemString = new('A', (64 * 1024) + 1);
        Assert.Throws<ArgumentException>(() => DetachedSigner.Sign(content, hugePemString));
        Assert.Throws<ArgumentException>(() => DetachedSigner.KeyIdFromPublicKeyPem(hugePemString));
        Assert.Throws<ArgumentNullException>(() => Sha256Hex.Of((string)null!));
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
    [InlineData("/subscriptions/s/%2e%2e/other")]
    [InlineData("/subscriptions/s/resourceGroups/my group")]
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
    public async Task ArmReader_DrainsNonSuccessResponseBodyForConnectionReuse()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        TrackingStreamContent errorContent = new("""{"error":{"code":"NotFound"}}""");
        using HttpClient http = new(new CustomContentHandler(HttpStatusCode.NotFound, errorContent));
        ArmReader reader = new(http, new StaticTokenCredential());

        JsonObject? result = await reader.GetAsync(
            "/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/w",
            "2025-07-01",
            cancellation);

        Assert.Null(result);
        Assert.True(errorContent.FullyDrained);
    }

    [Fact]
    public async Task EvidenceRunner_RejectsUnsafeCollectorUrlAndMismatchedCanaryEventId()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        EvidenceRunner runner = new(new OddJsonSender(), new WrongEventIdQuery(), arm: null, new FakeClock(TestEvents.Now));

        foreach (string badUrl in new[]
        {
            "https://user:secret-cred@collector.test:4319/",
            "https://collector.test:4319/?k=1",
            "https://collector.test:4319/#frag"
        })
        {
            ArgumentException ex = await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
            {
                CollectorUrl = new Uri(badUrl)
            }, cancellation));
            Assert.DoesNotContain("secret-cred", ex.Message, StringComparison.Ordinal);
        }

        EvidenceBundle bundle = await runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.test:4319/"),
            WorkspaceId = "ws-1",
            Timeout = TimeSpan.FromSeconds(5),
            PollInterval = TimeSpan.Zero
        }, cancellation);

        Assert.Equal(EvidenceModes.Failed, bundle.Mode);
        Assert.False(bundle.Arrival.Found);
        Assert.Equal(ProbeOutcomes.DestinationWrongEvent, bundle.Arrival.QueryError);
    }

    [Fact]
    public void KeysAndScopes_AcceptUtf8BomAndRejectInvalidAirGappedManifestBounds()
    {
        using TemporaryDirectory directory = new();
        byte[] bom = [0xEF, 0xBB, 0xBF];

        // 1. UTF-8 BOM-prefixed hex AES key file.
        byte[] rawKey = Enumerable.Range(0, 32).Select(index => (byte)(index + 1)).ToArray();
        string hexKeyPath = Path.Combine(directory.Path, "aes-bom.key");
        File.WriteAllBytes(hexKeyPath, [.. bom, .. Encoding.UTF8.GetBytes(Convert.ToHexStringLower(rawKey) + "\n")]);
        Assert.Equal(rawKey, AirGappedBundle.ReadEncryptionKeyFile(hexKeyPath));

        // 2. UTF-8 BOM-prefixed ECDSA P-256 PEM files.
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string privPath = Path.Combine(directory.Path, "priv-bom.pem");
        string pubPath = Path.Combine(directory.Path, "pub-bom.pem");
        File.WriteAllBytes(privPath, [.. bom, .. Encoding.UTF8.GetBytes(privatePem)]);
        File.WriteAllBytes(pubPath, [.. bom, .. Encoding.UTF8.GetBytes(publicPem)]);
        Assert.NotNull(DetachedSigner.LoadOptionalPrivateKey(privPath, "TEST_BOM_KEY"));
        List<string> trusted = DetachedSigner.LoadTrustedPublicKeys([pubPath], out string? failure);
        Assert.Null(failure);
        Assert.Single(trusted);

        // 3. Signed air-gapped bundle crafted with invalid sequence bounds fails verification
        //    even if a valid signer signs it directly (Create also refuses invalid bounds).
        string badSeqPath = Path.Combine(directory.Path, "bad-seq.bowerbundle");
        byte[] badPayload = Encoding.UTF8.GetBytes("{\"eventId\":\"e1\"}\n");
        AirGappedBundleManifest badManifest = new(
            AirGappedBundleManifest.CurrentKind, "b-bad", "site-1", "host-1", "env",
            "1.0.0", "sha256:p", "default", 0, AirGappedBundleManifest.GenesisBundleHash,
            5, 2, "sha256:h", 1, 0, 0,
            "sha256:" + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(badPayload)),
            false, "2026-11-22T09:00:00Z");
        byte[] badManifestCanonical = CanonicalJson.Bytes(
            System.Text.Json.JsonSerializer.SerializeToNode(badManifest, AirGappedBundleJsonContext.Default.AirGappedBundleManifest)!);
        DetachedSignature badManifestSig = DetachedSigner.Sign(badManifestCanonical, privatePem);
        OfflineSiteReportDocument badReportDoc = new(
            OfflineSiteReportDocument.CurrentKind, badManifest.BundleId, badManifest.CollectorId,
            badManifest.MachineName, badManifest.Environment, badManifest.Version, badManifest.PolicyHash,
            badManifest.PrivacyProfileHash, badManifest.BundleSequence, badManifest.PreviousBundleHash,
            "sha256:" + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(badManifestCanonical)),
            badManifest.ToLedgerSequence, badManifest.LedgerHeadHash, badManifest.EventCount,
            badManifest.QueueDepth, badManifest.DeadLettered, badManifest.CreatedAt);
        DetachedSignature badReportSig = DetachedSigner.Sign(
            CanonicalJson.Bytes(System.Text.Json.JsonSerializer.SerializeToNode(badReportDoc, AirGappedBundleJsonContext.Default.OfflineSiteReportDocument)!),
            privatePem);
        using (ZipArchive zip = ZipFile.Open(badSeqPath, ZipArchiveMode.Create))
        {
            static void WriteEntry(ZipArchive archive, string name, byte[] bytes)
            {
                using Stream stream = archive.CreateEntry(name).Open();
                stream.Write(bytes);
            }
            WriteEntry(zip, "manifest.json", [.. bom, .. System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(badManifest, AirGappedBundleJsonContext.Default.AirGappedBundleManifest)]);
            WriteEntry(zip, "manifest.sig", System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(badManifestSig, AirGappedBundleJsonContext.Default.DetachedSignature));
            WriteEntry(zip, "events.ndjson", badPayload);
            WriteEntry(zip, "status-report.json", System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
                new SignedOfflineSiteReport(badReportDoc, badReportSig), AirGappedBundleJsonContext.Default.SignedOfflineSiteReport));
        }

        AirGappedBundleVerification badVerification = AirGappedBundle.Verify(badSeqPath, [publicPem]);
        Assert.False(badVerification.Valid);
        Assert.Contains("invalid identity or sequence bounds", badVerification.Error, StringComparison.OrdinalIgnoreCase);

        // 4. UTF-8 BOM-prefixed producer scopes file loads cleanly and authorizes in O(1).
        string scopesPath = Path.Combine(directory.Path, "scopes-bom.json");
        const string scopesJson = """[{"producer":"p1","application":{"name":"app-a","environment":"prod"}}]""";
        File.WriteAllBytes(scopesPath, [.. bom, .. Encoding.UTF8.GetBytes(scopesJson)]);
        ProducerAuthorization auth = new(scopesPath);
        Assert.Equal(1, auth.ScopeCount);
        using System.Text.Json.JsonDocument candidate = System.Text.Json.JsonDocument.Parse("""{"application":{"name":"app-a","environment":"prod"}}""");
        Assert.True(auth.IsAuthorized("p1", candidate.RootElement));
        Assert.False(auth.IsAuthorized("p2", candidate.RootElement));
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

    [Fact]
    public void AirGappedBundle_RejectsUnlistedExtraZipEntriesAndMissingBundleCleanly()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string bundlePath = Path.Combine(directory.Path, "bundle.bowerbundle");
        AirGappedBundleManifest manifest = new(
            AirGappedBundleManifest.CurrentKind,
            "b-extra",
            "edge-01",
            "host-01",
            "production",
            "1.0.0",
            "sha256:pol",
            "sha256:priv",
            1,
            AirGappedBundleManifest.GenesisBundleHash,
            0,
            1,
            "sha256:head",
            1,
            0,
            0,
            string.Empty,
            false,
            "2026-10-01T00:00:00Z");

        AirGappedBundle.Create(bundlePath, manifest, ["""{"eventId":"e1"}"""], privatePem);
        Assert.True(AirGappedBundle.Verify(bundlePath, [publicPem]).Valid);

        // Smuggling an unlisted extra entry into a signed bundle must fail verification.
        using (ZipArchive zip = ZipFile.Open(bundlePath, ZipArchiveMode.Update))
        {
            ZipArchiveEntry extra = zip.CreateEntry("smuggled.txt");
            using StreamWriter writer = new(extra.Open());
            writer.Write("unlisted");
        }

        AirGappedBundleVerification smuggled = AirGappedBundle.Verify(bundlePath, [publicPem]);
        Assert.False(smuggled.Valid);
        Assert.Contains("unexpected", smuggled.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        AirGappedBundleVerification missing = AirGappedBundle.Verify(
            Path.Combine(directory.Path, "does-not-exist.bowerbundle"),
            [publicPem]);
        Assert.False(missing.Valid);
        Assert.Contains("does not exist", missing.Error ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task BowerSdk_RejectsNonAsciiTokenAndUndefinedMembershipChange()
    {
        ServiceCollection badServices = new();
        Assert.Throws<ArgumentException>(() => badServices.AddBower(options =>
        {
            options.Application.Name = "portal";
            options.Application.Environment = "production";
            options.LocalCollector.IngestToken = "tok\u00e9n";
        }));

        ServiceCollection services = new();
        services.AddBower(options =>
        {
            options.Application.Name = "portal";
            options.Application.Environment = "production";
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        IBowerTelemetry client = provider.GetRequiredService<IBowerTelemetry>();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await client.RoleMembershipChangedAsync(
                new RoleMembershipChangedEvent
                {
                    ActorUserId = "admin-1",
                    TargetUserId = "user-2",
                    Role = "Bower.Operator",
                    Change = (MembershipChange)99,
                    CorrelationId = "corr-1"
                },
                TestContext.Current.CancellationToken));
    }

    [Fact]
    public void CronSchedule_AndCanonicalJson_EnforceLengthControlMaxDateAndDepthBounds()
    {
        Assert.Throws<FormatException>(() => CronSchedule.Parse(new string('1', CronSchedule.MaximumExpressionLength + 1)));
        Assert.Throws<FormatException>(() => CronSchedule.Parse("0 0 * * *\n"));
        Assert.Throws<InvalidOperationException>(() =>
            CronSchedule.Parse("0 0 29 2 *").GetNextOccurrence(new DateTimeOffset(DateTime.MaxValue, TimeSpan.Zero)));

        JsonObject deep = new();
        JsonObject cursor = deep;
        for (int index = 0; index <= CanonicalJson.MaximumDepth; index++)
        {
            JsonObject next = new();
            cursor["n"] = next;
            cursor = next;
        }

        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(deep));

        JsonNode? escapedSurrogateValue = JsonNode.Parse("""{"a":"\uD800"}""");
        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(escapedSurrogateValue));

        JsonNode? escapedSurrogateKey = JsonNode.Parse("""{"\uD800":"v"}""");
        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(escapedSurrogateKey));

        JsonObject charSurrogate = new() { ["a"] = JsonValue.Create('\uD800') };
        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(charSurrogate));

        JsonObject nanValue = new() { ["a"] = JsonValue.Create(double.NaN) };
        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(nanValue));

        JsonObject infValue = new() { ["a"] = JsonValue.Create(double.PositiveInfinity) };
        Assert.Throws<InvalidDataException>(() => CanonicalJson.Bytes(infValue));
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

    private sealed class WrongEventIdQuery : ILogAnalyticsQuery
    {
        public Task<QueryRows> QueryAsync(string workspaceId, string kql, TimeSpan timespan, CancellationToken cancellationToken) =>
            Task.FromResult(kql.StartsWith("DCRLogErrors", StringComparison.Ordinal)
                ? new QueryRows([], null)
                : new QueryRows(
                    [new Dictionary<string, JsonNode?>
                    {
                        ["TimeGenerated"] = "2026-07-26T02:14:19Z",
                        ["IngestionTime"] = "2026-07-26T02:15:19Z",
                        ["EventId"] = "wrong-canary-id",
                        ["PolicyHash"] = "sha256:ok"
                    }],
                    null));
    }

    private sealed class CustomContentHandler(HttpStatusCode status, HttpContent content) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = content });
    }

    private sealed class TrackingStreamContent(string body) : HttpContent
    {
        private readonly byte[] bytes = Encoding.UTF8.GetBytes(body);
        public bool FullyDrained { get; private set; }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            stream.WriteAsync(bytes, 0, bytes.Length);

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new TrackingMemoryStream(bytes, () => FullyDrained = true));

        protected override bool TryComputeLength(out long length)
        {
            length = bytes.Length;
            return true;
        }
    }

    private sealed class TrackingMemoryStream(byte[] bytes, Action onEof) : MemoryStream(bytes)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = await base.ReadAsync(buffer, cancellationToken);
            if (read == 0)
            {
                onEof();
            }

            return read;
        }
    }

    [Fact]
    public async Task EvidenceClients_TimeOutStalledResponseBodiesRejectControlCharsAndStripUtf8Bom()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using HttpClient stalledHttp = new(new StalledBodyHandler()) { Timeout = TimeSpan.FromMilliseconds(150) };

        HttpCanarySender sender = new(stalledHttp);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            sender.SendAsync(new Uri("https://collector.example.test/"), "bad\r\ntoken", "{}", cancellation));
        TaskCanceledException canaryTimeout = await Assert.ThrowsAsync<TaskCanceledException>(() =>
            sender.SendAsync(new Uri("https://collector.example.test/"), "ok-token", "{}", cancellation));
        Assert.IsType<TimeoutException>(canaryTimeout.InnerException);

        LogAnalyticsQueryClient queryClient = new(stalledHttp, new StaticTokenCredential());
        await Assert.ThrowsAsync<ArgumentException>(() =>
            queryClient.QueryAsync("ws\r\ninjected", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellation));
        TaskCanceledException queryTimeout = await Assert.ThrowsAsync<TaskCanceledException>(() =>
            queryClient.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellation));
        Assert.IsType<TimeoutException>(queryTimeout.InnerException);

        ArmReader armReader = new(stalledHttp, new StaticTokenCredential());
        await Assert.ThrowsAsync<ArgumentException>(() =>
            armReader.GetAsync("/subscriptions/s/resourceGroups/r", "2025-07-01\r\n", cancellation));
        TaskCanceledException armTimeout = await Assert.ThrowsAsync<TaskCanceledException>(() =>
            armReader.GetAsync("/subscriptions/s/resourceGroups/r", "2025-07-01", cancellation));
        Assert.IsType<TimeoutException>(armTimeout.InnerException);

        byte[] bomQueryBody = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("""{"tables":[{"name":"PrimaryResult","columns":[{"name":"EventId","type":"string"}],"rows":[["e-1"]]}]}""")];
        using HttpClient bomHttp = new(new CustomContentHandler(HttpStatusCode.OK, new ByteArrayContent(bomQueryBody)));
        LogAnalyticsQueryClient bomClient = new(bomHttp, new StaticTokenCredential());
        QueryRows rows = await bomClient.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), cancellation);
        Assert.Null(rows.Error);
        Assert.Single(rows.Rows);
    }

    [Fact]
    public void AirGappedBundle_CreatesOwnerOnlyBundleOnUnix()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using TemporaryDirectory directory = new();
        (string privatePem, _, _) = DetachedSigner.GenerateKeyPair();
        string bundlePath = Path.Combine(directory.Path, "owner-only.bowerbundle");
        AirGappedBundle.Create(
            bundlePath,
            new AirGappedBundleManifest(
                AirGappedBundleManifest.CurrentKind, "b-perm", "site-1", "host-1", "env",
                "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
                1, 1, "sha256:h", 1, 0, 0, string.Empty, false, "2026-11-22T09:00:00Z"),
            ["{\"eventId\":\"e1\"}"],
            privatePem);

        UnixFileMode mode = File.GetUnixFileMode(bundlePath);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, mode);
    }

    [Fact]
    public async Task SdkDelivery_TimesOutStalledResponseBodyAndRetries()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        int attempts = 0;
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        await using WebApplication server = builder.Build();
        server.Urls.Add("http://127.0.0.1:0");
        server.MapPost("/v1/events", async context =>
        {
            if (Interlocked.Increment(ref attempts) == 1)
            {
                context.Response.StatusCode = 202;
                await context.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("{\"queued\":"), context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), context.RequestAborted);
                }
                catch (OperationCanceledException)
                {
                }

                return;
            }

            context.Response.StatusCode = 202;
            await context.Response.Body.WriteAsync(Encoding.UTF8.GetBytes("""{"queued":true}"""), context.RequestAborted);
        });
        await server.StartAsync(cancellation);

        ServiceCollection services = new();
        services.AddBower(options =>
        {
            options.Application.Name = "sdk-body-timeout";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = server.Urls.Single();
            options.LocalCollector.RequestTimeout = TimeSpan.FromMilliseconds(350);
            options.RetryDelay = TimeSpan.FromMilliseconds(10);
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
    }

    [Fact]
    public async Task SdkClient_ValidatesExportFormatDefinedEnumsControlCharsAndWhitespaceEndpoint()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        ServiceCollection badName = new();
        Assert.Throws<ArgumentException>(() => badName.AddBower(options =>
        {
            options.Application.Name = "app\nname";
            options.Application.Environment = "prod";
        }));

        // Trimmed endpoint constructs LocalCollectorTransport cleanly and rejects invalid emit inputs synchronously.
        ServiceCollection services = new();
        services.AddBower(options =>
        {
            options.Application.Name = "sdk-validation";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = "  http://127.0.0.1:4319  ";
            options.ShutdownFlushTimeout = TimeSpan.FromMilliseconds(50);
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        IBowerTelemetry telemetry = provider.GetRequiredService<IBowerTelemetry>();
        IAsvsTelemetry asvs = provider.GetRequiredService<IAsvsTelemetry>();

        await Assert.ThrowsAnyAsync<ArgumentException>(async () =>
            await telemetry.SensitiveDataExportedAsync(new SensitiveDataExportedEvent
            {
                ActorUserId = "u-1",
                RecordCount = 5,
                ExportFormat = "   ",
                DataClassification = "confidential",
                ExportId = "exp-1",
                CorrelationId = "corr-1"
            }, ct));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await asvs.AccountStatusChangedAsync(new AccountStatusChangedEvent
            {
                ActorUserId = "u-admin",
                TargetUserId = "u-2",
                Action = AccountStatusAction.Disable,
                Result = (EventResult)999,
                CorrelationId = "corr-2"
            }, ct));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await asvs.SecurityErrorAsync(new SecurityErrorEvent
            {
                Kind = SecurityErrorKind.ApplicationError,
                Action = "auth.error",
                Reason = "unexpected",
                Severity = (EventSeverity)999,
                CorrelationId = "corr-3"
            }, ct));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await asvs.DatabaseAuditAsync(new DatabaseAuditEvent
            {
                DbEngine = "postgresql",
                Action = DatabaseAuditAction.Ddl,
                TargetType = "table",
                ActorUsername = "dba",
                Result = (EventResult)999
            }, ct));
    }

    [Fact]
    public async Task EvidenceClientsAndHttpOutput_RejectWhitespaceTokensRelativeUrisAndDisposedDeliveries()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using HttpClient http = new(new StalledBodyHandler()) { Timeout = TimeSpan.FromSeconds(1) };

        LogAnalyticsQueryClient queryClient = new(http, new LiteralTokenCredential("token with space"));
        await Assert.ThrowsAsync<ArgumentException>(() => queryClient.QueryAsync("ws id", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => queryClient.QueryAsync("11111111-1111-1111-1111-111111111111", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), ct));

        ArmReader armReader = new(http, new LiteralTokenCredential("token with space"));
        await Assert.ThrowsAsync<ArgumentException>(() => armReader.GetAsync("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg", "2025 07 01", ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => armReader.GetAsync("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg", "2025-07-01", ct));

        HttpCanarySender sender = new(http);
        await Assert.ThrowsAsync<ArgumentException>(() => sender.SendAsync(new Uri("/relative", UriKind.Relative), null, "{}", ct));
        await Assert.ThrowsAsync<ArgumentException>(() => sender.SendAsync(new Uri("https://collector.example.test"), "token with space", "{}", ct));

        EvidenceRunner runner = new(sender, queryClient, armReader);
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test"),
            WorkspaceId = "ws with space"
        }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test"),
            IngestToken = "token with space"
        }, ct));

        HttpOutput httpOutput = new(
            new HttpOutputOptions
            {
                Endpoint = new Uri("https://hec.example.test:8088/services/collector/event"),
                HecHost = "collector-1"
            },
            "synthetic-hec-token-123456",
            handler: new StalledBodyHandler());
        httpOutput.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => httpOutput.DeliverAsync([], ct));
    }

    [Fact]
    public async Task SdkOptionsAndDelivery_RejectEmptyHostAndRecoverFromConnectionResetDuringBodyRead()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        foreach (string emptyHost in new[] { "http:///", "https:///" })
        {
            ServiceCollection badServices = new();
            Assert.Throws<ArgumentException>(() => badServices.AddBower(options =>
            {
                options.Application.Name = "portal";
                options.Application.Environment = "test";
                options.LocalCollector.Endpoint = emptyHost;
            }));
        }

        // Simulate a server that writes partial HTTP response bytes and aborts the connection
        // (raising IOException mid-body), then succeeds on retry. The sender must retry cleanly
        // rather than permanently faulting the background send loop.
        int attempts = 0;
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        await using WebApplication server = builder.Build();
        server.Urls.Add("http://127.0.0.1:0");
        server.MapPost("/v1/events", async context =>
        {
            if (Interlocked.Increment(ref attempts) == 1)
            {
                context.Response.StatusCode = 202;
                context.Response.ContentLength = 64;
                await context.Response.Body.WriteAsync("{\"queued\":"u8.ToArray(), context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
                context.Abort();
                return;
            }

            context.Response.StatusCode = 202;
            await context.Response.Body.WriteAsync("""{"queued":true}"""u8.ToArray(), context.RequestAborted);
        });
        await server.StartAsync(ct);

        ServiceCollection services = new();
        services.AddBower(options =>
        {
            options.Application.Name = "sdk-reset-recovery";
            options.Application.Environment = "test";
            options.LocalCollector.Endpoint = server.Urls.Single();
            options.LocalCollector.RequestTimeout = TimeSpan.FromSeconds(5);
            options.RetryDelay = TimeSpan.FromMilliseconds(10);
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
        }, ct);
        Assert.True(emitted.AcceptedForDelivery);

        using CancellationTokenSource wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(TimeSpan.FromSeconds(10));
        while (diagnostics.DeliveryStatus.Pending > 0)
        {
            await Task.Delay(20, wait.Token);
        }

        Assert.Equal(2, attempts);
        Assert.Equal(1, diagnostics.DeliveryStatus.Delivered);
        Assert.Equal(1, diagnostics.DeliveryStatus.Retries);
        Assert.Equal("running", diagnostics.DeliveryStatus.SenderState);
    }

    [Fact]
    public async Task EvidenceAndIntegrity_RejectEmptyHostNonAsciiTokensUnpairedSurrogatesAndNullInputs()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using HttpClient http = new(new StaticResponseHandler(HttpStatusCode.OK, "{}")) { Timeout = TimeSpan.FromSeconds(1) };

        HttpCanarySender sender = new(http);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            sender.SendAsync(new Uri("https://collector.example.test/"), "tok\u00e9n", "{}", ct));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            sender.SendAsync(new Uri("https://collector.example.test/"), new string('a', 4097), "{}", ct));

        LogAnalyticsQueryClient nonAsciiQuery = new(http, new LiteralTokenCredential("tok\u00e9n"));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            nonAsciiQuery.QueryAsync("ws-1", "BowerSecurity_CL | take 1", TimeSpan.FromMinutes(5), ct));

        ArmReader nonAsciiArm = new(http, new LiteralTokenCredential("tok\u00e9n"));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            nonAsciiArm.GetAsync("/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg", "2025-07-01", ct));

        // Raw unpaired UTF-16 surrogates in query results fail closed as invalid response, not unhandled ArgumentException.
        QueryRows surrogateRows = LogAnalyticsQueryClient.Parse("{\"tables\":[{\"name\":\"\uD800\"}]}");
        Assert.Equal(ProbeOutcomes.QueryInvalidResponseCode, surrogateRows.Error);

        // Raw unpaired UTF-16 surrogates in evidence JSON fail closed as unreadable evidence.
        Assert.Throws<InvalidDataException>(() => EvidenceRunner.Parse("{\"bundle\":{\"mode\":\"\uD800\"}}"));

        // Sign, Verify, and DetachedSigner reject null inputs cleanly; null bundle never verifies against canonical "null".
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        Assert.Throws<ArgumentNullException>(() => EvidenceRunner.Sign(null!, privatePem));
        Assert.Throws<ArgumentNullException>(() => EvidenceRunner.Verify(null!, [publicPem]));
        DetachedSignature nullSig = DetachedSigner.Sign("null"u8, privatePem);
        Assert.False(EvidenceRunner.Verify(new SignedEvidence(null!, nullSig), [publicPem]));
        Assert.Throws<ArgumentNullException>(() => DetachedSigner.KeyId(null!));
        Assert.Throws<ArgumentNullException>(() => DetachedSigner.IsP256(null!));

        // EvidenceRunner rejects non-HTTP/relative collector URLs, non-ASCII/oversized tokens, and clamps TimeSpan.MaxValue without overflow.
        EvidenceRunner runner = new(new OddJsonSender(), new WrongEventIdQuery(), arm: null, new FakeClock(TestEvents.Now));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("file:///etc/hosts")
        }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("/relative", UriKind.Relative)
        }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            IngestToken = "tok\u00e9n"
        }, ct));
        await Assert.ThrowsAsync<ArgumentException>(() => runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            IngestToken = new string('t', 4097)
        }, ct));

        EvidenceBundle clamped = await runner.RunAsync(new EvidenceOptions
        {
            CollectorUrl = new Uri("https://collector.example.test/"),
            WorkspaceId = "ws-1",
            Timeout = TimeSpan.MaxValue,
            PollInterval = TimeSpan.Zero
        }, ct);
        Assert.Equal(EvidenceModes.Failed, clamped.Mode);
        Assert.Equal(ProbeOutcomes.DestinationWrongEvent, clamped.Arrival.QueryError);
    }

    private sealed class LiteralTokenCredential(string token) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class StalledBodyHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new HangingStream())
            });

        private sealed class HangingStream : Stream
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
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return 0;
            }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }
}
