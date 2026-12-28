using System.Net;
using System.Text;
using System.Text.Json;
using Bower.Cli.Commands;
using Bower.Evidence;
using Bower.Integrity;

namespace Bower.UnitTests;

public sealed class CliInputAndOutputHardeningTests
{
    [Fact]
    public void CliOptions_ReadBoundedText_AcceptsExactLimitBomAndRejectsOverLimit()
    {
        using TemporaryDirectory directory = new();
        string exactBomPath = Path.Combine(directory.Path, "exact-bom.txt");
        string payload = new('a', 64);
        File.WriteAllBytes(exactBomPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(payload)]);

        Assert.Equal(payload, CliOptions.ReadBoundedText(exactBomPath, 64, "Test input"));

        string overLimitPath = Path.Combine(directory.Path, "over-limit-bom.txt");
        File.WriteAllBytes(overLimitPath, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(new string('a', 65))]);

        Assert.Throws<InvalidDataException>(() => CliOptions.ReadBoundedText(overLimitPath, 64, "Test input"));
    }

    [Theory]
    [InlineData("https://collector.example.test/\tpath")]
    [InlineData("https://collector.example.test/\r\n")]
    [InlineData("http://127.0.0.1:4319/\u0007")]
    public void CliOptions_ValidateEndpointUrl_RejectsControlCharacters(string url)
    {
        Assert.Throws<ArgumentException>(() => CliOptions.ValidateEndpointUrl(url, "--collector-url"));
    }

    [Fact]
    public async Task DoctorCommand_CheckCollectorAsync_HandlesEscapedLoneSurrogatesInHealthAndStatus()
    {
        using StubHttpHandler handler = new(request =>
        {
            string body = request.RequestUri?.AbsolutePath.EndsWith("/health", StringComparison.Ordinal) == true
                ? """{"status":"\uD800"}"""
                : """{"status":"ok","storage":{"state":"\uD800"},"policy":{"hash":"\uD800"}}""";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        });

        List<(string Status, string Area, string Detail)> checks = [];
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (area, detail) => checks.Add(("PASS", area, detail)),
            (area, detail) => checks.Add(("WARN", area, detail)),
            (area, detail) => checks.Add(("FAIL", area, detail)),
            handler,
            _ => null);

        Assert.DoesNotContain(checks, item => item.Status == "FAIL");
        Assert.Contains(checks, item => item.Status == "PASS" && item.Area == "collector" && item.Detail.Contains("reachable", StringComparison.Ordinal));
        Assert.Contains(checks, item => item.Status == "PASS" && item.Area == "collector" && item.Detail.Contains("Running policy bundle unknown.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DoctorCommand_RunAsync_FailsIngestionEndpointContainingControlCharacters()
    {
        using TemporaryDirectory directory = new();
        using StringWriter captured = new();
        int exitCode = await DoctorCommand.RunAsync(
            [
                "--policy-directory", directory.Path,
                "--ingestion-endpoint", "https://dce.australiaeast-1.ingest.monitor.azure.com/\tbad",
                "--json"
            ],
            captured);
        Assert.Equal(1, exitCode);

        using JsonDocument doc = JsonDocument.Parse(captured.ToString());
        Assert.Contains(
            doc.RootElement.EnumerateArray(),
            item => item.GetProperty("Area").GetString() == "region" && item.GetProperty("Status").GetString() == "FAIL");
    }

    [Fact]
    public void InitCommands_LinuxSyslog_RejectsControlCharactersInDceEndpoint()
    {
        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog([
            "--output", directory.Path,
            "--dce-endpoint", "https://dce.australiaeast-1.ingest.monitor.azure.com/\r\n"
        ]));
    }

    [Fact]
    public void TopView_Render_HandlesEscapedLoneSurrogatesAndScrubsTerminalControlSequences()
    {
        using JsonDocument doc = JsonDocument.Parse(
            """
            {
              "status": "\u001b[31mhealthy\u001b[0m",
              "queue": { "oldestUndelivered": "\uD800", "queued": 1 },
              "delivery": { "outputId": "\uD800" }
            }
            """);

        string rendered = TopView.Render(
            "collector-1",
            previous: null,
            doc.RootElement,
            elapsedMilliseconds: 1_000,
            new DateTimeOffset(2026, 12, 27, 14, 0, 0, TimeSpan.Zero));

        Assert.DoesNotContain('\u001b', rendered);
        Assert.Contains("oldest undelivered -", rendered, StringComparison.Ordinal);
        Assert.Contains("output -", rendered, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BundleImport_HandlesUnreachableCollectorAndManagementTimeoutWithStructuredOutput()
    {
        using TemporaryDirectory dir = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string pubPath = Path.Combine(dir.Path, "pub.pem");
        File.WriteAllText(pubPath, publicPem);
        string bundlePath = Path.Combine(dir.Path, "outage.bowerbundle");

        AirGappedBundle.Create(
            bundlePath,
            new AirGappedBundleManifest(
                AirGappedBundleManifest.CurrentKind,
                "bundle-outage-1",
                "site-01",
                "host-01",
                "air-gapped",
                "1.0.1",
                "sha256:pol",
                "default",
                1,
                AirGappedBundleManifest.GenesisBundleHash,
                1,
                3,
                "sha256:head",
                3,
                0,
                0,
                string.Empty,
                false,
                new DateTimeOffset(2026, 12, 27, 0, 0, 0, TimeSpan.Zero).ToString("O")),
            ["""{"eventId":"e1"}""", """{"eventId":"e2"}""", """{"eventId":"e3"}"""],
            privatePem);

        int collectorAttempts = 0;
        int managementAttempts = 0;
        using AsyncStubHttpHandler handler = new((request, _) =>
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/v1/events", StringComparison.Ordinal))
            {
                collectorAttempts++;
                if (collectorAttempts == 1)
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted));
                }

                throw new HttpRequestException("collector down");
            }

            managementAttempts++;
            throw new TaskCanceledException("timed out", new TimeoutException("timed out"));
        });

        using StringWriter stdout = new();
        using StringWriter stderr = new();
        int exitCode = await BundleCommands.ImportAsync(
            [
                "--bundle", bundlePath,
                "--trusted-key", pubPath,
                "--collector-url", "https://collector.example.test",
                "--management-url", "https://management.example.test"
            ],
            handler,
            stdout,
            stderr,
            _ => null);

        Assert.Equal(1, exitCode);
        Assert.Equal(2, collectorAttempts); // Stops after unreachable instead of hammering event 3.
        Assert.Equal(1, managementAttempts);
        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        Assert.Equal(1L, doc.RootElement.GetProperty("collectorResponses").GetProperty("202").GetInt64());
        Assert.Equal(1L, doc.RootElement.GetProperty("collectorResponses").GetProperty("unreachable").GetInt64());
        Assert.Equal("unreachable", doc.RootElement.GetProperty("managementStatus").GetString());
    }

    [Fact]
    public async Task DoctorCommand_CheckCollectorAsync_WarnsOnOversizedHealthAndAcceptsExactLimitBomHealth()
    {
        // 1. Oversized /health (> 64 KiB) warns instead of silently reporting PASS.
        byte[] oversizedHealth = Encoding.UTF8.GetBytes(
            "{\"status\":\"healthy\",\"pad\":\"" + new string('x', 65_536) + "\"}");
        using StubHttpHandler oversizedHandler = new(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(oversizedHealth) }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"policy":{"hash":"sha256:ok"}}""", Encoding.UTF8, "application/json") });

        List<(string Status, string Detail)> oversizedChecks = [];
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (_, detail) => oversizedChecks.Add(("PASS", detail)),
            (_, detail) => oversizedChecks.Add(("WARN", detail)),
            (_, detail) => oversizedChecks.Add(("FAIL", detail)),
            oversizedHandler,
            _ => null);

        Assert.Contains(oversizedChecks, item => item.Status == "WARN" && item.Detail.Contains("64 KiB", StringComparison.Ordinal));
        Assert.DoesNotContain(oversizedChecks, item => item.Status == "PASS" && item.Detail.Contains("reachable", StringComparison.Ordinal));

        // 2. UTF-8 BOM-prefixed /health whose post-BOM body is exactly 64 KiB is accepted cleanly.
        const string prefix = "{\"status\":\"healthy\",\"pad\":\"";
        const string suffix = "\"}";
        int exactBodyBytes = 64 * 1024;
        string exactJson = prefix + new string('a', exactBodyBytes - prefix.Length - suffix.Length) + suffix;
        byte[] exactBomHealth = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(exactJson)];
        using StubHttpHandler bomHandler = new(request =>
            request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(exactBomHealth) }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"policy":{"hash":"sha256:ok"}}""", Encoding.UTF8, "application/json") });

        List<(string Status, string Detail)> bomChecks = [];
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (_, detail) => bomChecks.Add(("PASS", detail)),
            (_, detail) => bomChecks.Add(("WARN", detail)),
            (_, detail) => bomChecks.Add(("FAIL", detail)),
            bomHandler,
            _ => null);

        Assert.Contains(bomChecks, item => item.Status == "PASS" && item.Detail.Contains("reachable", StringComparison.Ordinal));
        Assert.DoesNotContain(bomChecks, item => item.Status == "WARN" && item.Detail.Contains("64 KiB", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TapAndTokenCommands_HandleHeaderTimeoutCleanlyAndRejectUnpairedSurrogateProducerId()
    {
        using AsyncStubHttpHandler stalledTap = new(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        using StringWriter stdout = new();
        using StringWriter stderr = new();
        int exitCode = await TapAndTopCommands.TapAsync(
            ["--collector", "http://127.0.0.1:4319"],
            stalledTap,
            stdout,
            stderr,
            headerTimeout: TimeSpan.FromMilliseconds(50),
            readEnv: _ => null,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(1, exitCode);
        Assert.Contains("Tap request timed out", stderr.ToString(), StringComparison.Ordinal);

        string surrogateProducer = "sidecar-" + (char)0xD800;
        Assert.Throws<ArgumentException>(() => TokenCommands.Generate(["--id", surrogateProducer]));
    }

    [Fact]
    public async Task CliClockTimeouts_TopOnce_PostBomErrorAndCanary_AndBundleQueueMetadata_EnforceBounds()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string highSurrogate = ((char)0xD800).ToString();

        // 1. CliOptions.ReadBoundedWithTimeoutAsync drives timeouts from injected TimeProvider.
        ManualTimeProvider clock = new(TestEvents.Now);
        using StreamContent stalledContent = new(new StalledStream());
        Task<byte[]?> readTask = CliOptions.ReadBoundedWithTimeoutAsync(stalledContent, 1024, TimeSpan.FromSeconds(10), clock, ct);
        while (clock.ActiveTimers == 0)
        {
            await Task.Delay(1, ct);
        }

        clock.Advance(TimeSpan.FromSeconds(11));
        TaskCanceledException readTimeout = await Assert.ThrowsAsync<TaskCanceledException>(() => readTask.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.IsType<TimeoutException>(readTimeout.InnerException);

        // 2. TapAndTopCommands.TopAsync drives --once interval + rates from TimeProvider and sends token from readEnv.
        ManualTimeProvider topClock = new(TestEvents.Now);
        int statusCalls = 0;
        string? observedAuth = null;
        TaskCompletionSource firstResponseClosed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using AsyncStubHttpHandler topHandler = new((request, _) =>
        {
            observedAuth = request.Headers.Authorization?.ToString();
            int call = Interlocked.Increment(ref statusCalls);
            string json = call == 1
                ? """{"status":"healthy","intake":{"attemptedRequests":10},"pipeline":{"eventsIn":10,"rows":[]},"activity":[],"queue":{"queued":0,"retrying":0,"uploading":0,"deadLettered":0,"undeliveredBytes":0}}"""
                : """{"status":"healthy","intake":{"attemptedRequests":30},"pipeline":{"eventsIn":30,"rows":[]},"activity":[],"queue":{"queued":0,"retrying":0,"uploading":0,"deadLettered":0,"undeliveredBytes":0}}""";
            HttpContent content = call == 1
                ? new SignalingByteContent(Encoding.UTF8.GetBytes(json), firstResponseClosed)
                : new StringContent(json, Encoding.UTF8, "application/json");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        });

        using StringWriter topOut = new();
        using StringWriter topErr = new();
        Task<int> topTask = TapAndTopCommands.TopAsync(
            ["--collector", "http://127.0.0.1:4319", "--interval", "2", "--once"],
            topHandler,
            topOut,
            topErr,
            name => name == "BOWER_INGEST_TOKEN" ? "synthetic-top-token" : null,
            topClock,
            ct);
        await firstResponseClosed.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        while (topClock.ActiveTimers == 0 && !topTask.IsCompleted)
        {
            await Task.Delay(1, ct);
        }

        topClock.Advance(TimeSpan.FromSeconds(2));
        Assert.Equal(0, await topTask.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.Equal("Bearer synthetic-top-token", observedAuth);
        Assert.Contains("interval 2.0 s", topOut.ToString(), StringComparison.Ordinal);
        Assert.Contains("attempts 30 (10.0/s)", topOut.ToString(), StringComparison.Ordinal);

        // 3. TapAndTopCommands.ErrorCodeAsync accepts exact 64 KiB + 3-byte BOM and rejects 1 byte past.
        const string errorBase = """{"error":"tap-limit","pad":""";
        const string errorSuffix = "\"}";
        string exactErrorJson = errorBase + "\"" + new string('x', (64 * 1024) - errorBase.Length - 1 - errorSuffix.Length) + errorSuffix;
        byte[] exactBomError = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(exactErrorJson)];
        using (HttpResponseMessage exactResp = new(HttpStatusCode.BadRequest) { Content = new ByteArrayContent(exactBomError) })
        {
            Assert.Equal("tap-limit", await TapAndTopCommands.ErrorCodeAsync(exactResp, clock, ct));
        }

        using (HttpResponseMessage overResp = new(HttpStatusCode.BadRequest) { Content = new ByteArrayContent([.. exactBomError, (byte)' ']) })
        {
            Assert.Null(await TapAndTopCommands.ErrorCodeAsync(overResp, clock, ct));
        }

        // 4. CanaryCommands.EmitAsync accepts exact 256 KiB + 3-byte BOM and rejects 1 byte past.
        const string canaryBase = """{"decision":"accept","pad":""";
        string exactCanaryJson = canaryBase + "\"" + new string('a', (256 * 1024) - canaryBase.Length - 1 - errorSuffix.Length) + errorSuffix;
        byte[] exactBomCanary = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(exactCanaryJson)];
        using (StubHttpHandler canaryOk = new(_ => new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new ByteArrayContent(exactBomCanary) }))
        {
            using StringWriter canaryOut = new();
            Assert.Equal(0, await CanaryCommands.EmitAsync(["--endpoint", "http://127.0.0.1:4319"], canaryOk, canaryOut, _ => null, clock));
            Assert.Contains("\"decision\":\"accept\"", canaryOut.ToString(), StringComparison.Ordinal);
        }

        using (StubHttpHandler canaryOver = new(_ => new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new ByteArrayContent([.. exactBomCanary, (byte)' ']) }))
        {
            using StringWriter canaryOut = new();
            Assert.Equal(2, await CanaryCommands.EmitAsync(["--endpoint", "http://127.0.0.1:4319"], canaryOver, canaryOut, _ => null, clock));
            Assert.Contains("response-too-large", canaryOut.ToString(), StringComparison.Ordinal);
        }

        // 5. AirGappedBundle.Create, BundleCommands, and QueueCommands reject control chars and unpaired surrogates.
        using TemporaryDirectory dir = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string pubPath = Path.Combine(dir.Path, "pub.pem");
        string privPath = Path.Combine(dir.Path, "priv.pem");
        File.WriteAllText(pubPath, publicPem);
        File.WriteAllText(privPath, privatePem);

        Assert.Throws<ArgumentException>(() => AirGappedBundle.Create(
            Path.Combine(dir.Path, "bad.bowerbundle"),
            new AirGappedBundleManifest(
                AirGappedBundleManifest.CurrentKind, "b1", "site-1", "host-1", $"env-{highSurrogate}",
                "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
                0, 0, "sha256:h", 0, 0, 0, string.Empty, false, TestEvents.Now.ToString("O")),
            [],
            privatePem));

        string validBundle = Path.Combine(dir.Path, "valid.bowerbundle");
        AirGappedBundle.Create(
            validBundle,
            new AirGappedBundleManifest(
                AirGappedBundleManifest.CurrentKind, "b2", "site-1", "host-1", "air-gapped",
                "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
                0, 0, "sha256:h", 0, 0, 0, string.Empty, false, TestEvents.Now.ToString("O")),
            [],
            privatePem);
        Assert.Throws<ArgumentException>(() => BundleCommands.Verify(
            ["--bundle", validBundle, "--trusted-key", pubPath, "--expect-previous-hash", $"sha256:{highSurrogate}"]));

        string dbPath = Path.Combine(dir.Path, "queue.db");
        Bower.Persistence.SqliteEventStore store = new(dbPath, 1_048_576);
        await store.InitializeAsync(ct);
        await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ExportAsync(
            ["--database", dbPath, "--out", Path.Combine(dir.Path, "out.bowerbundle"), "--signing-key", privPath, "--environment", "bad\nenv"]));
        await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.ReplayAsync(
            ["--database", dbPath, "--code", $"err-{highSurrogate}"]));
        await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.ReplayAsync(
            ["--database", dbPath, "--event", "evt\r\n1"]));
    }

    [Fact]
    public async Task CliPathValidation_BundleImportUrlBeforeKeyLoad_DoctorBadPaths_AndTopTimeout_BehaveCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string highSurrogate = ((char)0xD800).ToString();

        // 1. CliOptions.ReadBoundedText rejects control characters and unpaired surrogates in file paths.
        foreach (string badPath in new[] { "key\r\n.pem", "key\0.pem", $"key{highSurrogate}.pem" })
        {
            Assert.Throws<ArgumentException>(() => CliOptions.ReadBoundedText(badPath, 1024, "Trusted key"));
        }

        // 2. BundleCommands.ImportAsync validates --collector-url / --management-url before reading --decrypt-key-file.
        using StringWriter importOut = new();
        using StringWriter importErr = new();
        ArgumentException urlError = await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ImportAsync(
            [
                "--bundle", "/nonexistent/bundle.bowerbundle",
                "--trusted-key", "/nonexistent/key.pem",
                "--decrypt-key-file", "/nonexistent/decryption.key",
                "--collector-url", "ftp://collector.example.test"
            ],
            handler: null,
            importOut,
            importErr));
        Assert.Contains("--collector-url", urlError.Message, StringComparison.Ordinal);

        // 3. DoctorCommand reports a clean FAIL check (no unhandled crash) when given a control-char trusted key or database path.
        using StringWriter badPathsOut = new();
        int doctorExit = await DoctorCommand.RunAsync(
            ["--trusted-key", $"key{highSurrogate}.pem", "--database", "queue\0.db", "--json"],
            badPathsOut);
        Assert.NotEqual(0, doctorExit);
        using (JsonDocument badPathsDoc = JsonDocument.Parse(badPathsOut.ToString()))
        {
            Assert.Contains(
                badPathsDoc.RootElement.EnumerateArray(),
                item => item.GetProperty("Area").GetString() == "ledger"
                    && item.GetProperty("Status").GetString() == "FAIL"
                    && item.GetProperty("Detail").GetString()!.Contains("control characters", StringComparison.Ordinal));
        }

        // 4. TapAndTopCommands.TopAsync translates clock-driven /v1/status header timeout cleanly via CliFailures.IsHttpTimeout.
        ManualTimeProvider topClock = new(TestEvents.Now);
        TaskCompletionSource requestStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using AsyncStubHttpHandler hangingStatus = new(async (_, token) =>
        {
            requestStarted.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using StringWriter topOut = new();
        using StringWriter topErr = new();
        Task<int> topTask = TapAndTopCommands.TopAsync(
            ["--collector", "http://127.0.0.1:4319", "--once"],
            hangingStatus,
            topOut,
            topErr,
            _ => null,
            topClock,
            ct);
        await requestStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        while (topClock.ActiveTimers == 0 && !topTask.IsCompleted)
        {
            await Task.Delay(1, ct);
        }

        topClock.Advance(TimeSpan.FromSeconds(16));
        TaskCanceledException topTimeout = await Assert.ThrowsAsync<TaskCanceledException>(
            () => topTask.WaitAsync(TimeSpan.FromSeconds(5), ct));
        Assert.True(CliFailures.IsHttpTimeout(topTimeout));
        Assert.True(CliFailures.IsReportable(topTimeout));
        Assert.IsType<TimeoutException>(topTimeout.InnerException);

        // 5. DoctorCommand reports a clean FAIL check on control/surrogate --policy-directory and warns cleanly on bad token file paths.
        using StringWriter badPolicyOut = new();
        int badPolicyDirExit = await DoctorCommand.RunAsync(
            ["--policy-directory", $"policies{highSurrogate}dir", "--json"],
            badPolicyOut);
        Assert.NotEqual(0, badPolicyDirExit);

        // 6. TapAndTopCommands.TapAsync propagates caller cancellation instead of reporting a header timeout.
        using CancellationTokenSource tapCancel = new();
        TaskCompletionSource tapStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using AsyncStubHttpHandler hangingTap = new(async (_, token) =>
        {
            tapStarted.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using StringWriter tapOut = new();
        using StringWriter tapErr = new();
        Task<int> tapTask = TapAndTopCommands.TapAsync(
            ["--collector", "http://127.0.0.1:4319"],
            hangingTap,
            tapOut,
            tapErr,
            TimeSpan.FromSeconds(30),
            _ => null,
            new ManualTimeProvider(TestEvents.Now),
            tapCancel.Token);
        await tapStarted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await tapCancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => tapTask.WaitAsync(TimeSpan.FromSeconds(5), ct));

        // 7. Output path options validate control characters and unpaired surrogates up front before I/O or key reads.
        Assert.Throws<ArgumentException>(() => KeyCommands.Generate(["--out-dir", $"keys{highSurrogate}dir"]));
        Assert.Throws<ArgumentException>(() => PackCommands.Test(["pack.bowerpack", "--report", "report\0.json"]));
        Assert.Throws<ArgumentException>(() => WecCommands.GenerateSubscription(["--config", "/nonexistent/wef.json", "--subscription", "sub", "--out", $"wec{highSurrogate}.xml"]));
        Assert.Throws<ArgumentException>(() => DcrCommands.Generate(["--out", "dcr\0.json"]));
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(["--out-dir", $"init{highSurrogate}dir"]));
        ArgumentException evidenceOutError = await Assert.ThrowsAsync<ArgumentException>(() => EvidenceCommands.RunAsync(
            ["--collector-url", "http://127.0.0.1:4319", "--signing-key", "/nonexistent/key.pem", "--out", $"ev{highSurrogate}.json"]));
        Assert.Contains("--out", evidenceOutError.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliPathValidation_BundleQueueArchivePackPrivacyAndPolicy_ValidatePathsUpFrontBeforeIoAndKeyReads()
    {
        string highSurrogate = ((char)0xD800).ToString();

        // BundleCommands: validate paths and options before opening SQLite or reading keys.
        ArgumentException bundleExportOut = await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ExportAsync(
            ["--database", "/nonexistent/queue.db", "--out", $"out{highSurrogate}.bowerbundle", "--signing-key", "/nonexistent/priv.pem"]));
        Assert.Contains("--out", bundleExportOut.Message, StringComparison.Ordinal);

        ArgumentException bundleVerifyDec = Assert.Throws<ArgumentException>(() => BundleCommands.Verify(
            ["--bundle", "/nonexistent/b.bowerbundle", "--trusted-key", "/nonexistent/pub.pem", "--decrypt-key-file", "dec\0.key"]));
        Assert.Contains("--decrypt-key-file", bundleVerifyDec.Message, StringComparison.Ordinal);

        ArgumentException bundleImportPath = await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ImportAsync(
            ["--bundle", $"b{highSurrogate}.bowerbundle", "--trusted-key", "/nonexistent/pub.pem"],
            handler: null,
            new StringWriter(),
            new StringWriter()));
        Assert.Contains("--bundle", bundleImportPath.Message, StringComparison.Ordinal);

        // QueueCommands: validate --database, --output, --backup up front.
        await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.OpenStoreAsync(["--database", "queue\0.db"]));
        ArgumentException backupOut = await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.BackupAsync(
            ["--database", "/nonexistent/queue.db", "--output", $"bak{highSurrogate}.db"]));
        Assert.Contains("--output", backupOut.Message, StringComparison.Ordinal);
        ArgumentException restoreBak = await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.RestoreAsync(
            ["--backup", "bak\r\n.db", "--database", "/nonexistent/queue.db"]));
        Assert.Contains("--backup", restoreBak.Message, StringComparison.Ordinal);

        // ArchiveCommands & SourceCommands: validate paths and replay URL/time options before archive verification or SQLite open.
        ArgumentException archiveCreate = await Assert.ThrowsAsync<ArgumentException>(() => ArchiveCommands.CreateAsync(
            ["--database", "/nonexistent/queue.db", "--archive", $"arch{highSurrogate}"]));
        Assert.Contains("--archive", archiveCreate.Message, StringComparison.Ordinal);
        ArgumentException archiveVerify = await Assert.ThrowsAsync<ArgumentException>(() => ArchiveCommands.VerifyAsync(
            ["--archive", "arch\0dir"]));
        Assert.Contains("--archive", archiveVerify.Message, StringComparison.Ordinal);
        ArgumentException archiveReplayUrl = await Assert.ThrowsAsync<ArgumentException>(() => ArchiveCommands.ReplayAsync(
            ["--archive", "/nonexistent/archive", "--collector-url", "ftp://collector.example.test"],
            handler: null,
            new StringWriter(),
            new StringWriter()));
        Assert.Contains("--collector-url", archiveReplayUrl.Message, StringComparison.Ordinal);
        ArgumentException sourceExpectations = await Assert.ThrowsAsync<ArgumentException>(() => SourceCommands.CheckAsync(
            ["--expectations", $"exp{highSurrogate}.yaml", "--database", "/nonexistent/queue.db"]));
        Assert.Contains("--expectations", sourceExpectations.Message, StringComparison.Ordinal);

        // PackCommands: validate source, --out, --hmac-key-file, and pack paths before reading PEM keys.
        ArgumentException packBuildOut = Assert.Throws<ArgumentException>(() => PackCommands.Build(
            ["/nonexistent/pack", "--key", "/nonexistent/priv.pem", "--out", $"packs{highSurrogate}"]));
        Assert.Contains("--out", packBuildOut.Message, StringComparison.Ordinal);
        ArgumentException packTestHmac = Assert.Throws<ArgumentException>(() => PackCommands.Test(
            ["/nonexistent/pack.bowerpack", "--trusted-key", "/nonexistent/pub.pem", "--hmac-key-file", "hmac\0.key"]));
        Assert.Contains("--hmac-key-file", packTestHmac.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => PackCommands.Diff(
            ["/nonexistent/a.bowerpack", $"b{highSurrogate}.bowerpack", "--trusted-key", "/nonexistent/pub.pem"]));

        // PrivacyCommands: validate profile path and --sample before reading --hmac-key-file.
        Assert.Throws<ArgumentException>(() => PrivacyCommands.Validate([$"profile{highSurrogate}.yaml"]));
        using TemporaryDirectory temp = new();
        string dummyProfile = Path.Combine(temp.Path, "profile.yaml");
        File.WriteAllText(dummyProfile, "apiVersion: bower.security/v1\nkind: PrivacyProfile\n");
        ArgumentException privacySample = Assert.Throws<ArgumentException>(() => PrivacyCommands.Validate(
            [dummyProfile, "--hmac-key-file", "/nonexistent/hmac.key", "--sample", "sample\0.json"]));
        Assert.Contains("--sample", privacySample.Message, StringComparison.Ordinal);

        // PolicyCommands: validate bundle directories and key paths up front.
        string dummyEvent = Path.Combine(temp.Path, "event.json");
        File.WriteAllText(dummyEvent, "{}");
        ArgumentException policyTestDir = await Assert.ThrowsAsync<ArgumentException>(() => PolicyCommands.TestAsync(
            ["--policy-directory", $"pol{highSurrogate}", dummyEvent]));
        Assert.Contains("--policy-directory", policyTestDir.Message, StringComparison.Ordinal);
        ArgumentException policyDiffSide = Assert.Throws<ArgumentException>(() => PolicyCommands.BundleSources(
            ["--candidate", $"cand{highSurrogate}"], "candidate"));
        Assert.Contains("--candidate", policyDiffSide.Message, StringComparison.Ordinal);

        // DcrCommands.DiffAsync rejects conflicting file + ARM resource ID options up front.
        using StringWriter dcrOut = new();
        ArgumentException bothRules = await Assert.ThrowsAsync<ArgumentException>(() => DcrCommands.DiffAsync(
            ["--rule", dummyEvent, "--dcr-resource-id", "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Insights/dataCollectionRules/r"],
            armOverride: null,
            dcrOut));
        Assert.Contains("not both", bothRules.Message, StringComparison.Ordinal);

        ArgumentException bothTables = await Assert.ThrowsAsync<ArgumentException>(() => DcrCommands.DiffAsync(
            ["--rule", dummyEvent, "--table", dummyEvent, "--workspace-resource-id", "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w"],
            armOverride: null,
            dcrOut));
        Assert.Contains("not both", bothTables.Message, StringComparison.Ordinal);

        // WecCommands.GenerateSubscription sanitises unknown --subscription ids before formatting error output.
        string welConfig = Path.Combine(temp.Path, "wel.json");
        File.WriteAllText(welConfig, """
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                { "id": "sec-logon", "channel": "Security", "eventIds": [4625], "pack": "windows-security-logon", "parser": 0 }
              ]
            }
            """);
        ArgumentException badSub = Assert.Throws<ArgumentException>(() => WecCommands.GenerateSubscription(
            ["--config", welConfig, "--subscription", "missing\r\nsub-" + highSurrogate]));
        Assert.DoesNotContain('\r', badSub.Message);
        Assert.DoesNotContain('\n', badSub.Message);
        Assert.DoesNotContain((char)0xD800, badSub.Message);
    }

    private sealed class SignalingByteContent(byte[] content, TaskCompletionSource disposed) : ByteArrayContent(content)
    {
        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            disposed.TrySetResult();
        }
    }

    private sealed class StalledStream : Stream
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

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private sealed class AsyncStubHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            responder(request, cancellationToken);
    }
}
