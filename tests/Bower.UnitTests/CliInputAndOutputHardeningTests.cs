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
        TextWriter originalOut = Console.Out;
        using StringWriter captured = new();
        Console.SetOut(captured);
        try
        {
            int exitCode = await DoctorCommand.RunAsync([
                "--policy-directory", directory.Path,
                "--ingestion-endpoint", "https://dce.australiaeast-1.ingest.monitor.azure.com/\tbad",
                "--json"
            ]);
            Assert.Equal(1, exitCode);
        }
        finally
        {
            Console.SetOut(originalOut);
        }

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
            readEnv: _ => null);

        Assert.Equal(1, exitCode);
        Assert.Contains("Tap request timed out", stderr.ToString(), StringComparison.Ordinal);

        string surrogateProducer = "sidecar-" + (char)0xD800;
        Assert.Throws<ArgumentException>(() => TokenCommands.Generate(["--id", surrogateProducer]));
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
