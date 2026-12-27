using System.Net;
using System.Text;
using System.Text.Json;
using Bower.Cli.Commands;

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

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
