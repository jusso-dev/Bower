using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Azure.Core;
using Bower.Abstractions;
using Bower.Cli.Commands;
using Bower.Core;
using Bower.Dcr;
using Bower.Evidence;
using Bower.Integrity;
using Bower.Packs;
using Bower.Persistence;

namespace Bower.UnitTests;

/// <summary>CLI argument and output behaviour.</summary>
public sealed class CliCommandTests
{
    [Theory]
    [InlineData(new[] { "--foo", "bar", "p.yaml" }, "p.yaml")]
    [InlineData(new[] { "--foo", "bar" }, null)]
    [InlineData(new[] { "--file" }, null)]
    [InlineData(new[] { "aws-security", "--id" }, "aws-security")]
    public void Positional_SkipsEveryOptionAndItsValue(string[] args, string? expected)
    {
        Assert.Equal(expected, CliOptions.Positional(args));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"bundle\":null,\"signature\":null}")]
    [InlineData("{\"bundle\":\"x\"}")]
    [InlineData("{\"bundle\":{},\"signature\":5}")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("not json")]
    public void EvidenceParse_ReportsUnreadableBundlesInsteadOfCrashing(string json)
    {
        InvalidDataException exception = Assert.Throws<InvalidDataException>(() => EvidenceRunner.Parse(json));
        Assert.Equal("Evidence bundle is unreadable.", exception.Message);
    }

    [Fact]
    public void EvidenceParse_ReadsBundleAndMode()
    {
        SignedEvidence evidence = EvidenceRunner.Parse("{\"bundle\":{\"mode\":\"simulated\"},\"signature\":null}");
        Assert.Equal("simulated", EvidenceRunner.ModeOf(evidence));
        Assert.False(EvidenceRunner.Verify(evidence, []));
        Assert.Equal("unknown", EvidenceRunner.ModeOf(EvidenceRunner.Parse("{\"bundle\":{\"mode\":5}}")));
    }

    [Fact]
    public async Task SourcesCheck_ReadsCollectorMonitoringStartsWithoutWritingThem()
    {
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        SqliteEventStore store = new(Path.Combine(directory.Path, "queue.db"), 10 * 1024 * 1024);
        await store.InitializeAsync(cancellationToken);
        DateTimeOffset now = TestEvents.Now;
        await store.StartSourceMonitoringAsync(
            [new SourceMonitoring("Payroll", "production", now.AddMinutes(-10))],
            cancellationToken);
        SourceExpectations both = SourceExpectationsLoader.Parse(
            """
            {"apiVersion":"bower.security/v1","kind":"SourceExpectations","sources":[
              {"application":"Payroll","environment":"production","maximumSilenceMinutes":30},
              {"application":"Portal","environment":"production","maximumSilenceMinutes":30}]}
            """);
        SourceExpectations payroll = both with { Sources = [both.Sources[0]] };

        SourcesCheckOutput checkedBoth = await SourceCommands.EvaluateAsync(both, store, now);
        SourcesCheckOutput checkedPayroll = await SourceCommands.EvaluateAsync(payroll, store, now);

        // The collector's pending source is pending here too; one it never monitored has no grace.
        Assert.False(checkedBoth.Healthy);
        Assert.Equal(["pending", "never-seen"], checkedBoth.Sources.Select(item => item.State));
        Assert.True(checkedPayroll.Healthy);
        Assert.Equal(
            [("Payroll", "production", now.AddMinutes(-10))],
            (await store.GetSourceMonitoringAsync(cancellationToken))
                .Select(item => (item.Application, item.Environment, item.MonitoringSince)));
    }

    [Theory]
    [InlineData(new string[0], 15)]
    [InlineData(new[] { "--timeout-minutes", "1" }, 1)]
    [InlineData(new[] { "--timeout-minutes", "1440" }, 1440)]
    public void TimeoutMinutes_AcceptsOneMinuteToOneDay(string[] args, int expected)
    {
        Assert.Equal(expected, EvidenceCommands.TimeoutMinutes(args));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-5")]
    [InlineData("1441")]
    [InlineData("2147483647")]
    public void TimeoutMinutes_RejectsNonPositiveAndHugeValues(string value)
    {
        ArgumentException exception = Assert.Throws<ArgumentException>(
            () => EvidenceCommands.TimeoutMinutes(["--timeout-minutes", value]));
        Assert.Equal("--timeout-minutes must be between 1 and 1440.", exception.Message);
    }

    [Fact]
    public async Task HttpTimeouts_AreReportedButCancellationIsNot()
    {
        using SilentServer server = SilentServer.Start();
        using HttpClient http = new() { Timeout = TimeSpan.FromMilliseconds(500) };

        TaskCanceledException timeout = await Assert.ThrowsAsync<TaskCanceledException>(() => http.GetAsync(server.Url, TestContext.Current.CancellationToken));
        Assert.True(CliFailures.IsHttpTimeout(timeout));
        Assert.True(CliFailures.IsReportable(timeout));
        Assert.Equal("The request was canceled due to the configured HttpClient.Timeout of 0.5 seconds elapsing.", timeout.Message);

        using CancellationTokenSource cancelled = new();
        await cancelled.CancelAsync();
        OperationCanceledException userCancel = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => http.GetAsync(server.Url, cancelled.Token));
        Assert.False(CliFailures.IsHttpTimeout(userCancel));
        Assert.False(CliFailures.IsReportable(userCancel));
        Assert.True(CliFailures.IsReportable(new InvalidDataException("x")));
    }

    [Fact]
    public async Task DoctorCollectorTimeout_IsAFailedCheck()
    {
        using SilentServer server = SilentServer.Start();
        List<(string Status, string Detail)> checks = [];

        await DoctorCommand.CheckCollectorAsync(
            server.Url.ToString(),
            TimeSpan.FromMilliseconds(500),
            (_, detail) => checks.Add(("PASS", detail)),
            (_, detail) => checks.Add(("WARN", detail)),
            (_, detail) => checks.Add(("FAIL", detail)));

        Assert.Equal(
            [("FAIL", "Unreachable: The request was canceled due to the configured HttpClient.Timeout of 0.5 seconds elapsing.")],
            checks);
    }

    [Fact]
    public void DoctorSyslogSocket_FailsForAMissingPathOrAFileAndPassesForAListeningSocket()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() || OperatingSystem.IsMacOS(), "Datagram Unix sockets exist only on Linux and macOS.");
        string directory = Path.Combine("/tmp", $"bwd-{Guid.NewGuid():N}"[..12]);
        Directory.CreateDirectory(directory);
        try
        {
            List<(string Status, string Detail)> checks = [];
            void Check(string path) => DoctorCommand.CheckSyslogSocket(
                path, (_, detail) => checks.Add(("PASS", detail)), (_, detail) => checks.Add(("FAIL", detail)));
            string socketPath = Path.Combine(directory, "log.sock");
            string filePath = Path.Combine(directory, "plain");
            File.WriteAllText(filePath, "");
            using System.Net.Sockets.Socket daemon = new(
                System.Net.Sockets.AddressFamily.Unix, System.Net.Sockets.SocketType.Dgram, System.Net.Sockets.ProtocolType.Unspecified);
            daemon.Bind(new System.Net.Sockets.UnixDomainSocketEndPoint(socketPath));

            Check(Path.Combine(directory, "missing.sock"));
            Check(filePath);
            Check(socketPath);
            Check("relative/log");

            Assert.Equal(["FAIL", "FAIL", "PASS", "FAIL"], checks.Select(check => check.Status));
            Assert.Contains("does not exist", checks[0].Detail, StringComparison.Ordinal);
            Assert.Contains("is not a listening syslog socket", checks[1].Detail, StringComparison.Ordinal);
            Assert.Contains("accepts connections", checks[2].Detail, StringComparison.Ordinal);
            Assert.Contains("absolute path", checks[3].Detail, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task AzureResources_ReadEachResourceTypeWithItsProvidersApiVersion()
    {
        const string rule = "/subscriptions/s/resourceGroups/g/providers/Microsoft.Insights/dataCollectionRules/r";
        const string workspace = "/subscriptions/s/resourceGroups/g/providers/Microsoft.OperationalInsights/workspaces/w";
        RecordingHandler handler = new();
        ArmReader arm = new(new HttpClient(handler), new StaticCredential("token"));

        Assert.NotNull(await AzureResources.GetRuleAsync(arm, rule));
        Assert.NotNull(await AzureResources.GetWorkspaceAsync(arm, workspace));
        Assert.NotNull(await AzureResources.GetTableAsync(arm, workspace, "BowerSecurity_CL"));

        Assert.Equal(
            [
                $"https://management.azure.com{rule}?api-version=2024-03-11",
                $"https://management.azure.com{workspace}?api-version=2025-07-01",
                $"https://management.azure.com{workspace}/tables/BowerSecurity_CL?api-version=2025-07-01"
            ],
            handler.Requests);
        Assert.All(handler.Authorizations, value => Assert.Equal("Bearer token", value));
        Assert.Equal("2024-03-11", AzureApiVersions.DataCollectionRules);
        Assert.Equal("2025-07-01", AzureApiVersions.LogAnalytics);
    }

    [Fact]
    public void PackSamples_AcceptCoversRedactAndAcceptButNotTheReverse()
    {
        using TemporaryDirectory output = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string archive = PackArchive.Build(Path.Combine(AppContext.BaseDirectory, "packs", "aws-security"), privatePem, output.Path);
        LoadedPack pack = PackArchive.Load(archive, [publicPem]);
        string plain = pack.SampleLines.Single(line => line.Contains("StopLogging is accepted", StringComparison.Ordinal));
        string redacted = pack.SampleLines.Single(line => line.Contains("access key in an outcome reason", StringComparison.Ordinal));
        string Expect(string line, string expect)
        {
            JsonObject sample = JsonNode.Parse(line)!.AsObject();
            sample["expect"] = expect;
            return sample.ToJsonString();
        }

        LoadedPack variants = pack with
        {
            SampleLines =
            [
                Expect(redacted, "accept"),
                Expect(redacted, "redact-and-accept"),
                Expect(plain, "accept"),
                Expect(plain, "redact-and-accept"),
                Expect(redacted, "reject")
            ]
        };
        IReadOnlyList<PackSampleResult> results = PackTester.Run(variants, PackArchive.TestPrivacyPolicy(pack.PrivacyProfileYaml));

        Assert.Equal(
            [
                ("accept", "redactandaccept", true),
                ("redactandaccept", "redactandaccept", true),
                ("accept", "accept", true),
                ("redactandaccept", "accept", false),
                ("reject", "redactandaccept", false)
            ],
            results.Select(result => (result.ExpectedDecision, result.ActualDecision, result.Passed)));
        Assert.Equal(["Expected redactandaccept, got accept."], results[3].Problems);
    }

    /// <summary>Accepts connections on loopback and never answers.</summary>
    private sealed class SilentServer : IDisposable
    {
        private readonly TcpListener listener;
        private readonly List<TcpClient> clients = [];

        private SilentServer(TcpListener listener) => this.listener = listener;

        public Uri Url => new($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");

        public static SilentServer Start()
        {
            TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            SilentServer server = new(listener);
            _ = server.AcceptAsync();
            return server;
        }

        public void Dispose()
        {
            listener.Stop();
            lock (clients)
            {
                clients.ForEach(client => client.Dispose());
            }
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    TcpClient client = await listener.AcceptTcpClientAsync();
                    lock (clients)
                    {
                        clients.Add(client);
                    }
                }
            }
            catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
            {
            }
        }
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        public List<string?> Authorizations { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!.ToString());
            Authorizations.Add(request.Headers.Authorization?.ToString());
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"location\":\"australiaeast\"}")
            });
        }
    }

    [Fact]
    public async Task PolicyTest_RunsCollectorIntakeAndReportsMetadataOnly()
    {
        PolicyBundle bundle = PolicyBundle.Load(new PolicyBundleSources
        {
            PolicyDirectory = Path.Combine(AppContext.BaseDirectory, "policies/default")
        });
        FakeClock clock = new(TestEvents.Now);
        string secret = System.Text.Json.JsonSerializer.Serialize(
            TestEvents.AuthenticationFailure(clock.GetUtcNow(), "evt-secret") with
            {
                Attributes = new Dictionary<string, System.Text.Json.JsonElement>
                {
                    ["password"] = System.Text.Json.JsonSerializer.SerializeToElement("never-print-this")
                }
            },
            Contracts.BowerJson.Options);
        string noise = System.Text.Json.JsonSerializer.Serialize(
            TestEvents.AuthenticationFailure(clock.GetUtcNow(), "evt-noise") with
            {
                EventCategory = "telemetry",
                EventType = "page_view"
            },
            Contracts.BowerJson.Options);

        PolicyTestOutput output = await PolicyCommands.EvaluateAsync(
            bundle,
            [("secret.json", secret), ("noise.json", noise), ("broken.json", "{"), ("again.json", secret)],
            clock);

        Assert.Equal(bundle.Hash, output.BundleHash);
        Assert.Collection(
            output.Results,
            accepted =>
            {
                Assert.Equal("redactandaccept", accepted.Decision);
                Assert.True(accepted.WouldQueue);
                Assert.True(accepted.PrivacyAlert);
                Assert.Equal("BWR-POL-AUTH-FAILURE", accepted.Policy?.PolicyId);
            },
            rejected =>
            {
                Assert.Equal("reject", rejected.Decision);
                Assert.False(rejected.WouldQueue);
                Assert.Equal("BWR-POL-DEFAULT-DENY", rejected.Policy?.PolicyId);
            },
            broken =>
            {
                Assert.Equal("quarantine", broken.Decision);
                Assert.Null(broken.Policy);
            },
            // Each sample is its own request: no deduplication against earlier samples.
            again => Assert.True(again.WouldQueue));
        string json = System.Text.Json.JsonSerializer.Serialize(output, CliJsonContext.Default.PolicyTestOutput);
        Assert.DoesNotContain("never-print-this", json, StringComparison.Ordinal);
        Assert.DoesNotContain("test-user", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliHardening_RejectsDuplicateDoctorStatusJsonBareFlagsAndDryRunInvalidUrls()
    {
        using TemporaryDirectory directory = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string pubPath = Path.Combine(directory.Path, "pub.pem");
        File.WriteAllText(pubPath, publicPem);
        string bundlePath = Path.Combine(directory.Path, "b1.bowerbundle");
        AirGappedBundle.Create(
            bundlePath,
            new AirGappedBundleManifest(
                AirGappedBundleManifest.CurrentKind, "b1", "site-1", "host-1", "test",
                "1.0.0", "sha256:p", "default", 1, AirGappedBundleManifest.GenesisBundleHash,
                1, 1, "sha256:h", 1, 0, 0, string.Empty, false, TestEvents.Now.ToString("O")),
            ["{\"eventId\":\"e1\"}"],
            privatePem);

        // Missing or non-positive --expect-sequence fails with ArgumentException instead of falling back to 0.
        Assert.Throws<ArgumentException>(() => BundleCommands.Verify(["--bundle", bundlePath, "--trusted-key", pubPath, "--expect-sequence"]));
        Assert.Throws<ArgumentException>(() => BundleCommands.Verify(["--bundle", bundlePath, "--trusted-key", pubPath, "--expect-sequence", "0"]));

        // --dry-run still validates --collector-url and --management-url.
        using StringWriter swOut = new();
        using StringWriter swErr = new();
        await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ImportAsync(
            ["--bundle", bundlePath, "--trusted-key", pubPath, "--dry-run", "--collector-url", "https://user:pass@collector.example/"],
            handler: null,
            swOut,
            swErr));
        await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ImportAsync(
            ["--bundle", bundlePath, "--trusted-key", pubPath, "--dry-run", "--management-url", "ftp://mgmt.example/"],
            handler: null,
            swOut,
            swErr));

        // Bare --dcr-resource-id reports missing argument before creating ARM client.
        await Assert.ThrowsAsync<ArgumentException>(() => DcrCommands.DiffAsync(["--dcr-resource-id"]));

        // Numeric --mode and bare --max-items fail cleanly in wec subscription generate.
        string wecConfig = Path.Combine(directory.Path, "wec.json");
        File.WriteAllText(wecConfig, """
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                { "id": "sub1", "channel": "ForwardedEvents", "eventIds": [4625], "pack": "windows-security-logon", "parser": 0 }
              ]
            }
            """);
        Assert.Throws<ArgumentException>(() => WecCommands.GenerateSubscription(["--config", wecConfig, "--subscription", "sub1", "--mode", "0"]));
        Assert.Throws<ArgumentException>(() => WecCommands.GenerateSubscription(["--config", wecConfig, "--subscription", "sub1", "--mode", "Custom", "--max-items"]));

        // Doctor handles duplicate-key JSON in /v1/status cleanly as a warning without throwing ArgumentException.
        List<(string Status, string Detail)> doctorChecks = [];
        using DuplicateStatusHandler dupHandler = new();
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (_, d) => doctorChecks.Add(("PASS", d)),
            (_, d) => doctorChecks.Add(("WARN", d)),
            (_, d) => doctorChecks.Add(("FAIL", d)),
            dupHandler,
            _ => null);
        Assert.Contains(doctorChecks, c => c.Status == "WARN" && c.Detail.Contains("unreadable JSON", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void OutputOptions_RejectUndefinedFormatsAndControlCharIds()
    {
        Assert.Throws<InvalidOperationException>(() => new Bower.Output.Http.HttpOutputOptions
        {
            Endpoint = new Uri("https://splunk.example:8088/services/collector/event"),
            Format = (Bower.Output.Http.HttpOutputFormat)99,
            HecHost = "collector-1"
        }.Validate());

        Assert.Throws<ArgumentException>(() => new Bower.Output.Http.HttpOutputOptions
        {
            Id = "http\nbad",
            Endpoint = new Uri("https://splunk.example:8088/services/collector/event"),
            HecHost = "collector-1"
        }.Validate());

        Assert.Throws<ArgumentException>(() => new Bower.Output.S3.S3OutputOptions
        {
            Id = "s3\rbad",
            Bucket = "bower-audit-bucket",
            Region = "ap-southeast-2",
            CollectorId = "collector-1"
        }.Validate());

        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => new Bower.Output.AmaSpool.AmaSpoolOutput(new Bower.Output.AmaSpool.AmaSpoolOptions
        {
            Id = "ama\0bad",
            CollectorId = "collector-1",
            StreamName = "Custom-BowerSecurity",
            ActiveDirectory = Path.Combine(directory.Path, "active"),
            ReadyDirectory = Path.Combine(directory.Path, "ready")
        }));

        Assert.Throws<ArgumentException>(() => new Bower.Output.AmaSyslog.AmaSyslogOutput(new Bower.Output.AmaSyslog.AmaSyslogOutputOptions
        {
            Id = "syslog\tbad",
            SocketPath = "/dev/log"
        }));
    }

    private sealed class DuplicateStatusHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal)
                ? """{"status":"healthy","status":"degraded"}"""
                : """{"policy":{"hash":"a"},"policy":{"hash":"b"}}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
            });
        }
    }
}
