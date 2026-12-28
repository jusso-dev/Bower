using System.Text.Json;
using Bower.Cli.Commands;
using Bower.Core;
using Bower.Packs;
using Bower.Source.Syslog;

namespace Bower.UnitTests;

/// <summary>
/// One-command Linux syslog + Azure Managed Identity (MSI) bootstrap (`bower init linux-syslog`).
/// Verifies generated packs, syslog configs, expectations, env files, permissions, and fail-closed validation.
/// </summary>
public sealed class InitCommandTests
{
    private static string PackSource => Path.Combine(AppContext.BaseDirectory, "packs", "linux-syslog-security");

    [Fact]
    public void LinuxSyslog_LocalMsiDefault_GeneratesVerifiedPackLoopbackRelpAndMsiEnv()
    {
        using TemporaryDirectory directory = new();
        string outDir = Path.Combine(directory.Path, "bundle");

        int exit = InitCommands.LinuxSyslog(
        [
            "--out-dir", outDir,
            "--pack-source", PackSource,
            "--dce-endpoint", "https://bower-east.australiaeast-1.ingest.monitor.azure.com",
            "--dcr-id", "dcr-0123456789abcdef0123456789abcdef"
        ]);

        Assert.Equal(0, exit);

        // 1. Signed pack builds, loads with the generated public key, and passes all 16 samples.
        string pubPem = File.ReadAllText(Path.Combine(outDir, "keys", "bower-signing.pub.pem"));
        string packFile = Path.Combine(outDir, "packs", "linux-syslog-security-1.0.0.bowerpack");
        LoadedPack loaded = PackArchive.Load(packFile, [pubPem]);
        Assert.Equal("linux-syslog-security", loaded.Manifest.Id);
        IReadOnlyList<PackSampleResult> samples = PackTester.Run(loaded, PackArchive.TestPrivacyPolicy(loaded.PrivacyProfileYaml));
        Assert.NotEmpty(samples);
        Assert.All(samples, sample => Assert.True(sample.Passed, $"{sample.Name}: {string.Join(" ", sample.Problems)}"));

        // 2. Syslog config parses as loopback RELP with zero TLS certs required and all 9 routes wired.
        SyslogSourceConfiguration syslog = SyslogSourceConfigurationLoader.LoadFile(Path.Combine(outDir, "config", "syslog.json"));
        SyslogListenerOptions listener = Assert.Single(syslog.Listeners);
        Assert.Equal("relp", listener.Protocol);
        Assert.Equal("127.0.0.1", listener.Address);
        Assert.Equal(20514, listener.Port);
        Assert.Null(listener.Tls);
        Assert.Equal(["127.0.0.1"], listener.AllowedSenders);
        Assert.Equal(9, listener.Routes.Count);
        Assert.All(listener.Routes, route => Assert.Equal("linux-syslog-security", route.Pack));

        // 3. Source expectations parse cleanly.
        SourceExpectations expectations = SourceExpectationsLoader.LoadFile(Path.Combine(outDir, "config", "source-expectations.json"));
        SourceExpectation expectedSource = Assert.Single(expectations.Sources);
        Assert.Equal("linux-syslog", expectedSource.Application);
        Assert.Equal("production", expectedSource.Environment);

        // 4. bower.env uses Azure Managed Identity (zero client secrets).
        string env = File.ReadAllText(Path.Combine(outDir, "config", "bower.env"));
        Assert.Contains("BOWER_OUTPUT=azure-logs-ingestion", env, StringComparison.Ordinal);
        Assert.Contains("BOWER_AZURE_CREDENTIAL=managed-identity", env, StringComparison.Ordinal);
        Assert.Contains("BOWER_DCE_ENDPOINT=https://bower-east.australiaeast-1.ingest.monitor.azure.com", env, StringComparison.Ordinal);
        Assert.Contains("BOWER_DCR_ID=dcr-0123456789abcdef0123456789abcdef", env, StringComparison.Ordinal);
        Assert.Contains("BOWER_STREAM_NAME=Custom-BowerSecurity", env, StringComparison.Ordinal);
        Assert.Contains("BOWER_PACKS=/etc/bower/packs/linux-syslog-security-1.0.0.bowerpack", env, StringComparison.Ordinal);
        Assert.Contains("BOWER_SOURCE_EXPECTATIONS=/etc/bower/source-expectations.json", env, StringComparison.Ordinal);
        Assert.DoesNotContain("BOWER_SOURCE_EXPECTATIONS_PATH=", env, StringComparison.Ordinal);
        Assert.DoesNotContain("CLIENT_SECRET", env, StringComparison.OrdinalIgnoreCase);

        // 5. rsyslog config targets loopback RELP with RFC 5424 timestamps and no TLS certs.
        string rsyslog = File.ReadAllText(Path.Combine(outDir, "rsyslog", "60-bower-linux-security.conf"));
        Assert.Contains("module(load=\"omrelp\")", rsyslog, StringComparison.Ordinal);
        Assert.Contains("target=\"127.0.0.1\"", rsyslog, StringComparison.Ordinal);
        Assert.Contains("port=\"20514\"", rsyslog, StringComparison.Ordinal);
        Assert.Contains("template=\"RSYSLOG_SyslogProtocol23Format\"", rsyslog, StringComparison.Ordinal);

        // 6. apply-linux.sh never copies the private signing key onto the collector host.
        string apply = File.ReadAllText(Path.Combine(outDir, "apply-linux.sh"));
        Assert.DoesNotContain("install -o root -g root -m 0644 \"$here/keys/bower-signing.key.pem\"", apply, StringComparison.Ordinal);
        Assert.Contains("rsyslogd -N1", apply, StringComparison.Ordinal);

        // 7. Key and HMAC secret files are owner-only (0600) on Unix.
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(
                UnixFileMode.UserRead | UnixFileMode.UserWrite,
                File.GetUnixFileMode(Path.Combine(outDir, "keys", "bower-signing.key.pem")));
            Assert.Equal(
                UnixFileMode.UserRead | UnixFileMode.UserWrite,
                File.GetUnixFileMode(Path.Combine(outDir, "secrets", "bower-hmac.key")));
        }
    }

    [Fact]
    public async Task LinuxSyslog_GatewayRelpWithUserAssignedMsiAndJson_WritesValidMutualTlsConfigWithoutLeakingSecrets()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        string outDir = Path.Combine(directory.Path, "gateway");
        const string clientId = "11111111-2222-3333-4444-555555555555";

        // Run the CLI in an isolated child process so we capture its complete stdout (including
        // any direct Console.Out writes from helpers) without racing parallel tests on Console.SetOut.
        string cliExecutable = Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "bower.exe" : "bower");
        System.Diagnostics.ProcessStartInfo start = new(cliExecutable)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (string arg in new[]
        {
            "init", "linux-syslog",
            "--out-dir", outDir,
            "--pack-source", PackSource,
            "--mode", "gateway-relp",
            "--allowed-senders", "10.20.0.0/24,10.20.1.5",
            "--collector-host", "bower-gw.example.internal",
            "--azure-client-id", clientId,
            "--json"
        })
        {
            start.ArgumentList.Add(arg);
        }

        using System.Diagnostics.Process process = System.Diagnostics.Process.Start(start)!;
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync(ct);
        Task<string> stderrTask = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        int exit = process.ExitCode;
        string stdout = await stdoutTask;
        string stderr = await stderrTask;

        Assert.Equal(0, exit);
        Assert.True(string.IsNullOrWhiteSpace(stderr), $"Unexpected stderr: {stderr}");
        string privateKey = File.ReadAllText(Path.Combine(outDir, "keys", "bower-signing.key.pem"));
        string hmacKey = File.ReadAllText(Path.Combine(outDir, "secrets", "bower-hmac.key")).Trim();
        Assert.DoesNotContain("BEGIN PRIVATE KEY", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(privateKey, stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(hmacKey, stdout, StringComparison.Ordinal);

        using JsonDocument json = JsonDocument.Parse(stdout);
        Assert.True(json.RootElement.GetProperty("initialized").GetBoolean());
        Assert.Equal("gateway-relp", json.RootElement.GetProperty("mode").GetString());
        Assert.Equal("linux-syslog-security", json.RootElement.GetProperty("packId").GetString());

        SyslogSourceConfiguration syslog = SyslogSourceConfigurationLoader.LoadFile(Path.Combine(outDir, "config", "syslog.json"));
        SyslogListenerOptions listener = Assert.Single(syslog.Listeners);
        Assert.Equal("relp", listener.Protocol);
        Assert.Equal("0.0.0.0", listener.Address);
        Assert.Equal(20514, listener.Port);
        Assert.NotNull(listener.Tls);
        Assert.Equal("/etc/bower/syslog/senders-ca.pem", listener.Tls!.ClientCertificateAuthorityFile);
        Assert.Equal(["10.20.0.0/24", "10.20.1.5"], listener.AllowedSenders);

        string env = File.ReadAllText(Path.Combine(outDir, "config", "bower.env"));
        Assert.Contains($"BOWER_AZURE_CLIENT_ID={clientId}", env, StringComparison.Ordinal);

        string rsyslog = File.ReadAllText(Path.Combine(outDir, "rsyslog", "60-bower-linux-security.conf"));
        Assert.Contains("tls=\"on\"", rsyslog, StringComparison.Ordinal);
        Assert.Contains("tls.permittedpeer=[\"bower-gw.example.internal\"]", rsyslog, StringComparison.Ordinal);
    }

    [Fact]
    public void LinuxSyslog_GatewayTlsAndAmaSyslogOutput_ValidatesAndRefusesInvalidArguments()
    {
        using TemporaryDirectory directory = new();
        string outDir = Path.Combine(directory.Path, "tls-ama");

        int exit = InitCommands.LinuxSyslog(
        [
            "--out-dir", outDir,
            "--pack-source", PackSource,
            "--mode", "gateway-tls",
            "--allowed-senders", "192.0.2.0/24",
            "--output", "ama-syslog"
        ]);

        Assert.Equal(0, exit);
        SyslogSourceConfiguration syslog = SyslogSourceConfigurationLoader.LoadFile(Path.Combine(outDir, "config", "syslog.json"));
        Assert.Equal("tls", Assert.Single(syslog.Listeners).Protocol);
        Assert.Equal(6514, Assert.Single(syslog.Listeners).Port);
        string env = File.ReadAllText(Path.Combine(outDir, "config", "bower.env"));
        Assert.Contains("BOWER_OUTPUT=ama-syslog", env, StringComparison.Ordinal);

        // Fail closed on missing --allowed-senders in gateway mode, non-HTTPS DCE, bad DCR id, bad GUID, and refusing key overwrite.
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(["--out-dir", Path.Combine(directory.Path, "a"), "--pack-source", PackSource, "--mode", "gateway-relp"]));
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(["--out-dir", Path.Combine(directory.Path, "b"), "--pack-source", PackSource, "--dce-endpoint", "http://insecure.example.com"]));
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(["--out-dir", Path.Combine(directory.Path, "c"), "--pack-source", PackSource, "--dcr-id", "not-a-dcr"]));
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(["--out-dir", Path.Combine(directory.Path, "d"), "--pack-source", PackSource, "--azure-client-id", "not-a-guid"]));
        Assert.Throws<InvalidOperationException>(() => InitCommands.LinuxSyslog(["--out-dir", outDir, "--pack-source", PackSource, "--mode", "local-msi"]));
    }

    [Theory]
    [InlineData("10.1")]
    [InlineData("10.20.0.0/024")]
    [InlineData("10.20.0.5/24")]
    [InlineData("2001:db8::1/64")]
    [InlineData("[::1]")]
    [InlineData("10.20.0.0/24/8")]
    public void LinuxSyslog_RejectsNonCanonicalSenderCidrsAndNonZeroHostBits(string sender)
    {
        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(
        [
            "--out-dir", Path.Combine(directory.Path, "bad-sender"),
            "--pack-source", PackSource,
            "--mode", "gateway-relp",
            "--allowed-senders", sender
        ]));
    }

    [Fact]
    public void LinuxSyslog_RejectsDceEndpointWithNonEmptyPath()
    {
        using TemporaryDirectory directory = new();
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(
        [
            "--out-dir", Path.Combine(directory.Path, "bad-dce"),
            "--pack-source", PackSource,
            "--dce-endpoint", "https://dce.australiaeast-1.ingest.monitor.azure.com/extra/path"
        ]));
    }

    [Fact]
    public void ContainsDotNetProject_SkipsSymlinkLoopsAndFindsRealProject()
    {
        using TemporaryDirectory directory = new();
        string nested = Path.Combine(directory.Path, "src", "App");
        Directory.CreateDirectory(nested);
        File.WriteAllText(Path.Combine(nested, "App.csproj"), "<Project />");

        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(Path.Combine(directory.Path, "loop"), directory.Path);
        }

        Assert.True(InitCommands.ContainsDotNetProject(directory.Path));
    }

    [Fact]
    public void LinuxSyslog_RejectsBlankSigningKeyOverlongDcrIdAndSanitisesInvalidSenderErrors()
    {
        using TemporaryDirectory directory = new();
        string outDir = Path.Combine(directory.Path, "blank-key");
        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(
        [
            "--out-dir", outDir,
            "--pack-source", PackSource,
            "--signing-key", "   "
        ]));
        Assert.False(File.Exists(Path.Combine(outDir, "keys", "bower-signing.key.pem")));

        Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(
        [
            "--out-dir", Path.Combine(directory.Path, "long-dcr"),
            "--pack-source", PackSource,
            "--dcr-id", "dcr-" + new string('a', 130)
        ]));

        ArgumentException senderError = Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(
        [
            "--out-dir", Path.Combine(directory.Path, "bad-sender"),
            "--pack-source", PackSource,
            "--mode", "gateway-relp",
            "--allowed-senders", "10.0.0.1\r\nFAKE-" + new string('x', 100)
        ]));
        Assert.DoesNotContain('\r', senderError.Message);
        Assert.DoesNotContain('\n', senderError.Message);
    }
}
