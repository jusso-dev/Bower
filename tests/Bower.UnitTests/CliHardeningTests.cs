using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Bower.Cli.Commands;
using Bower.Integrity;
using Bower.Packs;

namespace Bower.UnitTests;

/// <summary>
/// CLI security and resilience tests: bounded file reads, strict endpoint URL validation,
/// BOWER_INGEST_TOKEN_FILE fallback, safe JSON error parsing, and handler lifetime hygiene.
/// </summary>
public sealed class CliHardeningTests
{
    [Fact]
    public void CliOptions_ReadBoundedText_EnforcesSizeCapStripsUtf8BomAndHandlesMissingFile()
    {
        using SqliteTemporaryDirectory temp = new();
        string okPath = Path.Combine(temp.Path, "ok.txt");
        byte[] withBom = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("hello-bower")];
        File.WriteAllBytes(okPath, withBom);

        Assert.Equal("hello-bower", CliOptions.ReadBoundedText(okPath, 64, "Test file"));

        string bigPath = Path.Combine(temp.Path, "big.txt");
        File.WriteAllText(bigPath, new string('x', 128));
        Assert.Throws<InvalidDataException>(() => CliOptions.ReadBoundedText(bigPath, 64, "Test file"));
        Assert.Throws<FileNotFoundException>(() => CliOptions.ReadBoundedText(Path.Combine(temp.Path, "absent.txt"), 64, "Test file"));
    }

    [Theory]
    [InlineData("http://127.0.0.1:4319", "http://127.0.0.1:4319/")]
    [InlineData("https://collector.example.test:4319/sub", "https://collector.example.test:4319/sub/")]
    public void CliOptions_ValidateEndpointUrl_AcceptsCleanHttpAndHttpsUrls(string input, string expected)
    {
        Uri uri = CliOptions.ValidateEndpointUrl(input, "--collector-url");
        Assert.Equal(expected, uri.AbsoluteUri);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ftp://collector.example.test")]
    [InlineData("https://user:secret-token-value@collector.example.test")]
    [InlineData("https://collector.example.test?token=leak")]
    [InlineData("https://collector.example.test#frag")]
    [InlineData("relative/path")]
    public void CliOptions_ValidateEndpointUrl_RejectsUnsafeUrlsWithoutEchoingSecrets(string input)
    {
        ArgumentException ex = Assert.Throws<ArgumentException>(() => CliOptions.ValidateEndpointUrl(input, "--collector-url"));
        Assert.DoesNotContain("secret-token-value", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("token=leak", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CliOptions_ReadIngestToken_PrefersTokenFileAndRejectsOversizedTokenFile()
    {
        using SqliteTemporaryDirectory temp = new();
        string tokenFile = Path.Combine(temp.Path, "ingest.token");
        File.WriteAllText(tokenFile, "  file-token-value-0123456789abcdef  \n");

        string? fromFile = CliOptions.ReadIngestToken(name => name switch
        {
            "BOWER_INGEST_TOKEN_FILE" => tokenFile,
            "BOWER_INGEST_TOKEN" => "env-token",
            _ => null
        });
        Assert.Equal("file-token-value-0123456789abcdef", fromFile);

        string? fromEnv = CliOptions.ReadIngestToken(name => name switch
        {
            "BOWER_INGEST_TOKEN" => "  env-token-only  ",
            _ => null
        });
        Assert.Equal("env-token-only", fromEnv);

        string hugeFile = Path.Combine(temp.Path, "huge.token");
        File.WriteAllText(hugeFile, new string('t', CliOptions.MaximumTokenFileBytes + 10));
        Assert.Throws<InvalidDataException>(() => CliOptions.ReadIngestToken(name => name == "BOWER_INGEST_TOKEN_FILE" ? hugeFile : null));
    }

    [Fact]
    public async Task TapAndTop_ErrorCodeAsync_HandlesNonStringOversizedAndMalformedErrorPayloads()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using HttpResponseMessage validError = new(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("""{"error":"not-allowed"}""", Encoding.UTF8, "application/json")
        };
        Assert.Equal("not-allowed", await TapAndTopCommands.ErrorCodeAsync(validError, cancellationToken: ct));

        using HttpResponseMessage numericError = new(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":12345}""", Encoding.UTF8, "application/json")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(numericError, cancellationToken: ct));

        using HttpResponseMessage malformed = new(HttpStatusCode.BadGateway)
        {
            Content = new StringContent("<html>bad gateway</html>", Encoding.UTF8, "text/html")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(malformed, cancellationToken: ct));

        using HttpResponseMessage huge = new(HttpStatusCode.InternalServerError)
        {
            Content = new StringContent(new string('A', 80_000), Encoding.UTF8, "application/json")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(huge, cancellationToken: ct));
    }

    [Fact]
    public void Doctor_CheckWefConfig_ValidatesConfigAndCrossChecksLoadedPacks()
    {
        using TemporaryDirectory temp = new();
        string configPath = Path.Combine(temp.Path, "wef.json");
        File.WriteAllText(configPath, """
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                {
                  "id": "dc-security",
                  "channel": "Security",
                  "eventIds": [4625],
                  "pack": "windows-security-logon",
                  "parser": 0
                }
              ]
            }
            """);

        List<(string Status, string Area, string Detail)> checks = [];
        DoctorCommand.CheckWefConfig(configPath, [], (a, d) => checks.Add(("PASS", a, d)), (a, d) => checks.Add(("FAIL", a, d)));
        Assert.Contains(checks, item => item.Status == "PASS" && item.Area == "wef");

        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string archive = PackArchive.Build(Path.Combine(AppContext.BaseDirectory, "packs", "windows-security-logon"), privatePem, temp.Path);
        LoadedPack loadedPack = PackArchive.Load(archive, [publicPem]);

        checks.Clear();
        DoctorCommand.CheckWefConfig(configPath, [loadedPack], (a, d) => checks.Add(("PASS", a, d)), (a, d) => checks.Add(("FAIL", a, d)));
        Assert.Contains(checks, item => item.Status == "PASS" && item.Area == "wef");

        string badParserConfig = Path.Combine(temp.Path, "wef-bad-parser.json");
        File.WriteAllText(badParserConfig, """
            {
              "apiVersion": "bower.security/v1",
              "kind": "WindowsEventLogSource",
              "subscriptions": [
                {
                  "id": "dc-security",
                  "channel": "Security",
                  "eventIds": [4625],
                  "pack": "nonexistent-pack",
                  "parser": 0
                }
              ]
            }
            """);
        checks.Clear();
        DoctorCommand.CheckWefConfig(badParserConfig, [loadedPack], (a, d) => checks.Add(("PASS", a, d)), (a, d) => checks.Add(("FAIL", a, d)));
        Assert.Contains(checks, item => item.Status == "FAIL" && item.Area == "wef" && item.Detail.Contains("nonexistent-pack", StringComparison.Ordinal));
    }

    [Fact]
    public void Doctor_CheckWefCaBundle_DetectsValidExpiringSoonAndExpiredCertificates()
    {
        using TemporaryDirectory temp = new();
        DateTimeOffset now = DateTimeOffset.UtcNow;

        string validPath = Path.Combine(temp.Path, "valid-ca.pem");
        File.WriteAllText(validPath, CreateSelfSignedCaPem(now.AddDays(-1), now.AddDays(90)));
        List<(string Status, string Area, string Detail)> checks = [];
        DoctorCommand.CheckWefCaBundle(
            validPath, now,
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)));
        Assert.Single(checks);
        Assert.Equal("PASS", checks[0].Status);

        string soonPath = Path.Combine(temp.Path, "soon-ca.pem");
        File.WriteAllText(soonPath, CreateSelfSignedCaPem(now.AddDays(-1), now.AddDays(10)));
        checks.Clear();
        DoctorCommand.CheckWefCaBundle(
            soonPath, now,
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)));
        Assert.Contains(checks, item => item.Status == "WARN" && item.Area == "wef" && item.Detail.Contains("30 days", StringComparison.Ordinal));

        string expiredPath = Path.Combine(temp.Path, "expired-ca.pem");
        File.WriteAllText(expiredPath, CreateSelfSignedCaPem(now.AddDays(-10), now.AddDays(-1)));
        checks.Clear();
        DoctorCommand.CheckWefCaBundle(
            expiredPath, now,
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)));
        Assert.Contains(checks, item => item.Status == "FAIL" && item.Area == "wef" && item.Detail.Contains("expired", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Doctor_CheckCollectorAsync_ReportsNativeWefEndpointStatusAndWarnings()
    {
        List<(string Status, string Area, string Detail)> checks = [];
        using StubStatusHandler okHandler = new(
            """{"policy":{"hash":"sha256:abc"},"queue":{"deadLettered":0},"wefEndpoint":[{"subscriptionId":"dc-security","machineId":"dc01.corp.example","eventsAccepted":42,"eventsMalformed":0,"eventsOversized":0,"backpressure":0}]}""");
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319", TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            okHandler, _ => null);
        Assert.Contains(checks, item => item.Status == "PASS" && item.Area == "wef" && item.Detail.Contains("42 event(s) accepted", StringComparison.Ordinal));

        checks.Clear();
        using StubStatusHandler warnHandler = new(
            """{"policy":{"hash":"sha256:abc"},"queue":{"deadLettered":0},"wefEndpoint":[{"subscriptionId":"dc-security","machineId":"dc01.corp.example","eventsAccepted":10,"eventsMalformed":2,"eventsOversized":1,"backpressure":3}]}""");
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319", TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            warnHandler, _ => null);
        Assert.Contains(checks, item => item.Status == "WARN" && item.Area == "wef" && item.Detail.Contains("2 malformed, 1 oversized and 3 backpressure", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Doctor_CheckCollectorAsync_RejectsUnsafeUrlsWithoutLeakingCredentials_AndStreamsOversizedBodies()
    {
        List<(string Status, string Area, string Detail)> checks = [];
        foreach (string unsafeUrl in new[]
        {
            "https://user:super-secret@collector.example.test",
            "https://collector.example.test/?token=secret-q",
            "https://collector.example.test/#frag"
        })
        {
            checks.Clear();
            await DoctorCommand.CheckCollectorAsync(
                unsafeUrl, TimeSpan.FromSeconds(5),
                (a, d) => checks.Add(("PASS", a, d)),
                (a, d) => checks.Add(("WARN", a, d)),
                (a, d) => checks.Add(("FAIL", a, d)),
                handler: null,
                readEnv: _ => null);
            var failure = Assert.Single(checks);
            Assert.Equal("FAIL", failure.Status);
            Assert.Contains("not a valid HTTP(S) URL", failure.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("super-secret", failure.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("secret-q", failure.Detail, StringComparison.Ordinal);
        }

        // Oversized /v1/status stops reading once the 1 MiB cap is exceeded (ResponseHeadersRead).
        checks.Clear();
        using OversizedStatusHandler oversized = new();
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319", TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            oversized,
            _ => null);
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("exceeded the 1 MiB limit", StringComparison.Ordinal));
        Assert.True(oversized.BytesServed < 2 * 1024 * 1024, $"Expected bounded streaming read, served {oversized.BytesServed} bytes.");
    }

    [Theory]
    [InlineData("")]
    [InlineData("..")]
    [InlineData("../escape")]
    [InlineData("sub/key")]
    [InlineData("sub\\key")]
    [InlineData("a..b")]
    [InlineData("-leading")]
    [InlineData("bad name")]
    [InlineData("bad\0name")]
    public void KeyCommands_Generate_RejectsUnsafeKeyNamesAndExistingPublicKey(string badName)
    {
        using TemporaryDirectory temp = new();
        Assert.Throws<ArgumentException>(() => KeyCommands.Generate(["--out-dir", temp.Path, "--name", badName]));
        Assert.Empty(Directory.GetFiles(temp.Path));
    }

    [Fact]
    public void KeyCommands_Generate_RefusesToOverwriteExistingPublicKey()
    {
        using TemporaryDirectory temp = new();
        string pubPath = Path.Combine(temp.Path, "prod-key.pub.pem");
        File.WriteAllText(pubPath, "EXISTING-PUBLIC-KEY");

        InvalidOperationException ex = Assert.Throws<InvalidOperationException>(
            () => KeyCommands.Generate(["--out-dir", temp.Path, "--name", "prod-key"]));
        Assert.Contains("public key", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("EXISTING-PUBLIC-KEY", File.ReadAllText(pubPath));
        Assert.False(File.Exists(Path.Combine(temp.Path, "prod-key.key.pem")));
    }

    [Fact]
    public void CliOptions_ReadIngestToken_RejectsEmbeddedControlCharactersWithoutEchoingToken()
    {
        using SqliteTemporaryDirectory temp = new();
        string badFile = Path.Combine(temp.Path, "bad.token");
        File.WriteAllText(badFile, "super-secret-value\r\nX-Injected: yes\n");

        ArgumentException fileEx = Assert.Throws<ArgumentException>(
            () => CliOptions.ReadIngestToken(name => name == "BOWER_INGEST_TOKEN_FILE" ? badFile : null));
        Assert.DoesNotContain("super-secret-value", fileEx.Message, StringComparison.Ordinal);

        ArgumentException envEx = Assert.Throws<ArgumentException>(
            () => CliOptions.ReadIngestToken(name => name == "BOWER_INGEST_TOKEN" ? "env-secret\0tail" : null));
        Assert.DoesNotContain("env-secret", envEx.Message, StringComparison.Ordinal);

        ArgumentException spaceEx = Assert.Throws<ArgumentException>(
            () => CliOptions.ReadIngestToken(name => name == "BOWER_INGEST_TOKEN" ? "env-secret with-space" : null));
        Assert.DoesNotContain("env-secret", spaceEx.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData("-1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    [InlineData("5")]
    [InlineData("5:short")]
    [InlineData("5:0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    public void QueueCommands_ParseExpectedHead_RejectsMalformedValues(string input)
    {
        Assert.Throws<ArgumentException>(() => QueueCommands.ParseExpectedHead(input));
    }

    [Fact]
    public void QueueCommands_ParseExpectedHead_ParsesValidSequenceAndHash()
    {
        string hash = new('a', 64);
        var head = QueueCommands.ParseExpectedHead($"42:{hash}");
        Assert.Equal(42, head.Sequence);
        Assert.Equal(hash, head.Hash);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("prod\r\ninjected")]
    [InlineData("prod with space")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void TokenCommands_Generate_RejectsInvalidProducerId(string producer)
    {
        Assert.Throws<ArgumentException>(() => TokenCommands.Generate(["--id", producer]));
    }

    [Fact]
    public async Task QueueMaxBounds_DoctorDuplicateJsonAndIoErrors_AndTapBoundedLines_FailClosedCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        Assert.Equal(1, QueueCommands.ParsePositiveMax(["--max", "1"], 100));
        Assert.Equal(100_000, QueueCommands.ParsePositiveMax(["--max", "100000"], 100));
        Assert.Throws<ArgumentException>(() => QueueCommands.ParsePositiveMax(["--max", "0"], 100));
        Assert.Throws<ArgumentException>(() => QueueCommands.ParsePositiveMax(["--max", "-5"], 100));
        Assert.Throws<ArgumentException>(() => QueueCommands.ParsePositiveMax(["--max", "100001"], 100));

        // Doctor handles duplicate JSON keys in /health and /v1/status without crashing, warns on whitespace token,
        // and reports IOException body resets as Unreachable FAIL.
        List<(string Status, string Area, string Detail)> checks = [];
        using DuplicateKeyCollectorHandler dupHandler = new();
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            dupHandler,
            name => name == "BOWER_INGEST_TOKEN" ? "tok en" : null);
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("whitespace or control characters", StringComparison.Ordinal));
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("/v1/status returned unreadable JSON.", StringComparison.Ordinal));

        checks.Clear();
        using BrokenBodyCollectorHandler ioHandler = new();
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            ioHandler,
            _ => null);
        Assert.Contains(checks, item => item.Status == "FAIL" && item.Detail.Contains("Unreachable:", StringComparison.Ordinal));

        // Bounded SSE line reader preserves exact-limit CRLF/LF lines and rejects oversized lines.
        using (StreamReader okReader = new(new MemoryStream(Encoding.UTF8.GetBytes("abc\r\n123\nxyz")), Encoding.UTF8))
        {
            Assert.Equal("abc", await TapAndTopCommands.ReadBoundedLineAsync(okReader, 3, ct));
            Assert.Equal("123", await TapAndTopCommands.ReadBoundedLineAsync(okReader, 3, ct));
            Assert.Equal("xyz", await TapAndTopCommands.ReadBoundedLineAsync(okReader, 3, ct));
            Assert.Null(await TapAndTopCommands.ReadBoundedLineAsync(okReader, 3, ct));
        }

        using (StreamReader oversizedReader = new(new MemoryStream(Encoding.UTF8.GetBytes("abcd\n")), Encoding.UTF8))
        {
            await Assert.ThrowsAsync<InvalidDataException>(() => TapAndTopCommands.ReadBoundedLineAsync(oversizedReader, 3, ct));
        }
    }

    [Fact]
    public async Task Doctor_CheckCollectorAsync_TimesOutStalledResponseBodyAndWarnsOnControlCharToken()
    {
        List<(string Status, string Area, string Detail)> checks = [];
        using StalledBodyHandler stalled = new();
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromMilliseconds(150),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            stalled,
            _ => null);
        Assert.Contains(checks, item => item.Status == "FAIL" && item.Area == "collector" && item.Detail.Contains("Unreachable:", StringComparison.Ordinal));

        checks.Clear();
        using StubStatusHandler okHandler = new("""{"policy":{"hash":"sha256:abc"},"queue":{"deadLettered":0}}""");
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            okHandler,
            name => name == "BOWER_INGEST_TOKEN" ? "secret\r\nheader" : null);
        Assert.Contains(checks, item => item.Status == "WARN" && item.Area == "collector" && item.Detail.Contains("control characters", StringComparison.Ordinal));
        Assert.DoesNotContain(checks, item => item.Detail.Contains("secret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Doctor_CheckCollectorAsync_PreservesNon2xxStatusOnStalledErrorBodiesAndStripsUtf8Bom()
    {
        List<(string Status, string Area, string Detail)> checks = [];
        using StalledStatusHandler stalledHealth = new(HttpStatusCode.ServiceUnavailable, HttpStatusCode.OK);
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromMilliseconds(150),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            stalledHealth,
            _ => null);
        Assert.Contains(checks, item => item.Status == "FAIL" && item.Detail.Contains("HTTP 503", StringComparison.Ordinal));
        Assert.DoesNotContain(checks, item => item.Detail.Contains("Unreachable:", StringComparison.Ordinal));

        checks.Clear();
        using StalledStatusHandler stalledStatus = new(HttpStatusCode.OK, HttpStatusCode.Unauthorized);
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromMilliseconds(150),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            stalledStatus,
            _ => null);
        Assert.Contains(checks, item => item.Status == "PASS" && item.Detail.Contains("reachable", StringComparison.Ordinal));
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("HTTP 401", StringComparison.Ordinal));
        Assert.DoesNotContain(checks, item => item.Detail.Contains("Unreachable:", StringComparison.Ordinal));

        checks.Clear();
        using BomStatusHandler bomHandler = new();
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            bomHandler,
            _ => null);
        Assert.Contains(checks, item => item.Status == "PASS" && item.Detail.Contains("sha256:bom-ok", StringComparison.Ordinal));
    }

    [Fact]
    public void Doctor_CheckWefCaBundle_WarnsOnNonCaCertificate()
    {
        using TemporaryDirectory temp = new();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=leaf-not-ca", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using X509Certificate2 leaf = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(90));
        string path = Path.Combine(temp.Path, "leaf.pem");
        File.WriteAllText(path, leaf.ExportCertificatePem());

        List<(string Status, string Area, string Detail)> checks = [];
        DoctorCommand.CheckWefCaBundle(
            path, now,
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)));
        Assert.Contains(checks, item => item.Status == "WARN" && item.Area == "wef" && item.Detail.Contains("non-CA", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TapAndTop_ErrorCodeAsync_StripsBomRejectsControlCharsAndHandlesBrokenStream()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] bomJson = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("""{"error":"tap-disabled"}""")];
        using HttpResponseMessage bomResponse = new(HttpStatusCode.NotFound) { Content = new ByteArrayContent(bomJson) };
        Assert.Equal("tap-disabled", await TapAndTopCommands.ErrorCodeAsync(bomResponse, cancellationToken: ct));

        using HttpResponseMessage ctrlResponse = new(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":"bad\r\ncode"}""", Encoding.UTF8, "application/json")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(ctrlResponse, cancellationToken: ct));

        using HttpResponseMessage brokenResponse = new(HttpStatusCode.BadGateway)
        {
            Content = new StreamContent(new ThrowingStream())
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(brokenResponse, cancellationToken: ct));
    }

    [Fact]
    public async Task ArchiveReplay_PreservesHttpStatusWhenErrorDrainThrowsIOException()
    {
        CancellationToken cancellation = TestContext.Current.CancellationToken;
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        Bower.Persistence.SqliteEventStore store = await QueueArchiveTests.CreateStoreAsync(directory, clock, cancellation);
        await store.EnqueueAsync(
            new Bower.Abstractions.QueuedEvent(
                "evt-1",
                "fp-1",
                """{"schemaVersion":"1.0.0","eventId":"evt-1","timeGenerated":"2026-05-01T10:00:00+00:00","eventType":"authentication_failure"}""",
                clock.GetUtcNow()),
            cancellation);
        string archiveDir = Path.Combine(directory.Path, "archive");
        await new Bower.Persistence.QueueArchive(archiveDir, "edge-a", clock).ArchiveAsync(store, cancellation);

        using BrokenBodyStatusHandler brokenUnauthorized = new(HttpStatusCode.Unauthorized);
        using StringWriter output = new();
        using StringWriter error = new();
        int exit = await ArchiveCommands.ReplayAsync(
            ["--archive", archiveDir, "--collector-url", "http://127.0.0.1:4329"],
            brokenUnauthorized,
            output,
            error);

        Assert.Equal(2, exit);
        Assert.Contains("\"401\": 1", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("\"unreachable\"", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliHardening_TopViewFractionalLatencyAndOverflow_JUnitSurrogates_TokenBounds_AndArchiveRangeValidation()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. TopView handles fractional EWMA latency and huge counter deltas without throwing or overflowing.
        using (System.Text.Json.JsonDocument statusDoc = System.Text.Json.JsonDocument.Parse("""
            {
              "status": "healthy",
              "intake": { "attemptedRequests": 10000000000000000 },
              "pipeline": { "eventsIn": 0, "rows": [] },
              "activity": [],
              "queue": { "queued": 0, "retrying": 0, "uploading": 0, "deadLettered": 0, "undeliveredBytes": 0 },
              "delivery": { "outputId": "azure", "limit": 4, "minimumLimit": 1, "maximumLimit": 8, "inFlight": 0, "latencyEwmaMilliseconds": 12.6, "throttles": 0, "serverErrors": 0, "timeouts": 0 }
            }
            """))
        {
            string rendered = TopView.Render("http://127.0.0.1:4319", null, statusDoc.RootElement, -50, TestEvents.Now);
            Assert.Contains("latency 13 ms", rendered, StringComparison.Ordinal);
        }

        Assert.Equal("100000000000000000.0", TopView.RateText(10_000_000_000_000_000, 0, hasPrevious: true, elapsedMilliseconds: 100));

        // 2. JUnit report replaces unpaired UTF-16 surrogates with U+FFFD while keeping valid surrogate pairs so XML parses cleanly.
        PackManifest manifest = new(
            "bower.security/v1",
            PackManifest.CurrentKind,
            "test-pack",
            "1.0.0",
            "Test",
            null,
            "owner",
            TestEvents.Now,
            [],
            [],
            "sha256:abc");
        string junit = PackTestReport.JUnit(
            manifest,
            parser: null,
            [new PackSampleResult("bad\uD800sample-\U0001F6E1", false, "accept", "reject", ["lone\uDC00surrogate"])]);
        System.Xml.Linq.XDocument parsedJunit = System.Xml.Linq.XDocument.Parse(junit);
        Assert.NotNull(parsedJunit.Root);
        Assert.Contains("\uFFFD", junit, StringComparison.Ordinal);
        Assert.Contains("\U0001F6E1", junit, StringComparison.Ordinal);

        // 3. CLI token readers reject non-ASCII and >4096-byte tokens cleanly without echoing secrets.
        Assert.Throws<ArgumentException>(() => CliOptions.ReadIngestToken(name => name == "BOWER_INGEST_TOKEN" ? "tok\u00e9n" : null));
        Assert.Throws<ArgumentException>(() => CliOptions.ReadIngestToken(name => name == "BOWER_INGEST_TOKEN" ? new string('a', 4097) : null));

        List<(string Status, string Area, string Detail)> checks = [];
        using StubStatusHandler okHandler = new("""{"policy":{"hash":"sha256:abc"},"queue":{"deadLettered":0}}""");
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            okHandler,
            name => name == "BOWER_INGEST_TOKEN" ? "tok\u00e9n" : null);
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("non-ASCII", StringComparison.Ordinal));

        // 4. TapAndTop ErrorCodeAsync rejects duplicate JSON keys.
        using HttpResponseMessage dupError = new(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":"first","error":"second"}""", Encoding.UTF8, "application/json")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(dupError, cancellationToken: ct));

        // 5. Archive replay rejects inverted --from/--to window cleanly.
        using TemporaryDirectory directory = new();
        FakeClock clock = new(TestEvents.Now);
        Bower.Persistence.SqliteEventStore store = await QueueArchiveTests.CreateStoreAsync(directory, clock, ct);
        await store.EnqueueAsync(
            new Bower.Abstractions.QueuedEvent(
                "evt-range",
                "fp-range",
                """{"schemaVersion":"1.0.0","eventId":"evt-range","timeGenerated":"2026-05-01T10:00:00+00:00","eventType":"authentication_failure"}""",
                clock.GetUtcNow()),
            ct);
        string archiveDir = Path.Combine(directory.Path, "archive");
        await new Bower.Persistence.QueueArchive(archiveDir, "edge-a", clock).ArchiveAsync(store, ct);
        await Assert.ThrowsAsync<ArgumentException>(() => ArchiveCommands.ReplayAsync(
            ["--archive", archiveDir, "--collector-url", "http://127.0.0.1:4329", "--from", "2026-05-02T00:00:00Z", "--to", "2026-05-01T00:00:00Z"],
            okHandler,
            new StringWriter(),
            new StringWriter()));

        // 6. InitCommands rejects zero-GUID --azure-client-id.
        ArgumentException clientIdEx = Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(
            [
                "--out-dir", Path.Combine(directory.Path, "init"),
                "--pack-source", Path.Combine(AppContext.BaseDirectory, "packs", "linux-syslog-security"),
                "--azure-client-id", "00000000-0000-0000-0000-000000000000"
            ]));
        Assert.Contains("non-zero GUID", clientIdEx.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CliOptions_ReadBoundedText_AndStrictUtf8_RejectInvalidUtf8BytesWithoutLeakingContent()
    {
        using TemporaryDirectory temp = new();
        byte[] invalidBytes = [0xFF, 0xFE, (byte)'s', (byte)'e', (byte)'c', (byte)'r', (byte)'e', (byte)'t'];
        string invalidPath = Path.Combine(temp.Path, "invalid.txt");
        File.WriteAllBytes(invalidPath, invalidBytes);

        InvalidDataException readEx = Assert.Throws<InvalidDataException>(
            () => CliOptions.ReadBoundedText(invalidPath, 64, "Config file", clearBuffer: true));
        Assert.Contains("invalid UTF-8", readEx.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", readEx.Message, StringComparison.Ordinal);

        string bomInvalidPath = Path.Combine(temp.Path, "bom-invalid.txt");
        File.WriteAllBytes(bomInvalidPath, [0xEF, 0xBB, 0xBF, 0xC3, 0x28]);
        Assert.Throws<InvalidDataException>(() => CliOptions.ReadBoundedText(bomInvalidPath, 64, "Config file"));

        byte[] validWithBom = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("valid-text")];
        Assert.Equal("valid-text", CliOptions.DecodeStrictUtf8WithoutBom(validWithBom, "Payload"));
        Assert.True(CliOptions.TryDecodeStrictUtf8WithoutBom(validWithBom, out string decoded));
        Assert.Equal("valid-text", decoded);
        Assert.False(CliOptions.TryDecodeStrictUtf8WithoutBom(invalidBytes, out _));
        Assert.Throws<InvalidDataException>(() => CliOptions.DecodeStrictUtf8WithoutBom(invalidBytes, "Payload"));

        InvalidDataException tokenEx = Assert.Throws<InvalidDataException>(
            () => CliOptions.ReadIngestToken(name => name == "BOWER_INGEST_TOKEN_FILE" ? invalidPath : null));
        Assert.Contains("invalid UTF-8", tokenEx.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", tokenEx.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CliOptions_GetAndAll_RejectBareTrailingOptionsAndFailClosedInSecurityCommands()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        ArgumentException getEx = Assert.Throws<ArgumentException>(() => CliOptions.Get(["--expect-head"], "--expect-head"));
        Assert.Contains("requires a value", getEx.Message, StringComparison.Ordinal);

        ArgumentException allEx = Assert.Throws<ArgumentException>(() => CliOptions.All(["--trusted-key", "a.pem", "--trusted-key"], "--trusted-key"));
        Assert.Contains("requires a value", allEx.Message, StringComparison.Ordinal);

        IReadOnlyList<string> consumed = CliOptions.All(["--event", "--event", "evt-1"], "--event");
        Assert.Equal(["--event"], consumed);

        using TemporaryDirectory temp = new();
        FakeClock clock = new(TestEvents.Now);
        Bower.Persistence.SqliteEventStore store = await QueueArchiveTests.CreateStoreAsync(temp, clock, ct);
        string dbPath = Path.Combine(temp.Path, "queue.db");
        string archiveDir = Path.Combine(temp.Path, "archive");
        await new Bower.Persistence.QueueArchive(archiveDir, "edge-a", clock).ArchiveAsync(store, ct);

        // Bare security verification flags must throw ArgumentException instead of skipping verification.
        await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.VerifyAsync(["--database", dbPath, "--expect-head"]));
        await Assert.ThrowsAsync<ArgumentException>(() => ArchiveCommands.VerifyAsync(["--archive", archiveDir, "--anchor"]));
        await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.ReplayAsync(["--database", dbPath, "--code", "   "]));
        await Assert.ThrowsAsync<ArgumentException>(() => QueueCommands.ReplayAsync(["--database", dbPath, "--event", " "]));

        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string pubPath = Path.Combine(temp.Path, "pub.pem");
        File.WriteAllText(pubPath, publicPem);
        string bundlePath = Path.Combine(temp.Path, "b1.bowerbundle");
        Bower.Evidence.AirGappedBundle.Create(
            bundlePath,
            new Bower.Evidence.AirGappedBundleManifest(
                Bower.Evidence.AirGappedBundleManifest.CurrentKind, "b1", "site-1", "host-1", "test",
                "1.0.0", "sha256:p", "default", 1, Bower.Evidence.AirGappedBundleManifest.GenesisBundleHash,
                1, 1, "sha256:h", 1, 0, 0, string.Empty, false, TestEvents.Now.ToString("O")),
            ["""{"eventId":"e1"}"""],
            privatePem);

        Assert.Throws<ArgumentException>(() => BundleCommands.Verify(["--bundle", bundlePath, "--trusted-key", pubPath, "--expect-previous-hash"]));
        Assert.Throws<ArgumentException>(() => BundleCommands.Verify(["--bundle", bundlePath, "--trusted-key", pubPath, "--expect-previous-hash", "   "]));
    }

    [Fact]
    public async Task BundleCommands_ImportAsync_EnforcesManagementToken16KiBBoundStrictUtf8AndPrintableAscii()
    {
        using TemporaryDirectory temp = new();
        (string privatePem, string publicPem, _) = DetachedSigner.GenerateKeyPair();
        string pubPath = Path.Combine(temp.Path, "pub.pem");
        File.WriteAllText(pubPath, publicPem);
        string bundlePath = Path.Combine(temp.Path, "site.bowerbundle");
        Bower.Evidence.AirGappedBundle.Create(
            bundlePath,
            new Bower.Evidence.AirGappedBundleManifest(
                Bower.Evidence.AirGappedBundleManifest.CurrentKind, "b-mgmt", "site-1", "host-1", "test",
                "1.0.0", "sha256:p", "default", 1, Bower.Evidence.AirGappedBundleManifest.GenesisBundleHash,
                1, 1, "sha256:h", 1, 0, 0, string.Empty, false, TestEvents.Now.ToString("O")),
            ["""{"eventId":"e1"}"""],
            privatePem);

        // Entra JWT up to 16 KiB (e.g. 8192 bytes) is accepted for BOWER_MANAGEMENT_TOKEN.
        string longJwt = new('A', 8192);
        string? observedAuth = null;
        using CallbackHandler captureHandler = new(req =>
        {
            observedAuth = req.Headers.Authorization?.ToString();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        });

        using StringWriter okOut = new();
        using StringWriter okErr = new();
        int exit = await BundleCommands.ImportAsync(
            ["--bundle", bundlePath, "--trusted-key", pubPath, "--management-url", "https://mgmt.example"],
            captureHandler,
            okOut,
            okErr,
            name => name == "BOWER_MANAGEMENT_TOKEN" ? longJwt : null);
        Assert.Equal(0, exit);
        Assert.Equal($"Bearer {longJwt}", observedAuth);

        // Management token exceeding 16 KiB fails closed without echoing the token.
        string tooLongJwt = "secret-prefix-" + new string('B', CliOptions.MaximumManagementTokenBytes);
        ArgumentException sizeEx = await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ImportAsync(
            ["--bundle", bundlePath, "--trusted-key", pubPath, "--management-url", "https://mgmt.example"],
            captureHandler,
            new StringWriter(),
            new StringWriter(),
            name => name == "BOWER_MANAGEMENT_TOKEN" ? tooLongJwt : null));
        Assert.DoesNotContain("secret-prefix", sizeEx.Message, StringComparison.Ordinal);

        // DEL (0x7F) is rejected by printable-ASCII validation without echoing the token.
        ArgumentException delEx = await Assert.ThrowsAsync<ArgumentException>(() => BundleCommands.ImportAsync(
            ["--bundle", bundlePath, "--trusted-key", pubPath, "--management-url", "https://mgmt.example"],
            captureHandler,
            new StringWriter(),
            new StringWriter(),
            name => name == "BOWER_MANAGEMENT_TOKEN" ? "secret-del\x7Ftail" : null));
        Assert.DoesNotContain("secret-del", delEx.Message, StringComparison.Ordinal);

        // Invalid UTF-8 in BOWER_MANAGEMENT_TOKEN_FILE fails closed with InvalidDataException.
        string badTokenFile = Path.Combine(temp.Path, "bad-mgmt.token");
        File.WriteAllBytes(badTokenFile, [0xFF, 0xFE, (byte)'k', (byte)'e', (byte)'y']);
        await Assert.ThrowsAsync<InvalidDataException>(() => BundleCommands.ImportAsync(
            ["--bundle", bundlePath, "--trusted-key", pubPath, "--management-url", "https://mgmt.example"],
            captureHandler,
            new StringWriter(),
            new StringWriter(),
            name => name == "BOWER_MANAGEMENT_TOKEN_FILE" ? badTokenFile : null));
    }

    [Fact]
    public async Task PolicyCommands_RejectsInvalidUtf8EventFilesAndSafelyParsesMalformedDetections()
    {
        using TemporaryDirectory temp = new();
        string badEvent = Path.Combine(temp.Path, "invalid-utf8.json");
        File.WriteAllBytes(badEvent, [0x7B, 0xC3, 0x28, 0x7D]);
        string policyDir = Path.Combine(AppContext.BaseDirectory, "policies", "default");

        int testExit = await PolicyCommands.TestAsync(["--policy-directory", policyDir, badEvent]);
        Assert.Equal(1, testExit);

        int diffExit = await PolicyCommands.DiffAsync(["--baseline", policyDir, "--candidate", policyDir, badEvent]);
        Assert.Equal(1, diffExit);

        // Malformed producer-supplied attributes.bowerDetections never crash ParseDetections.
        PolicyBundleDetection[] mixed = PolicyCommands.ParseDetections(
            """{"attributes":{"bowerDetections":[123,{"ruleId":42,"ruleVersion":true,"ruleHash":null},{"ruleId":"r1","ruleVersion":"1.0","ruleHash":"abc"}]}}""");
        Assert.Equal(2, mixed.Length);
        Assert.Equal(new PolicyBundleDetection(string.Empty, string.Empty, string.Empty), mixed[0]);
        Assert.Equal(new PolicyBundleDetection("r1", "1.0", "abc"), mixed[1]);

        // Duplicate keys and unpaired UTF-16 surrogates fail closed to empty detections; leading BOM parses cleanly.
        Assert.Empty(PolicyCommands.ParseDetections("""{"attributes":{"bowerDetections":[]},"attributes":{"bowerDetections":[]}}"""));
        Assert.Empty(PolicyCommands.ParseDetections("{\"attributes\":{\"bowerDetections\":[{\"ruleId\":\"\uD800\"}]}}"));
        PolicyBundleDetection[] withBom = PolicyCommands.ParseDetections(
            "\uFEFF{\"attributes\":{\"bowerDetections\":[{\"ruleId\":\"bom-rule\",\"ruleVersion\":\"1.0\",\"ruleHash\":\"h1\"}]}}");
        Assert.Equal([new PolicyBundleDetection("bom-rule", "1.0", "h1")], withBom);
    }

    [Fact]
    public async Task Doctor_CheckCollectorAsync_HandlesInvalidUtf8AndSanitisesControlCharsAndOverflowingWefCounters()
    {
        using TemporaryDirectory temp = new();
        string badTokenFile = Path.Combine(temp.Path, "bad.token");
        File.WriteAllBytes(badTokenFile, [0xFF, 0xFE, (byte)'s', (byte)'e', (byte)'c', (byte)'r', (byte)'e', (byte)'t']);

        List<(string Status, string Area, string Detail)> checks = [];
        using CallbackHandler invalidUtf8Handler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent([0xFF, 0xFE, 0x80])
        });
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            invalidUtf8Handler,
            name => name == "BOWER_INGEST_TOKEN_FILE" ? badTokenFile : null);
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("/health returned invalid UTF-8", StringComparison.Ordinal));
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("invalid UTF-8", StringComparison.Ordinal) && item.Detail.Contains("BOWER_INGEST_TOKEN_FILE", StringComparison.Ordinal));
        Assert.Contains(checks, item => item.Status == "WARN" && item.Detail.Contains("/v1/status returned invalid UTF-8", StringComparison.Ordinal));
        Assert.DoesNotContain(checks, item => item.Detail.Contains("secret", StringComparison.Ordinal));

        // Control characters in remote strings are sanitised, and huge WEF counters saturate without overflowing.
        checks.Clear();
        using CallbackHandler hostileTextHandler = new(req =>
        {
            string body = req.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal)
                ? "{\"status\":\"degraded\\u001b[31m\\r\\ninjected\"}"
                : """{"storage":{"state":"warn\u001b[2J\nline"},"policy":{"hash":"sha256:abc\r\n"},"wefEndpoint":[{"eventsAccepted":9223372036854775800,"eventsMalformed":0,"eventsOversized":0,"backpressure":0},{"eventsAccepted":100,"eventsMalformed":0,"eventsOversized":0,"backpressure":0}]}""";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        });
        await DoctorCommand.CheckCollectorAsync(
            "http://127.0.0.1:4319",
            TimeSpan.FromSeconds(5),
            (a, d) => checks.Add(("PASS", a, d)),
            (a, d) => checks.Add(("WARN", a, d)),
            (a, d) => checks.Add(("FAIL", a, d)),
            hostileTextHandler,
            _ => null);
        Assert.All(checks, item =>
        {
            Assert.DoesNotContain('\u001b', item.Detail);
            Assert.DoesNotContain('\r', item.Detail);
            Assert.DoesNotContain('\n', item.Detail);
        });
        Assert.Contains(checks, item => item.Status == "PASS" && item.Area == "wef" && item.Detail.Contains("9223372036854775807 event(s) accepted", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CanaryEmit_DcrDiff_TapTop_AndInit_HardeningChecks()
    {
        // 1. Canary emit returns exit 2 on oversized 200 response, throws on invalid UTF-8 200, and preserves exit 2 on invalid UTF-8 502.
        using (CallbackHandler bigOk = new(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[300 * 1024]) }))
        {
            using StringWriter sw = new();
            int exit = await CanaryCommands.EmitAsync(["--endpoint", "http://127.0.0.1:4319"], bigOk, sw, _ => null);
            Assert.Equal(2, exit);
            Assert.Contains("response-too-large", sw.ToString(), StringComparison.Ordinal);
        }

        using (CallbackHandler badUtf8Ok = new(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([0xFF, 0xFE]) }))
        {
            await Assert.ThrowsAsync<InvalidDataException>(() => CanaryCommands.EmitAsync(["--endpoint", "http://127.0.0.1:4319"], badUtf8Ok, new StringWriter(), _ => null));
        }

        using (CallbackHandler badUtf8Err = new(_ => new HttpResponseMessage(HttpStatusCode.BadGateway) { Content = new ByteArrayContent([0xFF, 0xFE]) }))
        {
            using StringWriter sw = new();
            int exit = await CanaryCommands.EmitAsync(["--endpoint", "http://127.0.0.1:4319"], badUtf8Err, sw, _ => null);
            Assert.Equal(2, exit);
            Assert.Contains("http-502", sw.ToString(), StringComparison.Ordinal);
        }

        // 2. DcrCommands.DiffAsync fails when --workspace-resource-id is given and the table is missing instead of printing OK no drift.
        using TemporaryDirectory temp = new();
        string ruleFile = Path.Combine(temp.Path, "dcr.json");
        Assert.Equal(0, DcrCommands.Generate(["--out", ruleFile]));
        InvalidOperationException missingTableEx = await Assert.ThrowsAsync<InvalidOperationException>(() => DcrCommands.DiffAsync(
            ["--rule", ruleFile, "--workspace-resource-id", "/subscriptions/s/resourceGroups/g/providers/Microsoft.OperationalInsights/workspaces/w"],
            new NullArmReader(),
            new StringWriter()));
        Assert.Contains("BowerSecurity_CL not found", missingTableEx.Message, StringComparison.Ordinal);

        // 3. TapAndTopCommands validates tap query parameters locally and hardens status JSON parsing.
        Assert.Throws<ArgumentException>(() => TapAndTopCommands.BuildTapQuery(["--limit", "0"]));
        Assert.Throws<ArgumentException>(() => TapAndTopCommands.BuildTapQuery(["--limit", "abc"]));
        Assert.Throws<ArgumentException>(() => TapAndTopCommands.BuildTapQuery(["--duration", "-5"]));
        Assert.Throws<ArgumentException>(() => TapAndTopCommands.BuildTapQuery(["--sample", "0"]));
        Assert.Throws<ArgumentException>(() => TapAndTopCommands.BuildTapQuery(["--source", "app\r\ninjected"]));
        Assert.Throws<ArgumentException>(() => TapAndTopCommands.BuildTapQuery(["--limit"]));
        Assert.Equal("stage=decided&source=app1&limit=10&durationSeconds=30&sample=2",
            TapAndTopCommands.BuildTapQuery(["--stage", "decided", "--source", "app1", "--limit", "10", "--duration", "30", "--sample", "2"]));

        using (System.Text.Json.JsonDocument bomDoc = TapAndTopCommands.ParseStatusJson([0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("""{"status":"healthy"}""")]))
        {
            Assert.Equal("healthy", bomDoc.RootElement.GetProperty("status").GetString());
        }

        Assert.Throws<InvalidDataException>(() => TapAndTopCommands.ParseStatusJson(Encoding.UTF8.GetBytes("""{"a":1,"a":2}""")));
        Assert.Throws<InvalidDataException>(() => TapAndTopCommands.ParseStatusJson(Encoding.UTF8.GetBytes("""[]""")));
        Assert.Throws<InvalidDataException>(() => TapAndTopCommands.ParseStatusJson(Encoding.UTF8.GetBytes("""{"a":"\uD800"}""")));

        // 4. TopView handles 2^63 float latency, long.MaxValue elapsed time, and overflowing row sums without throwing or wrapping negative.
        using (System.Text.Json.JsonDocument hugeDoc = System.Text.Json.JsonDocument.Parse("""
            {
              "status": "healthy",
              "intake": { "attemptedRequests": 1 },
              "pipeline": {
                "eventsIn": 9223372036854775807,
                "rows": [
                  { "stage": "policy", "policyId": "p1", "action": "accept", "events": 9223372036854775800, "suppressed": 0, "queued": 9223372036854775800, "duplicates": 0 },
                  { "stage": "policy", "policyId": "p2", "action": "accept", "events": 100, "suppressed": 0, "queued": 100, "duplicates": 0 }
                ]
              },
              "activity": [],
              "queue": { "queued": 0, "retrying": 0, "uploading": 0, "deadLettered": 0, "undeliveredBytes": 0 },
              "delivery": { "outputId": "azure", "limit": 4, "minimumLimit": 1, "maximumLimit": 8, "inFlight": 0, "latencyEwmaMilliseconds": 9223372036854775808.0, "throttles": 0, "serverErrors": 0, "timeouts": 0 }
            }
            """))
        {
            string rendered = TopView.Render("http://127.0.0.1:4319", hugeDoc.RootElement, hugeDoc.RootElement, long.MaxValue, TestEvents.Now);
            Assert.Contains("latency -", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain("-9223372036854775808", rendered, StringComparison.Ordinal);
            Assert.DoesNotContain("interval -", rendered, StringComparison.Ordinal);
        }

        // 5. InitCommands rejects a public key passed to --signing-key before creating output directories.
        (_, string pubPem, _) = DetachedSigner.GenerateKeyPair();
        string pubOnlyPath = Path.Combine(temp.Path, "only-pub.pem");
        File.WriteAllText(pubOnlyPath, pubPem);
        string initOutDir = Path.Combine(temp.Path, "init-should-not-exist");
        ArgumentException keyEx = Assert.Throws<ArgumentException>(() => InitCommands.LinuxSyslog(
            [
                "--out-dir", initOutDir,
                "--pack-source", Path.Combine(AppContext.BaseDirectory, "packs", "linux-syslog-security"),
                "--signing-key", pubOnlyPath
            ]));
        Assert.Contains("private key", keyEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(Directory.Exists(initOutDir));
    }

    private sealed class StalledStatusHandler(HttpStatusCode healthStatus, HttpStatusCode statusCode) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal))
            {
                return Task.FromResult(healthStatus == HttpStatusCode.OK
                    ? new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent([0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("""{"status":"healthy"}""")])
                    }
                    : new HttpResponseMessage(healthStatus)
                    {
                        Content = new StreamContent(new HangingReadStream())
                    });
            }

            return Task.FromResult(new HttpResponseMessage(statusCode)
            {
                Content = new StreamContent(new HangingReadStream())
            });
        }
    }

    private sealed class BomStatusHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string json = request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal)
                ? """{"status":"healthy"}"""
                : """{"policy":{"hash":"sha256:bom-ok"},"queue":{"deadLettered":0}}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent([0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(json)])
            });
        }
    }

    private sealed class BrokenBodyStatusHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StreamContent(new ThrowingStream())
            });
    }

    private sealed class HangingReadStream : Stream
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

    private sealed class ThrowingStream : Stream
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

    private sealed class OversizedStatusHandler : HttpMessageHandler
    {
        public long BytesServed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"status":"healthy"}""", Encoding.UTF8, "application/json")
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new CountingInfiniteStream(n => BytesServed += n))
            });
        }

        private sealed class CountingInfiniteStream(Action<int> onRead) : Stream
        {
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count)
            {
                Array.Fill(buffer, (byte)'x', offset, count);
                onRead(count);
                return count;
            }
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                buffer.Span.Fill((byte)'x');
                onRead(buffer.Length);
                return ValueTask.FromResult(buffer.Length);
            }
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }

    private static string CreateSelfSignedCaPem(DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CertificateRequest request = new("CN=Bower Doctor Test CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 cert = request.CreateSelfSigned(notBefore, notAfter);
        return cert.ExportCertificatePem();
    }

    private sealed class DuplicateKeyCollectorHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal)
                ? """{"status":"healthy","status":"degraded"}"""
                : """{"intakePaused":false,"intakePaused":true}""";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class BrokenBodyCollectorHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StreamContent(new BrokenStream())
            });

        private sealed class BrokenStream : Stream
        {
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override int Read(byte[] buffer, int offset, int count) => throw new IOException("reset");
            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
                ValueTask.FromException<int>(new IOException("reset"));
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }

    private sealed class StubStatusHandler(string statusJson) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.RequestUri!.AbsolutePath.EndsWith("/health", StringComparison.Ordinal)
                ? """{"status":"healthy"}"""
                : statusJson;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class CallbackHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    [Fact]
    public async Task QueueCommands_VerifyAsync_RejectsForkedLedgerBeyondWitnessedHeadAndAcceptsTrueDescendant()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using TemporaryDirectory temp = new();
        FakeClock clock = new(TestEvents.Now);
        string dbA = Path.Combine(temp.Path, "queue-a.db");
        string dbB = Path.Combine(temp.Path, "queue-b.db");

        Bower.Persistence.SqliteEventStore storeA = new(dbA, 10 * 1024 * 1024, clock);
        await storeA.InitializeAsync(ct);
        await storeA.EnqueueAsync(new("evt-a1", "fp-a1", "{\"eventId\":\"evt-a1\"}", clock.GetUtcNow()), ct);
        Bower.Abstractions.LedgerHead witnessed = await storeA.GetLedgerHeadAsync(ct);
        await storeA.EnqueueAsync(new("evt-a2", "fp-a2", "{\"eventId\":\"evt-a2\"}", clock.GetUtcNow().AddSeconds(1)), ct);

        // True descendant passes when HeadSequence > witnessed.Sequence and hash at witnessed.Sequence matches.
        using StringWriter okOut = new();
        int okExit = await QueueCommands.VerifyAsync(
            ["--database", dbA, "--expect-head", $"{witnessed.Sequence}:{witnessed.Hash}"],
            okOut);
        Assert.Equal(0, okExit);
        Assert.Contains("Ledger intact.", okOut.ToString(), StringComparison.Ordinal);

        // Independent forged queue with MORE events (HeadSequence > witnessed.Sequence) must fail verification.
        Bower.Persistence.SqliteEventStore storeB = new(dbB, 10 * 1024 * 1024, clock);
        await storeB.InitializeAsync(ct);
        await storeB.EnqueueAsync(new("evt-b1", "fp-b1", "{\"eventId\":\"evt-b1\"}", clock.GetUtcNow()), ct);
        await storeB.EnqueueAsync(new("evt-b2", "fp-b2", "{\"eventId\":\"evt-b2\"}", clock.GetUtcNow().AddSeconds(1)), ct);
        await storeB.EnqueueAsync(new("evt-b3", "fp-b3", "{\"eventId\":\"evt-b3\"}", clock.GetUtcNow().AddSeconds(2)), ct);

        using StringWriter forkedOut = new();
        int forkedExit = await QueueCommands.VerifyAsync(
            ["--database", dbB, "--expect-head", $"{witnessed.Sequence}:{witnessed.Hash}"],
            forkedOut);
        Assert.Equal(1, forkedExit);
        Assert.Contains("head-regression", forkedOut.ToString(), StringComparison.Ordinal);

        // PackCommands.DiffFiles ignores option values even when they end in .bowerpack.
        Assert.Equal(
            ["old.bowerpack", "new.bowerpack"],
            PackCommands.DiffFiles(["--trusted-key", "decoy.bowerpack", "old.bowerpack", "new.bowerpack"]));
    }

    private sealed class NullArmReader : Bower.Evidence.IArmReader
    {
        public Task<System.Text.Json.Nodes.JsonObject?> GetAsync(
            string resourceId,
            string apiVersion,
            CancellationToken cancellationToken) =>
            Task.FromResult<System.Text.Json.Nodes.JsonObject?>(null);
    }
}
