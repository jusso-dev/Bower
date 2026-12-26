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
        using HttpResponseMessage validError = new(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("""{"error":"not-allowed"}""", Encoding.UTF8, "application/json")
        };
        Assert.Equal("not-allowed", await TapAndTopCommands.ErrorCodeAsync(validError));

        using HttpResponseMessage numericError = new(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":12345}""", Encoding.UTF8, "application/json")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(numericError));

        using HttpResponseMessage malformed = new(HttpStatusCode.BadGateway)
        {
            Content = new StringContent("<html>bad gateway</html>", Encoding.UTF8, "text/html")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(malformed));

        using HttpResponseMessage huge = new(HttpStatusCode.InternalServerError)
        {
            Content = new StringContent(new string('A', 80_000), Encoding.UTF8, "application/json")
        };
        Assert.Null(await TapAndTopCommands.ErrorCodeAsync(huge));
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
}
