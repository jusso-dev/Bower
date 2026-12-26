using System.Net;
using System.Text;
using Bower.Cli.Commands;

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
}
