using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Bower.Abstractions;

namespace Bower.Collector;

/// <summary>
/// Bearer authentication for event producers. Supports one shared token
/// (<c>BOWER_INGEST_TOKEN</c>, producer id "default") and/or a tokens file with one
/// revocable credential per producer. The file holds SHA-256 hashes, never tokens:
/// <code>sidecar-01 sha256:&lt;hex&gt;</code>
/// Removing a line revokes that producer within seconds, without a restart.
/// Comparisons are constant-time over every entry, and tokens are never logged.
/// </summary>
public sealed class IngestAuthentication
{
    public const int MaximumTokensFileBytes = 256 * 1024;
    public const int MaximumTokenEntries = 4096;
    public const int MaximumPresentedTokenLength = 4096;

    private static readonly TimeSpan ReloadInterval = TimeSpan.FromSeconds(2);
    private readonly (string Producer, byte[] Digest)? sharedToken;
    private readonly string? tokensFile;
    private readonly TimeProvider clock;
    private readonly Lock gate = new();
    private IReadOnlyList<(string Producer, byte[] Digest)> fileTokens = [];
    private DateTimeOffset nextReload = DateTimeOffset.MinValue;
    private DateTime fileStamp = DateTime.MinValue;
    private long fileLength = -1;

    public IngestAuthentication(string? token, string? tokensFile = null, TimeProvider? clock = null)
    {
        sharedToken = string.IsNullOrEmpty(token) ? null : ("default", Digest(token));
        this.tokensFile = string.IsNullOrWhiteSpace(tokensFile) ? null : tokensFile;
        this.clock = clock ?? TimeProvider.System;
        if (this.tokensFile is not null)
        {
            // Fail fast on a malformed file at start-up.
            fileTokens = ReadTokensFile(this.tokensFile);
            FileInfo info = new(this.tokensFile);
            fileStamp = info.LastWriteTimeUtc;
            fileLength = info.Length;
        }
    }

    public bool Required => sharedToken is not null || tokensFile is not null;

    public bool IsAuthorized(HttpRequest request) => Authenticate(request) is not null;

    /// <summary>The authenticated producer id, or null. "anonymous" when auth is off.</summary>
    public string? Authenticate(HttpRequest request)
    {
        if (!Required)
        {
            return "anonymous";
        }

        if (request.Headers.Authorization.Count != 1)
        {
            return null;
        }

        string? header = request.Headers.Authorization[0];
        const string prefix = "Bearer ";
        if (header is null || !header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string presentedToken = header[prefix.Length..].Trim();
        if (presentedToken.Length is 0 or > MaximumPresentedTokenLength
            || presentedToken.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return null;
        }

        byte[] presented = Digest(presentedToken);
        string? match = null;
        foreach ((string producer, byte[] digest) in Candidates())
        {
            // Check every entry so timing does not reveal which producer matched.
            if (CryptographicOperations.FixedTimeEquals(presented, digest))
            {
                match ??= producer;
            }
        }

        return match;
    }

    /// <summary>Formats a tokens-file line for a producer and a freshly generated token.</summary>
    public static string TokensFileLine(string producer, string token) =>
        $"{producer} sha256:{Convert.ToHexStringLower(Digest(token))}";

    private IEnumerable<(string Producer, byte[] Digest)> Candidates()
    {
        if (sharedToken is { } shared)
        {
            yield return shared;
        }

        foreach ((string Producer, byte[] Digest) entry in FileTokens())
        {
            yield return entry;
        }
    }

    private IReadOnlyList<(string Producer, byte[] Digest)> FileTokens()
    {
        if (tokensFile is null)
        {
            return [];
        }

        lock (gate)
        {
            DateTimeOffset now = clock.GetUtcNow();
            if (now < nextReload)
            {
                return fileTokens;
            }

            nextReload = now + ReloadInterval;
            try
            {
                FileInfo info = new(tokensFile);
                if (!info.Exists)
                {
                    fileTokens = [];
                    fileStamp = DateTime.MinValue;
                    fileLength = -1;
                    return fileTokens;
                }

                DateTime stamp = info.LastWriteTimeUtc;
                long length = info.Length;
                if (stamp != fileStamp || length != fileLength)
                {
                    fileTokens = ReadTokensFile(tokensFile);
                    fileStamp = stamp;
                    fileLength = length;
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or FormatException)
            {
                // A missing or unreadable file revokes every file-based credential.
                fileTokens = [];
                fileStamp = DateTime.MinValue;
                fileLength = -1;
            }

            return fileTokens;
        }
    }

    private static IReadOnlyList<(string Producer, byte[] Digest)> ReadTokensFile(string path)
    {
        string text;
        try
        {
            text = CollectorSettings.ReadBoundedFileStrictUtf8(path, MaximumTokensFileBytes)
                ?? throw new FormatException(
                    string.Create(CultureInfo.InvariantCulture, $"Ingest tokens file exceeds the {MaximumTokensFileBytes}-byte limit."));
        }
        catch (DecoderFallbackException exception)
        {
            throw new FormatException("Ingest tokens file must be valid UTF-8.", exception);
        }

        return Parse(text.Split('\n'));
    }

    internal static IReadOnlyList<(string Producer, byte[] Digest)> Parse(IEnumerable<string> lines)
    {
        List<(string, byte[])> tokens = [];
        int number = 0;
        foreach (string raw in lines)
        {
            number++;
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            if (tokens.Count >= MaximumTokenEntries)
            {
                throw new FormatException(
                    string.Create(CultureInfo.InvariantCulture, $"Ingest tokens file exceeds {MaximumTokenEntries} entries."));
            }

            string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2
                || parts[0].Length is < 1 or > 64
                || parts[0].Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
                || !parts[1].StartsWith("sha256:", StringComparison.Ordinal)
                || parts[1].Length != 7 + 64)
            {
                throw new FormatException(
                    string.Create(CultureInfo.InvariantCulture, $"Ingest tokens file line {number} must be '<producer-id> sha256:<64 hex>'."));
            }

            tokens.Add((parts[0], Convert.FromHexString(parts[1][7..])));
        }

        return tokens;
    }

    private static byte[] Digest(string token)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(token);
        try
        {
            return SHA256.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

internal sealed class IngestAuthenticationFilter(IngestAuthentication authentication) : IEndpointFilter
{
    public const string ProducerItem = "bower.producer";

    public ValueTask<object?> InvokeAsync(
        EndpointFilterInvocationContext context,
        EndpointFilterDelegate next)
    {
        string? producer = authentication.Authenticate(context.HttpContext.Request);
        if (producer is not null)
        {
            context.HttpContext.Items[ProducerItem] = producer;
            return next(context);
        }

        context.HttpContext.Response.Headers.WWWAuthenticate = "Bearer";
        return ValueTask.FromResult<object?>(Results.Json(
            new ErrorResponse("A valid collector ingest token is required."),
            CollectorJsonContext.Default.ErrorResponse,
            statusCode: StatusCodes.Status401Unauthorized));
    }
}
