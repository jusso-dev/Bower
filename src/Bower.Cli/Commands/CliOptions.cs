using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Bower.Abstractions;

namespace Bower.Cli.Commands;

internal static partial class CliOptions
{
    public const int MaximumPemKeyBytes = 64 * 1024;
    public const int MaximumPrivacyProfileBytes = 256 * 1024;
    public const int MaximumPipelineBytes = 512 * 1024;
    public const int MaximumJsonInputBytes = 1024 * 1024;
    public const int MaximumEvidenceBytes = 4 * 1024 * 1024;
    public const int MaximumTokenFileBytes = 4 * 1024;
    public const int MaximumManagementTokenBytes = 16 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private const string TimestampShape = "YYYY-MM-DDTHH:MM[:SS[.FFFFFFF]](Z|+HH:MM|-HH:MM)";

    /// <summary>
    /// A time option (<c>--at</c>, <c>--from</c>, <c>--to</c>) as UTC; null when absent. Only
    /// <see cref="TimestampShape"/> is accepted: an explicit <c>Z</c> or offset (at most
    /// 14:00), at most 7 fractional digits, no date-only or time-only values, so no input is
    /// rounded or completed with today's date.     /// Pinned by CliCommandTests.
    /// </summary>
    public static DateTimeOffset? Timestamp(string? value, string name)
    {
        if (value is null)
        {
            return null;
        }

        Match match = TimestampPattern().Match(value);
        return match.Success && TryBuildTimestamp(match, out DateTimeOffset parsed)
            ? parsed
            : throw new ArgumentException($"{name} must be an ISO 8601 timestamp with Z or an offset: {TimestampShape}.");
    }

    private static bool TryBuildTimestamp(Match match, out DateTimeOffset value)
    {
        value = default;
        int Part(int group) => int.Parse(match.Groups[group].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture);
        int year = Part(1), month = Part(2), day = Part(3), hour = Part(4), minute = Part(5);
        int second = match.Groups[6].Success ? Part(6) : 0;
        long ticks = match.Groups[7].Success
            ? long.Parse(match.Groups[7].ValueSpan[1..].ToString().PadRight(7, '0'), NumberStyles.None, CultureInfo.InvariantCulture)
            : 0;
        string offset = match.Groups[8].Value;
        int offsetMinutes = 0;
        if (offset != "Z")
        {
            int hours = int.Parse(offset.AsSpan(1, 2), NumberStyles.None, CultureInfo.InvariantCulture);
            int minutes = int.Parse(offset.AsSpan(4, 2), NumberStyles.None, CultureInfo.InvariantCulture);
            if (minutes > 59 || (hours * 60) + minutes > 14 * 60)
            {
                return false;
            }

            offsetMinutes = ((hours * 60) + minutes) * (offset[0] == '-' ? -1 : 1);
        }

        if (year < 1 || month is < 1 or > 12 || day < 1 || day > DateTime.DaysInMonth(year, month)
            || hour > 23 || minute > 59 || second > 59)
        {
            return false;
        }

        try
        {
            value = new DateTimeOffset(year, month, day, hour, minute, second, TimeSpan.FromMinutes(offsetMinutes))
                .AddTicks(ticks)
                .ToUniversalTime();
            return true;
        }
        catch (ArgumentOutOfRangeException)
        {
            // The UTC instant falls outside DateTimeOffset's range.
            return false;
        }
    }

    [GeneratedRegex(@"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(\.[0-9]{1,7})?)?(Z|[+-][0-9]{2}:[0-9]{2})\z", RegexOptions.CultureInvariant)]
    private static partial Regex TimestampPattern();

    public static string? Get(string[] args, string name)
    {
        int index = Array.IndexOf(args, name);
        if (index < 0)
        {
            return null;
        }

        return index + 1 < args.Length
            ? args[index + 1]
            : throw new ArgumentException($"{name} requires a value.");
    }

    public static string Required(string[] args, string name) =>
        Get(args, name) ?? throw new ArgumentException($"{name} is required.");

    public static IReadOnlyList<string> All(string[] args, string name)
    {
        List<string> values = [];
        for (int index = 0; index < args.Length; index++)
        {
            if (args[index] == name)
            {
                if (index + 1 >= args.Length)
                {
                    throw new ArgumentException($"{name} requires a value.");
                }

                values.Add(args[++index]);
            }
        }

        return values;
    }

    public static bool Has(string[] args, string name) => Array.IndexOf(args, name) >= 0;

    /// <summary>
    /// First argument that is not an option or an option's value. Every <c>--option</c>,
    /// known or not, consumes the argument after it, so an unknown option's value is
    /// never taken as the positional.
    /// </summary>
    public static string? Positional(string[] args)
    {
        for (int index = 0; index < args.Length; index++)
        {
            if (args[index].StartsWith("--", StringComparison.Ordinal))
            {
                index++;
                continue;
            }

            return args[index];
        }

        return null;
    }

    public static int Int(string[] args, string name, int fallback)
    {
        if (Get(args, name) is not { } value)
        {
            return fallback;
        }

        return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            ? parsed
            : throw new ArgumentException($"{name} must be an integer.");
    }

    public static long Long(string[] args, string name, long fallback)
    {
        if (Get(args, name) is not { } value)
        {
            return fallback;
        }

        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            ? parsed
            : throw new ArgumentException($"{name} must be an integer.");
    }

    /// <summary>Rejects blank paths and paths containing control characters or unpaired UTF-16 surrogates.</summary>
    public static string ValidatePath(string value, string optionName)
    {
        if (string.IsNullOrWhiteSpace(value)
            || ContainsControlCharacter(value)
            || HasUnpairedSurrogate(value))
        {
            throw new ArgumentException($"{optionName} must be a valid path without control characters or unpaired surrogates.");
        }

        return value;
    }

    /// <summary>Reads a strict UTF-8 text file bounded to <paramref name="maximumBytes"/>, stripping any leading UTF-8 BOM.</summary>
    public static string ReadBoundedText(string path, int maximumBytes, string label, bool clearBuffer = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (ContainsControlCharacter(path) || HasUnpairedSurrogate(path))
        {
            throw new ArgumentException($"{label} path must not contain control characters or unpaired surrogates.", nameof(path));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(maximumBytes);
        byte[]? bytes;
        try
        {
            bytes = ReadBoundedFileBytes(path, maximumBytes <= int.MaxValue - 3 ? maximumBytes + 3 : int.MaxValue, clearBuffer);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new FileNotFoundException($"{label} file was not found.", path, exception);
        }

        if (bytes is null)
        {
            throw new InvalidDataException($"{label} exceeds the maximum size of {maximumBytes} bytes.");
        }

        try
        {
            if (StripUtf8Bom(bytes).Length > maximumBytes)
            {
                throw new InvalidDataException($"{label} exceeds the maximum size of {maximumBytes} bytes.");
            }

            return DecodeStrictUtf8WithoutBom(bytes, label);
        }
        finally
        {
            if (clearBuffer)
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    private static byte[]? ReadBoundedFileBytes(string path, int maximumBytes, bool clearIntermediate)
    {
        using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] buffer = new byte[(int)Math.Min((long)maximumBytes + 1, 8192)];
        using MemoryStream copy = new();
        try
        {
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (copy.Length + read > maximumBytes)
                {
                    return null;
                }

                copy.Write(buffer, 0, read);
            }

            return copy.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            if (clearIntermediate && copy.TryGetBuffer(out ArraySegment<byte> segment) && segment.Array is not null)
            {
                CryptographicOperations.ZeroMemory(segment.Array);
            }
        }
    }

    /// <summary>Validates an absolute HTTP(S) base URL without credentials, query strings or fragments.</summary>
    public static Uri ValidateEndpointUrl(string raw, string optionName)
    {
        if (string.IsNullOrWhiteSpace(raw)
            || ContainsControlCharacter(raw)
            || ContainsUnpairedSurrogate(raw)
            || !Uri.TryCreate(raw.Trim(), UriKind.Absolute, out Uri? uri)
            || uri.Scheme is not ("http" or "https")
            || string.IsNullOrEmpty(uri.Host)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new ArgumentException(
                $"{optionName} must be an absolute http:// or https:// URL without credentials, query strings or fragments.");
        }

        string text = uri.AbsoluteUri;
        return new Uri(text.EndsWith('/') ? text : text + "/");
    }

    /// <summary>
    /// Creates a hardened CLI <see cref="SocketsHttpHandler"/> with TLS 1.2/1.3 and redirects,
    /// cookies, and decompression disabled. Disables environment proxy routing for cleartext HTTP
    /// and loopback targets so bearer tokens are never sent through <c>HTTP_PROXY</c>.
    /// </summary>
    public static SocketsHttpHandler CreateDefaultHandler(Uri? baseAddress = null)
    {
        SocketsHttpHandler handler = new()
        {
            UseProxy = baseAddress is null
                || (string.Equals(baseAddress.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                    && !baseAddress.IsLoopback),
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return handler;
    }

    /// <summary>Creates a CLI <see cref="HttpClient"/> that never follows HTTP redirects with bearer tokens.</summary>
    public static HttpClient CreateHttpClient(Uri? baseAddress, TimeSpan timeout) =>
        new(CreateDefaultHandler(baseAddress), disposeHandler: true)
        {
            BaseAddress = baseAddress,
            Timeout = timeout
        };

    /// <summary>Reads at most <paramref name="maximumBytes"/> from <paramref name="content"/> within <paramref name="timeout"/>.</summary>
    public static async Task<byte[]?> ReadBoundedWithTimeoutAsync(
        HttpContent content,
        int maximumBytes,
        TimeSpan timeout,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        using CancellationTokenSource timer = new(timeout, clock ?? TimeProvider.System);
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        try
        {
            return await HttpGuardHelpers.ReadBoundedAsync(content, maximumBytes, linked.Token);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && timer.IsCancellationRequested)
        {
            throw CreateBodyTimeoutException(timeout, exception);
        }
    }

    /// <summary>Drains up to <paramref name="maximumBytes"/> from <paramref name="content"/> within <paramref name="timeout"/>.</summary>
    public static async Task DrainBoundedWithTimeoutAsync(
        HttpContent content,
        int maximumBytes,
        TimeSpan timeout,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        using CancellationTokenSource timer = new(timeout, clock ?? TimeProvider.System);
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        try
        {
            await HttpGuardHelpers.DrainBoundedAsync(content, maximumBytes, linked.Token);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested && timer.IsCancellationRequested)
        {
            throw CreateBodyTimeoutException(timeout, exception);
        }
    }

    /// <summary>
    /// Best-effort bounded drain for keep-alive reuse after a status code has already been
    /// received; stalled or reset response bodies never mask the HTTP status code.
    /// </summary>
    public static async Task DrainBestEffortWithTimeoutAsync(
        HttpContent content,
        int maximumBytes,
        TimeSpan timeout,
        TimeProvider? clock = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            await DrainBoundedWithTimeoutAsync(content, maximumBytes, timeout, clock, cancellationToken);
        }
        catch (Exception exception) when ((exception is IOException or HttpRequestException && !cancellationToken.IsCancellationRequested)
            || CliFailures.IsHttpTimeout(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            // Keep-alive draining is best effort and must not hide the HTTP status code.
        }
    }

    /// <summary>Decodes UTF-8 bytes strictly, stripping a leading UTF-8 BOM if present.</summary>
    public static string DecodeStrictUtf8WithoutBom(byte[] bytes, string label)
    {
        ReadOnlySpan<byte> span = StripUtf8Bom(bytes).Span;
        try
        {
            return StrictUtf8.GetString(span);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException($"{label} contains invalid UTF-8 bytes.", exception);
        }
    }

    /// <summary>Attempts to decode UTF-8 bytes strictly, stripping a leading UTF-8 BOM if present.</summary>
    public static bool TryDecodeStrictUtf8WithoutBom(byte[] bytes, out string text)
    {
        ReadOnlySpan<byte> span = StripUtf8Bom(bytes).Span;
        try
        {
            text = StrictUtf8.GetString(span);
            return true;
        }
        catch (DecoderFallbackException)
        {
            text = string.Empty;
            return false;
        }
    }

    /// <summary>Decodes UTF-8 bytes, stripping a leading UTF-8 BOM if present.</summary>
    public static string DecodeUtf8WithoutBom(byte[] bytes)
    {
        ReadOnlySpan<byte> span = StripUtf8Bom(bytes).Span;
        return Encoding.UTF8.GetString(span);
    }

    /// <summary>Returns <paramref name="bytes"/> without a leading UTF-8 BOM if present.</summary>
    public static ReadOnlyMemory<byte> StripUtf8Bom(byte[] bytes) =>
        bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF
            ? bytes.AsMemory(3)
            : bytes;

    /// <summary>Returns true when <paramref name="value"/> contains an unpaired UTF-16 surrogate code unit.</summary>
    public static bool ContainsUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char character = value[index];
            if (char.IsHighSurrogate(character))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(character))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Bounds and strips control characters and unpaired surrogates from remote status strings before printing.</summary>
    public static string SanitiseStatusText(string? value, int maximumLength = 128)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        StringBuilder clean = new(Math.Min(value.Length, maximumLength));
        for (int index = 0; index < value.Length && clean.Length < maximumLength; index++)
        {
            char character = value[index];
            if (char.IsHighSurrogate(character))
            {
                if (index + 1 < value.Length && char.IsLowSurrogate(value[index + 1]))
                {
                    if (clean.Length + 2 > maximumLength)
                    {
                        break;
                    }

                    clean.Append(character);
                    clean.Append(value[++index]);
                }
                else
                {
                    clean.Append('\uFFFD');
                }

                continue;
            }

            if (char.IsLowSurrogate(character))
            {
                clean.Append('\uFFFD');
                continue;
            }

            clean.Append(char.IsControl(character) ? ' ' : character);
        }

        return clean.ToString().Trim();
    }

    private static TaskCanceledException CreateBodyTimeoutException(TimeSpan timeout, Exception inner) =>
        new(
            $"The response body was canceled due to the configured timeout of {timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)} seconds elapsing.",
            new TimeoutException($"Response body timed out after {timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)} seconds.", inner));

    internal static TaskCanceledException CreateRequestTimeoutException(TimeSpan timeout, Exception inner) =>
        new(
            $"The HTTP request was canceled due to the configured timeout of {timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)} seconds elapsing.",
            new TimeoutException($"Request timed out after {timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture)} seconds.", inner));

    internal static bool HasUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            char current = value[index];
            if (char.IsHighSurrogate(current))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(current))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns true when <paramref name="value"/> contains any control character.</summary>
    public static bool ContainsControlCharacter(string value)
    {
        foreach (char character in value)
        {
            if (char.IsControl(character))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns true when <paramref name="value"/> contains any whitespace or control character.</summary>
    public static bool ContainsControlOrWhitespaceCharacter(string value)
    {
        foreach (char character in value)
        {
            if (char.IsControl(character) || char.IsWhiteSpace(character))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns true when <paramref name="value"/> contains any non-ASCII, whitespace or control character.</summary>
    public static bool ContainsInvalidTokenCharacter(string value)
    {
        foreach (char character in value)
        {
            if (character is < '!' or > '~')
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Reads a bearer token from <paramref name="fileEnvName"/> (preferred) or <paramref name="envName"/>,
    /// enforcing strict UTF-8, printable ASCII (0x21..0x7E), and a <paramref name="maximumBytes"/> bound.
    /// </summary>
    public static string? ReadBearerToken(
        string envName,
        string fileEnvName,
        int maximumBytes,
        Func<string, string?>? readEnvironment = null)
    {
        readEnvironment ??= Environment.GetEnvironmentVariable;
        string? tokenFile = readEnvironment(fileEnvName);
        if (!string.IsNullOrWhiteSpace(tokenFile))
        {
            string trimmed = ReadBoundedText(tokenFile.Trim(), maximumBytes, fileEnvName, clearBuffer: true).Trim();
            if (trimmed.Length == 0)
            {
                return null;
            }

            if (ContainsInvalidTokenCharacter(trimmed))
            {
                throw new ArgumentException($"{fileEnvName} contains invalid non-ASCII, whitespace or control characters.");
            }

            return trimmed;
        }

        string? token = readEnvironment(envName);
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        string trimmedDirect = token.Trim();
        if (trimmedDirect.Length > maximumBytes)
        {
            throw new ArgumentException($"{envName} exceeds the {maximumBytes}-byte limit.");
        }

        if (ContainsInvalidTokenCharacter(trimmedDirect))
        {
            throw new ArgumentException($"{envName} contains invalid non-ASCII, whitespace or control characters.");
        }

        return trimmedDirect;
    }

    /// <summary>Reads the ingest bearer token from BOWER_INGEST_TOKEN_FILE (bounded 4 KiB) or BOWER_INGEST_TOKEN.</summary>
    public static string? ReadIngestToken(Func<string, string?>? readEnvironment = null) =>
        ReadBearerToken("BOWER_INGEST_TOKEN", "BOWER_INGEST_TOKEN_FILE", MaximumTokenFileBytes, readEnvironment);
}
