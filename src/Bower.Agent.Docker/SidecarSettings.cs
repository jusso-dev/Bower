using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

namespace Bower.Agent.Docker;

/// <summary>Sidecar configuration from environment variables, validated before start.</summary>
public sealed record SidecarSettings
{
    public required string SidecarId { get; init; }

    public required Uri CollectorUrl { get; init; }

    public string? IngestToken { get; init; }

    public string DockerRoot { get; init; } = "/var/lib/docker/containers";

    public string OptInLabel { get; init; } = "bower.collect";

    public string StatePath { get; init; } = "/var/lib/bower-sidecar/cursors.db";

    public string HeartbeatPath { get; init; } = "/tmp/bower-sidecar/heartbeat";

    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(5);

    public bool ReadExistingLogs { get; init; }

    public string Environment { get; init; } = "production";

    /// <summary>
    /// Builds the sidecar's collector HTTP handler, disabling environment proxy routing for
    /// cleartext HTTP and loopback targets so ingest tokens are never sent through <c>HTTP_PROXY</c>.
    /// </summary>
    internal static SocketsHttpHandler CreateCollectorHandler(Uri collectorUrl)
    {
        ArgumentNullException.ThrowIfNull(collectorUrl);
        SocketsHttpHandler handler = new()
        {
            UseProxy = string.Equals(collectorUrl.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                && !collectorUrl.IsLoopback,
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        handler.SslOptions.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        return handler;
    }

    private const int MaximumSecretFileBytes = 4096;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static SidecarSettings FromEnvironment(Func<string, string?>? read = null)
    {
        read ??= System.Environment.GetEnvironmentVariable;
        string? tokenFile = Blank(read("BOWER_INGEST_TOKEN_FILE"));
        string? token = tokenFile is null
            ? Blank(read("BOWER_INGEST_TOKEN"))
            : ReadBoundedSecretFile(tokenFile, "BOWER_INGEST_TOKEN_FILE");
        string collector = Blank(read("BOWER_COLLECTOR_URL")) ?? "http://bower-collector:4319";
        SidecarSettings settings = new()
        {
            SidecarId = Blank(read("BOWER_SIDECAR_ID")) ?? System.Environment.MachineName,
            CollectorUrl = ParseAbsoluteUrl(collector.EndsWith('/') ? collector : collector + "/", "BOWER_COLLECTOR_URL"),
            IngestToken = string.IsNullOrWhiteSpace(token) ? null : token,
            DockerRoot = Blank(read("BOWER_DOCKER_ROOT")) ?? "/var/lib/docker/containers",
            OptInLabel = Blank(read("BOWER_DOCKER_LABEL")) ?? "bower.collect",
            StatePath = Blank(read("BOWER_SIDECAR_STATE")) ?? "/var/lib/bower-sidecar/cursors.db",
            HeartbeatPath = Blank(read("BOWER_SIDECAR_HEARTBEAT")) ?? "/tmp/bower-sidecar/heartbeat",
            PollInterval = TimeSpan.FromSeconds(ReadInt(read, "BOWER_POLL_SECONDS", 5)),
            ReadExistingLogs = ReadBoolean(read, "BOWER_DOCKER_READ_EXISTING"),
            Environment = Blank(read("BOWER_ENVIRONMENT")) ?? "production"
        };
        settings.Validate();
        return settings;
    }

    public void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(SidecarId);
        if (SidecarId.Length > 128 || SidecarId.Any(char.IsControl) || HasUnpairedSurrogate(SidecarId))
        {
            throw new InvalidOperationException("BOWER_SIDECAR_ID cannot exceed 128 characters or contain control or unpaired surrogate characters.");
        }

        if (IngestToken is not null
            && (IngestToken.Length > MaximumSecretFileBytes
                || IngestToken.Any(c => !char.IsAscii(c) || char.IsWhiteSpace(c) || char.IsControl(c))))
        {
            throw new InvalidOperationException(
                $"BOWER_INGEST_TOKEN must be at most {MaximumSecretFileBytes} printable ASCII characters without whitespace.");
        }

        if (CollectorUrl is null
            || !CollectorUrl.IsAbsoluteUri
            || CollectorUrl.OriginalString.Any(char.IsControl)
            || HasUnpairedSurrogate(CollectorUrl.OriginalString)
            || CollectorUrl.Scheme is not ("http" or "https")
            || string.IsNullOrWhiteSpace(CollectorUrl.Host)
            || !string.IsNullOrEmpty(CollectorUrl.UserInfo)
            || !string.IsNullOrEmpty(CollectorUrl.Query)
            || !string.IsNullOrEmpty(CollectorUrl.Fragment))
        {
            throw new InvalidOperationException("BOWER_COLLECTOR_URL must be an HTTP(S) URL without credentials, query or fragment.");
        }

        // The ingest token is a bearer secret. Cleartext HTTP is allowed only for loopback
        // or a single-label DNS host (a Compose service name on a private Docker network).
        bool singleLabelService = CollectorUrl.HostNameType == UriHostNameType.Dns
            && !CollectorUrl.Host.Contains('.', StringComparison.Ordinal);
        if (IngestToken is not null
            && CollectorUrl.Scheme == Uri.UriSchemeHttp
            && !CollectorUrl.IsLoopback
            && !singleLabelService)
        {
            throw new InvalidOperationException(
                "BOWER_COLLECTOR_URL must use HTTPS when it is not loopback or a Compose service name.");
        }

        if (PollInterval < TimeSpan.FromSeconds(1) || PollInterval > TimeSpan.FromMinutes(10))
        {
            throw new InvalidOperationException("BOWER_POLL_SECONDS must be between 1 and 600.");
        }

        if (string.IsNullOrWhiteSpace(OptInLabel) || OptInLabel.Length > 256 || OptInLabel.Any(char.IsControl) || HasUnpairedSurrogate(OptInLabel))
        {
            throw new InvalidOperationException("BOWER_DOCKER_LABEL must be 1 to 256 valid non-control characters.");
        }

        if (string.IsNullOrWhiteSpace(DockerRoot) || DockerRoot.Any(char.IsControl) || HasUnpairedSurrogate(DockerRoot))
        {
            throw new InvalidOperationException("BOWER_DOCKER_ROOT cannot be empty or contain control or unpaired surrogate characters.");
        }

        if (string.IsNullOrWhiteSpace(StatePath) || StatePath.Any(char.IsControl) || HasUnpairedSurrogate(StatePath))
        {
            throw new InvalidOperationException("BOWER_SIDECAR_STATE cannot be empty or contain control or unpaired surrogate characters.");
        }

        if (string.IsNullOrWhiteSpace(HeartbeatPath) || HeartbeatPath.Any(char.IsControl) || HasUnpairedSurrogate(HeartbeatPath))
        {
            throw new InvalidOperationException("BOWER_SIDECAR_HEARTBEAT cannot be empty or contain control or unpaired surrogate characters.");
        }

        if (string.IsNullOrWhiteSpace(Environment) || Environment.Any(char.IsControl) || HasUnpairedSurrogate(Environment))
        {
            throw new InvalidOperationException("BOWER_ENVIRONMENT cannot be empty or contain control or unpaired surrogate characters.");
        }
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool ReadBoolean(Func<string, string?> read, string name) =>
        read(name)?.Trim().ToLowerInvariant() switch
        {
            null or "" or "false" => false,
            "true" => true,
            _ => throw new InvalidOperationException($"{name} must be true or false.")
        };

    private static Uri ParseAbsoluteUrl(string value, string name) =>
        !value.Any(char.IsControl) && !HasUnpairedSurrogate(value) && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            ? uri
            : throw new InvalidOperationException($"{name} must be a valid absolute URL.");

    private static bool HasUnpairedSurrogate(string value)
    {
        for (int index = 0; index < value.Length; index++)
        {
            if (char.IsHighSurrogate(value[index]))
            {
                if (index + 1 >= value.Length || !char.IsLowSurrogate(value[index + 1]))
                {
                    return true;
                }

                index++;
            }
            else if (char.IsLowSurrogate(value[index]))
            {
                return true;
            }
        }

        return false;
    }

    private static string ReadBoundedSecretFile(string path, string name)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Any(char.IsControl) || HasUnpairedSurrogate(path))
        {
            throw new InvalidOperationException($"{name} is not a valid file path.");
        }

        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            const int maximumRawBytes = MaximumSecretFileBytes + 3;
            byte[] buffer = new byte[Math.Min(maximumRawBytes + 1, 8192)];
            using MemoryStream copy = new();
            try
            {
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (copy.Length + read > maximumRawBytes)
                    {
                        throw new InvalidOperationException($"{name} exceeds the {MaximumSecretFileBytes}-byte limit.");
                    }

                    copy.Write(buffer, 0, read);
                }

                byte[] bytes = copy.ToArray();
                try
                {
                    ReadOnlySpan<byte> span = bytes;
                    if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
                    {
                        span = span[3..];
                    }

                    if (span.Length > MaximumSecretFileBytes)
                    {
                        throw new InvalidOperationException($"{name} exceeds the {MaximumSecretFileBytes}-byte limit.");
                    }

                    return StrictUtf8.GetString(span).Trim();
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
                if (copy.TryGetBuffer(out ArraySegment<byte> segment) && segment.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(segment.Array);
                }
            }
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidOperationException($"{name} must be valid UTF-8.", exception);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new InvalidOperationException($"{name} does not exist.", exception);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new InvalidOperationException($"{name} could not be read.", exception);
        }
    }

    private static int ReadInt(Func<string, string?> read, string name, int fallback)
    {
        string? value = read(name);
        return string.IsNullOrWhiteSpace(value)
            ? fallback
            : int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                ? parsed
                : throw new InvalidOperationException($"{name} must be an integer.");
    }
}
