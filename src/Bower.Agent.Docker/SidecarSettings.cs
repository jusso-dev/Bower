using System.Globalization;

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

    private const int MaximumSecretFileBytes = 4096;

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
        if (SidecarId.Length > 128 || SidecarId.Any(char.IsControl))
        {
            throw new InvalidOperationException("BOWER_SIDECAR_ID cannot exceed 128 characters or contain control characters.");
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

        if (string.IsNullOrWhiteSpace(OptInLabel) || OptInLabel.Length > 256 || OptInLabel.Any(char.IsControl))
        {
            throw new InvalidOperationException("BOWER_DOCKER_LABEL must be 1 to 256 characters without control characters.");
        }

        if (string.IsNullOrWhiteSpace(DockerRoot) || DockerRoot.Any(char.IsControl))
        {
            throw new InvalidOperationException("BOWER_DOCKER_ROOT cannot be empty or contain control characters.");
        }

        if (string.IsNullOrWhiteSpace(StatePath) || StatePath.Any(char.IsControl))
        {
            throw new InvalidOperationException("BOWER_SIDECAR_STATE cannot be empty or contain control characters.");
        }

        if (string.IsNullOrWhiteSpace(HeartbeatPath) || HeartbeatPath.Any(char.IsControl))
        {
            throw new InvalidOperationException("BOWER_SIDECAR_HEARTBEAT cannot be empty or contain control characters.");
        }

        if (string.IsNullOrWhiteSpace(Environment) || Environment.Any(char.IsControl))
        {
            throw new InvalidOperationException("BOWER_ENVIRONMENT cannot be empty or contain control characters.");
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
        Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            ? uri
            : throw new InvalidOperationException($"{name} must be a valid absolute URL.");

    private static string ReadBoundedSecretFile(string path, string name)
    {
        try
        {
            string? content = Bower.Abstractions.HttpGuardHelpers.ReadBoundedFileUtf8(path, MaximumSecretFileBytes, clearBuffer: true);
            if (content is null)
            {
                throw new InvalidOperationException($"{name} exceeds the {MaximumSecretFileBytes}-byte limit.");
            }

            return content.Trim();
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new InvalidOperationException($"{name} does not exist.", exception);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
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
