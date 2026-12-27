namespace Bower.Sdk;

public sealed class BowerOptions
{
    public BowerApplicationOptions Application { get; } = new();

    public BowerTransport Transport { get; set; } = BowerTransport.LocalCollector;

    public LocalCollectorOptions LocalCollector { get; } = new();

    public bool FailApplicationOnTelemetryFailure { get; set; }

    public int BufferCapacity { get; set; } = 1_024;

    public TimeSpan ShutdownFlushTimeout { get; set; } = TimeSpan.FromSeconds(5);

    public int MaximumSendAttempts { get; set; } = 3;

    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromMilliseconds(250);

    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(Application.Name);
        ArgumentException.ThrowIfNullOrWhiteSpace(Application.Environment);
        if (Application.Name.Length > 256
            || Application.Environment.Length > 256
            || (Application.Version is not null && Application.Version.Length > 256)
            || (Application.Instance is not null && Application.Instance.Length > 256)
            || (Application.TenantId is not null && Application.TenantId.Length > 256)
            || Application.Name.Any(char.IsControl)
            || Application.Environment.Any(char.IsControl)
            || (Application.Version is not null && Application.Version.Any(char.IsControl))
            || (Application.Instance is not null && Application.Instance.Any(char.IsControl))
            || (Application.TenantId is not null && Application.TenantId.Any(char.IsControl))
            || ContainsUnpairedSurrogate(Application.Name)
            || ContainsUnpairedSurrogate(Application.Environment)
            || ContainsUnpairedSurrogate(Application.Version)
            || ContainsUnpairedSurrogate(Application.Instance)
            || ContainsUnpairedSurrogate(Application.TenantId))
        {
            throw new ArgumentException("Application metadata fields must be at most 256 characters and must not contain control or unpaired surrogate characters.");
        }
        if (BufferCapacity is < 1 or > 1_000_000)
        {
            throw new ArgumentOutOfRangeException(nameof(BufferCapacity));
        }

        if (MaximumSendAttempts is < 1 or > 10) throw new ArgumentOutOfRangeException(nameof(MaximumSendAttempts));
        if (RetryDelay < TimeSpan.Zero || RetryDelay > TimeSpan.FromSeconds(30)) throw new ArgumentOutOfRangeException(nameof(RetryDelay));
        if (ShutdownFlushTimeout <= TimeSpan.Zero || ShutdownFlushTimeout > TimeSpan.FromMinutes(1)) throw new ArgumentOutOfRangeException(nameof(ShutdownFlushTimeout));
        if (LocalCollector.RequestTimeout <= TimeSpan.Zero || LocalCollector.RequestTimeout > TimeSpan.FromMinutes(1)) throw new ArgumentOutOfRangeException(nameof(LocalCollector.RequestTimeout));

        if (Transport != BowerTransport.LocalCollector)
        {
            throw new NotSupportedException(
                $"Transport '{Transport}' is not implemented in this release.");
        }

        if (string.IsNullOrWhiteSpace(LocalCollector.Endpoint)
            || LocalCollector.Endpoint.Length > 2048
            || LocalCollector.Endpoint.Any(char.IsControl)
            || ContainsUnpairedSurrogate(LocalCollector.Endpoint)
            || !Uri.TryCreate(LocalCollector.Endpoint.Trim(), UriKind.Absolute, out Uri? endpoint)
            || endpoint.Scheme is not ("http" or "https")
            || string.IsNullOrWhiteSpace(endpoint.Host))
        {
            throw new ArgumentException("Local collector endpoint must be an absolute HTTP URI.");
        }

        if (!string.IsNullOrEmpty(endpoint.UserInfo)
            || !string.IsNullOrEmpty(endpoint.Query)
            || !string.IsNullOrEmpty(endpoint.Fragment))
        {
            throw new ArgumentException("Local collector endpoint must not include credentials, query strings, or fragments.");
        }

        if (!string.IsNullOrEmpty(LocalCollector.IngestToken)
            && (LocalCollector.IngestToken.Length > 4096
                || LocalCollector.IngestToken.Any(character =>
                    !char.IsAscii(character) || char.IsControl(character) || char.IsWhiteSpace(character))))
        {
            throw new ArgumentException("Local collector ingest token must be at most 4096 printable ASCII characters without whitespace.");
        }

        // The ingest token is a bearer secret: only send it over TLS or to this host.
        if (!string.IsNullOrEmpty(LocalCollector.IngestToken)
            && endpoint.Scheme != Uri.UriSchemeHttps
            && !endpoint.IsLoopback)
        {
            throw new ArgumentException(
                "An ingest token requires an HTTPS collector endpoint unless it is loopback.");
        }
    }

    private static bool ContainsUnpairedSurrogate(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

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
}

public sealed class BowerApplicationOptions
{
    public string Name { get; set; } = string.Empty;

    public string Environment { get; set; } = string.Empty;

    public string? Version { get; set; }

    public string Instance { get; set; } = System.Environment.MachineName;

    public string? TenantId { get; set; }
}

public sealed class LocalCollectorOptions
{
    public string Endpoint { get; set; } = "http://127.0.0.1:4319";

    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Shared collector ingest token (<c>BOWER_INGEST_TOKEN</c> on the collector). Load it
    /// from a secret store; never hard-code it.
    /// </summary>
    public string? IngestToken { get; set; }
}

public enum BowerTransport
{
    LocalCollector,
    FileSpool,
    NamedPipe,
    UnixSocket
}
