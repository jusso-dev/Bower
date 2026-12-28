using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Bower.Agent.Cloud;

public sealed record AwsQueueSettings
{
    public required Uri QueueUrl { get; init; }

    public required string Region { get; init; }

    public required string AccountId { get; init; }

    /// <summary>Buckets whose ObjectCreated notifications may be fetched. Empty disables S3 reads.</summary>
    public IReadOnlySet<string> AllowedBuckets { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    public long MaximumObjectBytes { get; init; } = 32L * 1024 * 1024;
}

public sealed record GcpSubscriptionSettings
{
    /// <summary>Full name: projects/{project}/subscriptions/{subscription}.</summary>
    public required string Subscription { get; init; }

    public Uri Endpoint { get; init; } = new("https://pubsub.googleapis.com/");

    public bool AllowServiceAccountKey { get; init; }
}

/// <summary>Cloud agent configuration from environment variables, validated before start.</summary>
public sealed partial record CloudAgentSettings
{
    public static readonly IReadOnlySet<string> AustralianAwsRegions =
        new HashSet<string>(["ap-southeast-2", "ap-southeast-4"], StringComparer.Ordinal);

    public required string AgentId { get; init; }

    public required Uri CollectorUrl { get; init; }

    public string? IngestToken { get; init; }

    public string Environment { get; init; } = "production";

    public AwsQueueSettings? Aws { get; init; }

    public GcpSubscriptionSettings? Gcp { get; init; }

    public int BatchSize { get; init; } = 10;

    /// <summary>How long a released message stays hidden before redelivery.</summary>
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Visibility (SQS) or ack deadline (Pub/Sub) held on every received message until it is
    /// settled. Taken on receive and renewed at half the lease.
    /// </summary>
    public TimeSpan Lease { get; init; } = TimeSpan.FromMinutes(5);

    public bool IncludeRawRecords { get; init; }

    public bool RequireAustralianRegion { get; init; }

    public string HeartbeatDirectory { get; init; } = "/tmp/bower-cloud";

    public string HeartbeatPath(string sourceName) => Path.Combine(HeartbeatDirectory, sourceName);

    /// <summary>
    /// Builds a cloud-agent HTTP handler, disabling environment proxy routing for cleartext HTTP
    /// and loopback targets so bearer tokens are never sent through <c>HTTP_PROXY</c>.
    /// </summary>
    internal static SocketsHttpHandler CreateHttpHandler(Uri endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        SocketsHttpHandler handler = new()
        {
            UseProxy = string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                && !endpoint.IsLoopback,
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

    public static CloudAgentSettings FromEnvironment(Func<string, string?>? read = null)
    {
        read ??= System.Environment.GetEnvironmentVariable;
        string? tokenFile = Blank(read("BOWER_INGEST_TOKEN_FILE"));
        string? token = tokenFile is null
            ? Blank(read("BOWER_INGEST_TOKEN"))
            : ReadBoundedSecretFile(tokenFile, "BOWER_INGEST_TOKEN_FILE");
        string collector = Blank(read("BOWER_COLLECTOR_URL")) ?? "http://bower-collector:4319";

        AwsQueueSettings? aws = null;
        if (Blank(read("BOWER_AWS_SQS_QUEUE_URL")) is { } queue)
        {
            aws = ParseQueue(queue, Blank(read("BOWER_AWS_REGION")), Blank(read("BOWER_AWS_ACCOUNT_ID"))) with
            {
                AllowedBuckets = new HashSet<string>(
                    (read("BOWER_AWS_S3_BUCKETS") ?? string.Empty)
                        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                    StringComparer.Ordinal),
                MaximumObjectBytes = ReadInt(read, "BOWER_AWS_S3_MAX_OBJECT_MB", 32) * 1024L * 1024
            };
            if (!ReadBoolean(read, "BOWER_AWS_ALLOW_STATIC_KEYS")
                && !string.IsNullOrEmpty(read("AWS_ACCESS_KEY_ID"))
                && string.IsNullOrEmpty(read("AWS_SESSION_TOKEN")))
            {
                throw new InvalidOperationException(
                    "Long-lived AWS access keys are not accepted. Use an instance profile, ECS task role or IRSA, "
                    + "or set BOWER_AWS_ALLOW_STATIC_KEYS=true for a lab.");
            }
        }

        GcpSubscriptionSettings? gcp = null;
        if (Blank(read("BOWER_GCP_SUBSCRIPTION")) is { } subscription)
        {
            string endpoint = Blank(read("BOWER_GCP_PUBSUB_ENDPOINT")) ?? "https://pubsub.googleapis.com/";
            gcp = new GcpSubscriptionSettings
            {
                Subscription = subscription,
                Endpoint = ParseAbsoluteUrl(endpoint.EndsWith('/') ? endpoint : endpoint + "/", "BOWER_GCP_PUBSUB_ENDPOINT"),
                AllowServiceAccountKey = ReadBoolean(read, "BOWER_GCP_ALLOW_KEY_FILE")
            };
        }

        CloudAgentSettings settings = new()
        {
            AgentId = Blank(read("BOWER_AGENT_ID")) ?? System.Environment.MachineName,
            CollectorUrl = ParseAbsoluteUrl(collector.EndsWith('/') ? collector : collector + "/", "BOWER_COLLECTOR_URL"),
            IngestToken = string.IsNullOrWhiteSpace(token) ? null : token,
            Environment = Blank(read("BOWER_ENVIRONMENT")) ?? "production",
            Aws = aws,
            Gcp = gcp,
            BatchSize = ReadInt(read, "BOWER_BATCH_SIZE", 10),
            RetryDelay = TimeSpan.FromSeconds(ReadInt(read, "BOWER_RETRY_SECONDS", 60)),
            IncludeRawRecords = ReadBoolean(read, "BOWER_INCLUDE_RAW_RECORDS"),
            RequireAustralianRegion = ReadBoolean(read, "BOWER_REQUIRE_AU_REGION"),
            HeartbeatDirectory = Blank(read("BOWER_CLOUD_HEARTBEAT_DIR")) ?? "/tmp/bower-cloud"
        };
        settings.Validate();
        return settings;
    }

    public void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(AgentId);
        if (AgentId.Length > 128 || AgentId.Any(char.IsControl) || HasUnpairedSurrogate(AgentId))
        {
            throw new InvalidOperationException("BOWER_AGENT_ID cannot exceed 128 characters or contain control or unpaired surrogate characters.");
        }

        if (string.IsNullOrWhiteSpace(Environment) || Environment.Any(char.IsControl) || HasUnpairedSurrogate(Environment))
        {
            throw new InvalidOperationException("BOWER_ENVIRONMENT cannot be empty or contain control or unpaired surrogate characters.");
        }

        if (IngestToken is not null
            && (IngestToken.Length > MaximumSecretFileBytes
                || IngestToken.Any(c => !char.IsAscii(c) || char.IsWhiteSpace(c) || char.IsControl(c))))
        {
            throw new InvalidOperationException(
                $"BOWER_INGEST_TOKEN must be at most {MaximumSecretFileBytes} printable ASCII characters without whitespace.");
        }

        if (string.IsNullOrWhiteSpace(HeartbeatDirectory) || HeartbeatDirectory.Any(char.IsControl) || HasUnpairedSurrogate(HeartbeatDirectory))
        {
            throw new InvalidOperationException("BOWER_CLOUD_HEARTBEAT_DIR cannot be empty or contain control or unpaired surrogate characters.");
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
        // or a single-label DNS host (a Compose or Kubernetes service on a private network).
        bool singleLabelService = CollectorUrl.HostNameType == UriHostNameType.Dns
            && !CollectorUrl.Host.Contains('.', StringComparison.Ordinal);
        if (IngestToken is not null
            && CollectorUrl.Scheme == Uri.UriSchemeHttp
            && !CollectorUrl.IsLoopback
            && !singleLabelService)
        {
            throw new InvalidOperationException(
                "BOWER_COLLECTOR_URL must use HTTPS when it is not loopback or a single-label service name.");
        }

        if (Aws is null && Gcp is null)
        {
            throw new InvalidOperationException("Set BOWER_AWS_SQS_QUEUE_URL, BOWER_GCP_SUBSCRIPTION, or both.");
        }

        if (BatchSize is < 1 or > 10)
        {
            throw new InvalidOperationException("BOWER_BATCH_SIZE must be between 1 and 10.");
        }

        if (RetryDelay < TimeSpan.FromSeconds(10) || RetryDelay > TimeSpan.FromMinutes(10))
        {
            throw new InvalidOperationException("BOWER_RETRY_SECONDS must be between 10 and 600.");
        }

        // Pub/Sub accepts ack deadlines of 10 to 600 seconds.
        if (Lease < TimeSpan.FromSeconds(10) || Lease > TimeSpan.FromMinutes(10))
        {
            throw new InvalidOperationException("The source lease must be between 10 and 600 seconds.");
        }

        if (Aws is not null)
        {
            if (Aws.QueueUrl is null
                || !Aws.QueueUrl.IsAbsoluteUri
                || Aws.QueueUrl.OriginalString.Any(char.IsControl)
                || HasUnpairedSurrogate(Aws.QueueUrl.OriginalString)
                || Aws.QueueUrl.Scheme != Uri.UriSchemeHttps
                || string.IsNullOrWhiteSpace(Aws.QueueUrl.Host)
                || !string.IsNullOrEmpty(Aws.QueueUrl.UserInfo)
                || !string.IsNullOrEmpty(Aws.QueueUrl.Query)
                || !string.IsNullOrEmpty(Aws.QueueUrl.Fragment))
            {
                throw new InvalidOperationException("BOWER_AWS_SQS_QUEUE_URL must be an HTTPS SQS queue URL without credentials, query or fragment.");
            }

            if (string.IsNullOrWhiteSpace(Aws.Region)
                || Aws.Region.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
                || HasUnpairedSurrogate(Aws.Region))
            {
                throw new InvalidOperationException("BOWER_AWS_REGION cannot be empty or contain whitespace, control or unpaired surrogate characters.");
            }

            if (string.IsNullOrEmpty(Aws.AccountId) || Aws.AccountId.Length != 12 || !Aws.AccountId.All(char.IsAsciiDigit))
            {
                throw new InvalidOperationException("The AWS account id must be 12 digits.");
            }

            if (Aws.AllowedBuckets.Any(bucket =>
                    string.IsNullOrWhiteSpace(bucket)
                    || bucket.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
                    || HasUnpairedSurrogate(bucket)
                    || bucket.Contains('/', StringComparison.Ordinal)
                    || bucket.Contains('\\', StringComparison.Ordinal)))
            {
                throw new InvalidOperationException("BOWER_AWS_S3_BUCKETS entries must be valid bucket names without whitespace, control, unpaired surrogate or path separator characters.");
            }

            if (Aws.MaximumObjectBytes is < 1024 * 1024 or > 512L * 1024 * 1024)
            {
                throw new InvalidOperationException("BOWER_AWS_S3_MAX_OBJECT_MB must be between 1 and 512.");
            }

            if (RequireAustralianRegion && !AustralianAwsRegions.Contains(Aws.Region))
            {
                throw new InvalidOperationException(
                    $"BOWER_REQUIRE_AU_REGION is set but the SQS queue is in {Aws.Region}; use ap-southeast-2 or ap-southeast-4.");
            }
        }

        if (Gcp is not null)
        {
            if (!SubscriptionPattern().IsMatch(Gcp.Subscription))
            {
                throw new InvalidOperationException(
                    "BOWER_GCP_SUBSCRIPTION must be projects/{project}/subscriptions/{subscription}.");
            }

            if (Gcp.Endpoint is null
                || !Gcp.Endpoint.IsAbsoluteUri
                || Gcp.Endpoint.OriginalString.Any(char.IsControl)
                || HasUnpairedSurrogate(Gcp.Endpoint.OriginalString)
                || Gcp.Endpoint.Scheme != Uri.UriSchemeHttps
                || string.IsNullOrWhiteSpace(Gcp.Endpoint.Host)
                || !string.IsNullOrEmpty(Gcp.Endpoint.UserInfo)
                || !string.IsNullOrEmpty(Gcp.Endpoint.Query)
                || !string.IsNullOrEmpty(Gcp.Endpoint.Fragment))
            {
                throw new InvalidOperationException("BOWER_GCP_PUBSUB_ENDPOINT must be an HTTPS URL without credentials, query or fragment.");
            }
        }
    }

    internal static AwsQueueSettings ParseQueue(string queueUrl, string? region, string? accountId)
    {
        if (queueUrl.Any(char.IsControl)
            || HasUnpairedSurrogate(queueUrl)
            || !Uri.TryCreate(queueUrl, UriKind.Absolute, out Uri? url)
            || url.Scheme != Uri.UriSchemeHttps
            || string.IsNullOrWhiteSpace(url.Host)
            || !string.IsNullOrEmpty(url.UserInfo)
            || !string.IsNullOrEmpty(url.Query)
            || !string.IsNullOrEmpty(url.Fragment))
        {
            throw new InvalidOperationException("BOWER_AWS_SQS_QUEUE_URL must be an HTTPS SQS queue URL without credentials, query or fragment.");
        }

        // https://sqs.{region}.amazonaws.com/{account}/{queue}
        string[] segments = url.AbsolutePath.Trim('/').Split('/');
        string[] host = url.Host.Split('.');
        string? urlRegion = host.Length >= 3 && host[0] == "sqs" ? host[1] : null;
        string? urlAccount = segments.Length == 2 ? segments[0] : null;
        // The queue URL decides where messages live; an override must not disagree with it,
        // or the Australian region check could pass for a queue stored elsewhere.
        if (region is not null && urlRegion is not null && region != urlRegion)
        {
            throw new InvalidOperationException(
                $"BOWER_AWS_REGION ({region}) does not match the queue URL region ({urlRegion}).");
        }

        if (accountId is not null
            && urlAccount is { Length: 12 }
            && urlAccount.All(char.IsAsciiDigit)
            && !string.Equals(accountId, urlAccount, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"BOWER_AWS_ACCOUNT_ID ({accountId}) does not match the queue URL account id ({urlAccount}).");
        }

        string resolvedRegion = urlRegion ?? region
            ?? throw new InvalidOperationException("Set BOWER_AWS_REGION; it cannot be read from the queue URL.");
        string resolvedAccount = accountId ?? urlAccount
            ?? throw new InvalidOperationException("Set BOWER_AWS_ACCOUNT_ID; it cannot be read from the queue URL.");
        if (resolvedAccount.Length != 12 || !resolvedAccount.All(char.IsAsciiDigit))
        {
            throw new InvalidOperationException("The AWS account id must be 12 digits.");
        }

        return new AwsQueueSettings { QueueUrl = url, Region = resolvedRegion, AccountId = resolvedAccount };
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

    internal static bool HasUnpairedSurrogate(string value)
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

    [GeneratedRegex(@"^projects/[a-z][a-z0-9.:-]{4,61}[a-z0-9]/subscriptions/[A-Za-z][A-Za-z0-9._~+%-]{2,254}\z")]
    private static partial Regex SubscriptionPattern();
}
