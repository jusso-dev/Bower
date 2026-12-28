using System.Globalization;
using Bower.Abstractions;
using Bower.Contracts;
using Bower.Packs;

namespace Bower.Functions.Collector;

/// <summary>
/// Function collector configuration, read once from app settings and validated before the
/// worker starts. Missing or unsafe authentication settings fail start-up (fail closed).
/// Setting names match the HTTP collector wherever the meaning is the same.
/// </summary>
public sealed record FunctionSettings
{
    public const string DevelopmentEnvironment = "Development";
    public const int MinimumDeliveryTimeoutSeconds = 5;
    public const int MaximumDeliveryTimeoutSeconds = 120;
    public const int MinimumEnqueueTimeoutSeconds = 5;
    public const int MaximumEnqueueTimeoutSeconds = 120;
    public const int MinimumMaxDeliveryCount = 1;
    public const int MaximumMaxDeliveryCount = 100;
    public const string DefaultServiceBusQueueName = "bower-events";
    public const string DefaultIdentityTableName = "BowerEventIdentities";

    /// <summary>
    /// Managed privacy profiles need a persistent signed cache and a sync job, which a
    /// serverless host does not have, so anything but <c>local</c> fails start-up. The value
    /// is never echoed.
    /// </summary>
    public const string UnsupportedPrivacyProfileSourceMessage =
        "The Azure Functions collector supports only BOWER_PRIVACY_PROFILE_SOURCE=local. Export an approved " +
        "privacy profile version and set BOWER_PRIVACY_PROFILE instead.";

    /// <summary>Entra tenant (directory) ID that issues producer tokens.</summary>
    public string? EntraTenantId { get; init; }

    /// <summary>Exact token audience: the ingest app registration's client ID (v2 tokens).</summary>
    public string? EntraAudience { get; init; }

    /// <summary>Claim that names the producer in producer scopes: <c>oid</c> (default) or <c>azp</c>.</summary>
    public string ProducerClaim { get; init; } = "oid";

    /// <summary>Accept every caller as producer "development". Only honoured in Development.</summary>
    public bool DevelopmentAuthentication { get; init; }

    /// <summary><c>AZURE_FUNCTIONS_ENVIRONMENT</c>; the platform default is Production.</summary>
    public string Environment { get; init; } = "Production";

    public required PolicyBundleSources PolicySources { get; init; }

    public string? ProducerScopesFile { get; init; }

    /// <summary>Inline producer scopes (same JSON array as the file) for hosts without a mounted file.</summary>
    public string? ProducerScopesJson { get; init; }

    public Uri? LogsIngestionEndpoint { get; init; }

    public string? DcrImmutableId { get; init; }

    public string StreamName { get; init; } = "Custom-BowerSecurity";

    public FunctionCredentialMode AzureCredential { get; init; } = FunctionCredentialMode.ManagedIdentity;

    /// <summary>User-assigned managed identity client ID. Empty selects the system-assigned identity.</summary>
    public string? AzureClientId { get; init; }

    public string CollectorId { get; init; } = "azure-function";

    /// <summary>The build that delivers (docs/operations/release-versioning.md); not configurable.</summary>
    public string Version { get; init; } = BowerVersion.Current;

    /// <summary>Upper bound for one Logs Ingestion delivery before the caller is told to retry.</summary>
    public TimeSpan DeliveryTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Optional Service Bus fully qualified namespace (for example <c>bower-sb-xxx.servicebus.windows.net</c>).
    /// When set, the Function collector runs in durable queue mode: intake acknowledges 202 only
    /// after durable Service Bus enqueue, and the Service Bus trigger delivers asynchronously.
    /// </summary>
    public string? ServiceBusNamespace { get; init; }

    /// <summary>
    /// Host trigger namespace (<c>BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace</c>). Must
    /// be present and match <see cref="ServiceBusNamespace"/> outside Development so the Service
    /// Bus delivery trigger binds to the exact same namespace as intake.
    /// </summary>
    public string? ServiceBusTriggerNamespace { get; init; }

    /// <summary>
    /// Whether the exact connection-string setting <c>BOWER_SERVICEBUS_CONNECTION</c> is set in
    /// the host environment. Refused in durable mode outside Development because the Functions
    /// host resolves the exact setting before <c>__fullyQualifiedNamespace</c>, which would
    /// allow the delivery trigger to bind via a connection string or to a different namespace.
    /// </summary>
    public bool ServiceBusConnectionStringConfigured { get; init; }

    /// <summary>Target Service Bus queue name when durable queue mode is enabled.</summary>
    public string ServiceBusQueueName { get; init; } = DefaultServiceBusQueueName;

    /// <summary>Whether <c>BOWER_SERVICEBUS_QUEUE_NAME</c> was explicitly set in host environment.</summary>
    public bool ServiceBusQueueNameExplicit { get; init; } = true;

    /// <summary>Service Bus tier: determines the pre-enqueue encoded message size ceiling.</summary>
    public ServiceBusTier ServiceBusTier { get; init; } = ServiceBusTier.Standard;

    /// <summary>Maximum delivery attempts before a retryable failure dead-letters with its failure reason.</summary>
    public int ServiceBusMaxDeliveryCount { get; init; } = 10;

    /// <summary>Upper bound for one Service Bus enqueue call before intake answers 503.</summary>
    public TimeSpan EnqueueTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>
    /// HTTPS Azure Table Storage endpoint for durable event-identity conflict records
    /// (<c>https://&lt;account&gt;.table.core.windows.net</c>). Required in durable queue mode
    /// outside Development; authenticated via managed identity (no shared keys or SAS).
    /// </summary>
    public Uri? IdentityTableEndpoint { get; init; }

    /// <summary>Table name for durable event-identity records (hashes only; never stores event bodies).</summary>
    public string IdentityTableName { get; init; } = DefaultIdentityTableName;

    /// <summary>
    /// Optional path to a separately managed 32+ byte base64 key file (<c>BOWER_IDENTITY_HASH_KEY_FILE</c>)
    /// used to compute keyed, privacy-key-rotation-stable comparison digests for HMAC-pseudonymized
    /// fields in the durable identity store (never an unkeyed hash of raw PII).
    /// </summary>
    public string? IdentityHashKeyFile { get; init; }

    /// <summary>
    /// Optional Entra audience for operator DLQ inspection and replay routes. Defaults to
    /// <see cref="EntraAudience"/> when omitted.
    /// </summary>
    public string? OperatorAudience { get; init; }

    public bool DurableQueueEnabled => ServiceBusNamespace is not null;

    public bool IsDevelopment =>
        string.Equals(Environment, DevelopmentEnvironment, StringComparison.OrdinalIgnoreCase);

    public static FunctionSettings FromEnvironment(Func<string, string?>? read = null)
    {
        read ??= System.Environment.GetEnvironmentVariable;
        string? endpoint = Blank(read("BOWER_DCE_ENDPOINT"));
        string? identityTableEndpoint = Blank(read("BOWER_IDENTITY_TABLE_ENDPOINT"));
        string? triggerNamespace = Blank(read("BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace"));
        bool hasConnectionString = Blank(read("BOWER_SERVICEBUS_CONNECTION")) is not null;
        string? serviceBusNamespace = Blank(read("BOWER_SERVICEBUS_NAMESPACE"));
        string? explicitQueueName = Blank(read("BOWER_SERVICEBUS_QUEUE_NAME"));
        string? site = Blank(read("WEBSITE_SITE_NAME"));
        FunctionSettings settings = new()
        {
            EntraTenantId = Blank(read("BOWER_ENTRA_TENANT_ID")),
            EntraAudience = Blank(read("BOWER_ENTRA_AUDIENCE")),
            OperatorAudience = Blank(read("BOWER_OPERATOR_AUDIENCE")),
            ProducerClaim = (Blank(read("BOWER_PRODUCER_CLAIM")) ?? "oid").ToLowerInvariant(),
            DevelopmentAuthentication = ReadBoolean(read, "BOWER_DEVELOPMENT_AUTH"),
            Environment = Blank(read("AZURE_FUNCTIONS_ENVIRONMENT")) ?? "Production",
            PolicySources = new PolicyBundleSources
            {
                PolicyDirectory = Resolve(Blank(read("BOWER_POLICY_DIRECTORY")) ?? Path.Combine("policies", "default")),
                Packs = SplitList(read("BOWER_PACKS")).Select(Resolve).ToArray(),
                PackTrustedKeyFiles = SplitList(read("BOWER_PACK_TRUSTED_KEYS")).Select(Resolve).ToArray(),
                PrivacyProfilePath = ResolveOptional(read("BOWER_PRIVACY_PROFILE")),
                PrivacyHmacKeyFile = ResolveOptional(read("BOWER_PRIVACY_HMAC_KEY_FILE")),
                PrivacyHmacKeyId = Blank(read("BOWER_PRIVACY_HMAC_KEY_ID")) ?? "k1",
                PrivacyProfileSource = Blank(read("BOWER_PRIVACY_PROFILE_SOURCE"))?.Trim().ToLowerInvariant() ?? "local"
            },
            ProducerScopesFile = ResolveOptional(read("BOWER_PRODUCER_SCOPES_FILE")),
            ProducerScopesJson = Blank(read("BOWER_PRODUCER_SCOPES_JSON")),
            LogsIngestionEndpoint = endpoint is null ? null : ParseUri(endpoint, "BOWER_DCE_ENDPOINT"),
            DcrImmutableId = Blank(read("BOWER_DCR_ID")),
            StreamName = Blank(read("BOWER_STREAM_NAME")) ?? "Custom-BowerSecurity",
            AzureCredential = ParseCredentialMode(read("BOWER_AZURE_CREDENTIAL")),
            AzureClientId = Blank(read("BOWER_AZURE_CLIENT_ID")),
            CollectorId = Blank(read("BOWER_COLLECTOR_ID")) ?? (site is null ? "azure-function" : $"azure-function:{site}"),
            DeliveryTimeout = TimeSpan.FromSeconds(ReadInt(read, "BOWER_DELIVERY_TIMEOUT_SECONDS", 30)),
            ServiceBusNamespace = serviceBusNamespace,
            ServiceBusTriggerNamespace = triggerNamespace,
            ServiceBusConnectionStringConfigured = hasConnectionString,
            ServiceBusQueueName = explicitQueueName ?? DefaultServiceBusQueueName,
            ServiceBusQueueNameExplicit = explicitQueueName is not null,
            ServiceBusTier = ParseServiceBusTier(read("BOWER_SERVICEBUS_TIER")),
            ServiceBusMaxDeliveryCount = ReadInt(read, "BOWER_SERVICEBUS_MAX_DELIVERY_COUNT", 10),
            EnqueueTimeout = TimeSpan.FromSeconds(ReadInt(read, "BOWER_ENQUEUE_TIMEOUT_SECONDS", 15)),
            IdentityTableEndpoint = identityTableEndpoint is null ? null : ParseUri(identityTableEndpoint, "BOWER_IDENTITY_TABLE_ENDPOINT"),
            IdentityTableName = Blank(read("BOWER_IDENTITY_TABLE_NAME")) ?? DefaultIdentityTableName,
            IdentityHashKeyFile = ResolveOptional(read("BOWER_IDENTITY_HASH_KEY_FILE"))
        };
        settings.Validate();
        return settings;
    }

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(PolicySources);
        if (PolicySources.PrivacyProfileSource != "local" || PolicySources.ManagedPrivacyProfile is not null)
        {
            throw new InvalidOperationException(UnsupportedPrivacyProfileSourceMessage);
        }

        if (DevelopmentAuthentication)
        {
            // Never deployable: the platform default environment is Production and the Bicep
            // template pins Production, so a stray setting stops the worker instead.
            if (!IsDevelopment)
            {
                throw new InvalidOperationException(
                    "BOWER_DEVELOPMENT_AUTH is only allowed when AZURE_FUNCTIONS_ENVIRONMENT is Development.");
            }
        }
        else
        {
            if (!Guid.TryParse(EntraTenantId, out Guid tenant) || tenant == Guid.Empty)
            {
                throw new InvalidOperationException("BOWER_ENTRA_TENANT_ID must be the Entra tenant ID (a GUID).");
            }

            if (string.IsNullOrWhiteSpace(EntraAudience) || EntraAudience.Length > 256
                || EntraAudience.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
                || HasUnpairedSurrogate(EntraAudience)
                || EntraAudience.Contains('*', StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "BOWER_ENTRA_AUDIENCE must be the exact ingest application (client) ID.");
            }
        }

        if (ProducerClaim is not ("oid" or "azp"))
        {
            throw new InvalidOperationException("BOWER_PRODUCER_CLAIM must be oid or azp.");
        }

        if (ProducerScopesFile is not null && ProducerScopesJson is not null)
        {
            throw new InvalidOperationException(
                "Set BOWER_PRODUCER_SCOPES_FILE or BOWER_PRODUCER_SCOPES_JSON, not both.");
        }

        ValidatePath(PolicySources.PolicyDirectory, "BOWER_POLICY_DIRECTORY", required: true);
        foreach (string pack in PolicySources.Packs)
        {
            ValidatePath(pack, "BOWER_PACKS", required: true);
        }

        foreach (string keyFile in PolicySources.PackTrustedKeyFiles)
        {
            ValidatePath(keyFile, "BOWER_PACK_TRUSTED_KEYS", required: true);
        }

        ValidatePath(PolicySources.PrivacyProfilePath, "BOWER_PRIVACY_PROFILE");
        ValidatePath(PolicySources.PrivacyHmacKeyFile, "BOWER_PRIVACY_HMAC_KEY_FILE");
        ValidatePath(ProducerScopesFile, "BOWER_PRODUCER_SCOPES_FILE");
        ValidatePath(IdentityHashKeyFile, "BOWER_IDENTITY_HASH_KEY_FILE");
        if (ProducerScopesJson is not null && HasUnpairedSurrogate(ProducerScopesJson))
        {
            throw new InvalidOperationException("BOWER_PRODUCER_SCOPES_JSON must not contain invalid Unicode surrogate characters.");
        }

        if (PolicySources.Packs.Count > 0 && PolicySources.PackTrustedKeyFiles.Count == 0)
        {
            throw new InvalidOperationException(
                "BOWER_PACKS requires BOWER_PACK_TRUSTED_KEYS; packs are never loaded unverified.");
        }

        if (LogsIngestionEndpoint is null || !LogsIngestionEndpoint.IsAbsoluteUri
            || LogsIngestionEndpoint.Scheme != Uri.UriSchemeHttps
            || string.IsNullOrEmpty(LogsIngestionEndpoint.Host)
            || LogsIngestionEndpoint.OriginalString.Any(char.IsControl)
            || HasUnpairedSurrogate(LogsIngestionEndpoint.OriginalString)
            || !string.IsNullOrEmpty(LogsIngestionEndpoint.UserInfo)
            || !string.IsNullOrEmpty(LogsIngestionEndpoint.Query)
            || !string.IsNullOrEmpty(LogsIngestionEndpoint.Fragment)
            || LogsIngestionEndpoint.AbsolutePath != "/")
        {
            throw new InvalidOperationException("BOWER_DCE_ENDPOINT must be the HTTPS Logs Ingestion endpoint.");
        }

        if (string.IsNullOrWhiteSpace(DcrImmutableId) || !DcrImmutableId.StartsWith("dcr-", StringComparison.Ordinal)
            || DcrImmutableId.Length is <= 4 or > 128
            || !DcrImmutableId.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '-'))
        {
            throw new InvalidOperationException("BOWER_DCR_ID must be the DCR immutable ID (dcr-...).");
        }

        if (!StreamName.StartsWith("Custom-", StringComparison.Ordinal)
            || StreamName.Length is <= 7 or > 128
            || StreamName.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
            || HasUnpairedSurrogate(StreamName))
        {
            throw new InvalidOperationException("BOWER_STREAM_NAME must name a Custom- stream.");
        }

        if (!Enum.IsDefined(AzureCredential))
        {
            throw new InvalidOperationException(
                "BOWER_AZURE_CREDENTIAL must be managed-identity (azure-cli only in Development).");
        }

        if (AzureCredential == FunctionCredentialMode.AzureCli && !IsDevelopment)
        {
            throw new InvalidOperationException(
                "BOWER_AZURE_CREDENTIAL=azure-cli is only allowed in Development; use managed identity.");
        }

        if (AzureClientId is not null && (!Guid.TryParse(AzureClientId, out Guid clientId) || clientId == Guid.Empty))
        {
            throw new InvalidOperationException("BOWER_AZURE_CLIENT_ID must be a user-assigned identity client ID.");
        }

        if (!Enum.IsDefined(ServiceBusTier))
        {
            throw new InvalidOperationException("BOWER_SERVICEBUS_TIER must be standard or premium.");
        }

        if (string.IsNullOrWhiteSpace(CollectorId)
            || CollectorId.Length > 128
            || CollectorId.Any(char.IsControl)
            || HasUnpairedSurrogate(CollectorId))
        {
            throw new InvalidOperationException("BOWER_COLLECTOR_ID must be 1-128 non-control characters.");
        }
        if (DeliveryTimeout < TimeSpan.FromSeconds(MinimumDeliveryTimeoutSeconds)
            || DeliveryTimeout > TimeSpan.FromSeconds(MaximumDeliveryTimeoutSeconds))
        {
            throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture,
                $"BOWER_DELIVERY_TIMEOUT_SECONDS must be between {MinimumDeliveryTimeoutSeconds} and {MaximumDeliveryTimeoutSeconds}."));
        }

        if (string.IsNullOrWhiteSpace(PolicySources.PrivacyHmacKeyId)
            || PolicySources.PrivacyHmacKeyId.Length > 128
            || PolicySources.PrivacyHmacKeyId.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch) || ch == ':')
            || HasUnpairedSurrogate(PolicySources.PrivacyHmacKeyId))
        {
            throw new InvalidOperationException("BOWER_PRIVACY_HMAC_KEY_ID must be 1-128 characters without colons, whitespace or control characters.");
        }

        if (OperatorAudience is not null && (string.IsNullOrWhiteSpace(OperatorAudience) || OperatorAudience.Length > 256
            || OperatorAudience.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
            || HasUnpairedSurrogate(OperatorAudience)
            || OperatorAudience.Contains('*', StringComparison.Ordinal)))
        {
            throw new InvalidOperationException(
                "BOWER_OPERATOR_AUDIENCE must be an exact application (client) ID or URI without wildcards.");
        }

        if (ServiceBusConnectionStringConfigured && !IsDevelopment)
        {
            throw new InvalidOperationException(
                "BOWER_SERVICEBUS_CONNECTION must not be set outside Development; use BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace for managed-identity trigger binding.");
        }

        if (ServiceBusNamespace is not null)
        {
            if (ServiceBusNamespace.Length is < 4 or > 256
                || ServiceBusNamespace.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch))
                || HasUnpairedSurrogate(ServiceBusNamespace)
                || ServiceBusNamespace.Contains("Endpoint=", StringComparison.OrdinalIgnoreCase)
                || ServiceBusNamespace.Contains("SharedAccessKey", StringComparison.OrdinalIgnoreCase)
                || ServiceBusNamespace.Contains(';', StringComparison.Ordinal)
                || ServiceBusNamespace.Contains("://", StringComparison.Ordinal)
                || ServiceBusNamespace.Contains('/', StringComparison.Ordinal)
                || ServiceBusNamespace.Contains('@', StringComparison.Ordinal)
                || !ServiceBusNamespace.Contains('.', StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "BOWER_SERVICEBUS_NAMESPACE must be a Service Bus fully qualified namespace (no scheme, connection string or SAS key).");
            }

            if (string.IsNullOrWhiteSpace(ServiceBusQueueName) || ServiceBusQueueName.Length > 260
                || !ServiceBusQueueName.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')
                || ServiceBusQueueName.Contains("..", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "BOWER_SERVICEBUS_QUEUE_NAME must contain only ASCII letters, digits, hyphens, underscores or dots (1-260 characters).");
            }

            if (ServiceBusMaxDeliveryCount is < MinimumMaxDeliveryCount or > MaximumMaxDeliveryCount)
            {
                throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture,
                    $"BOWER_SERVICEBUS_MAX_DELIVERY_COUNT must be between {MinimumMaxDeliveryCount} and {MaximumMaxDeliveryCount}."));
            }

            if (EnqueueTimeout < TimeSpan.FromSeconds(MinimumEnqueueTimeoutSeconds)
                || EnqueueTimeout > TimeSpan.FromSeconds(MaximumEnqueueTimeoutSeconds))
            {
                throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture,
                    $"BOWER_ENQUEUE_TIMEOUT_SECONDS must be between {MinimumEnqueueTimeoutSeconds} and {MaximumEnqueueTimeoutSeconds}."));
            }

            if (IdentityTableEndpoint is null && !IsDevelopment)
            {
                throw new InvalidOperationException(
                    "BOWER_IDENTITY_TABLE_ENDPOINT is required when durable Service Bus ingest is enabled outside Development.");
            }

            if (!IsDevelopment)
            {
                if (ServiceBusConnectionStringConfigured)
                {
                    throw new InvalidOperationException(
                        "BOWER_SERVICEBUS_CONNECTION must not be set in durable mode outside Development; use BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace for managed-identity trigger binding.");
                }

                if (ServiceBusTriggerNamespace is not null
                    && !string.Equals(ServiceBusTriggerNamespace, ServiceBusNamespace, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        "BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace must match BOWER_SERVICEBUS_NAMESPACE.");
                }

                if (ServiceBusTriggerNamespace is null)
                {
                    throw new InvalidOperationException(
                        "BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace is required in durable Service Bus mode so the delivery trigger binds.");
                }

                if (!ServiceBusQueueNameExplicit)
                {
                    throw new InvalidOperationException(
                        "BOWER_SERVICEBUS_QUEUE_NAME must be explicitly set in durable Service Bus mode so the delivery trigger binds.");
                }
            }
        }

        if (IdentityTableEndpoint is not null)
        {
            if (!IdentityTableEndpoint.IsAbsoluteUri
                || IdentityTableEndpoint.Scheme != Uri.UriSchemeHttps
                || string.IsNullOrEmpty(IdentityTableEndpoint.Host)
                || IdentityTableEndpoint.OriginalString.Any(char.IsControl)
                || HasUnpairedSurrogate(IdentityTableEndpoint.OriginalString)
                || !string.IsNullOrEmpty(IdentityTableEndpoint.UserInfo)
                || !string.IsNullOrEmpty(IdentityTableEndpoint.Query)
                || !string.IsNullOrEmpty(IdentityTableEndpoint.Fragment))
            {
                throw new InvalidOperationException(
                    "BOWER_IDENTITY_TABLE_ENDPOINT must be an HTTPS Table Storage URL without credentials or SAS query parameters.");
            }

            if (string.IsNullOrWhiteSpace(IdentityTableName) || IdentityTableName.Length is < 3 or > 63
                || !char.IsAsciiLetter(IdentityTableName[0])
                || !IdentityTableName.All(char.IsAsciiLetterOrDigit))
            {
                throw new InvalidOperationException(
                    "BOWER_IDENTITY_TABLE_NAME must be 3-63 ASCII alphanumeric characters starting with a letter.");
            }
        }
    }

    /// <summary>
    /// Hash of non-secret settings, stamped on delivered events as the collector configuration
    /// hash. Never includes tokens, keys or file contents.
    /// </summary>
    public string ConfigurationHash()
    {
        string material = string.Join(
            '\u001f',
            "azure-function",
            EntraTenantId ?? string.Empty,
            EntraAudience ?? string.Empty,
            ProducerClaim,
            DevelopmentAuthentication.ToString(),
            StreamName,
            LogsIngestionEndpoint?.ToString() ?? string.Empty,
            DcrImmutableId ?? string.Empty,
            AzureCredential.ToString(),
            AzureClientId is null ? "system-assigned" : "user-assigned",
            ProducerScopesFile ?? (ProducerScopesJson is null ? string.Empty : "inline"),
            PolicySources.PrivacyHmacKeyId,
            DeliveryTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture),
            ServiceBusNamespace ?? string.Empty,
            DurableQueueEnabled ? ServiceBusQueueName : string.Empty,
            DurableQueueEnabled ? ServiceBusTier.ToString() : string.Empty,
            DurableQueueEnabled ? ServiceBusMaxDeliveryCount.ToString(CultureInfo.InvariantCulture) : string.Empty,
            DurableQueueEnabled ? EnqueueTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture) : string.Empty,
            IdentityTableEndpoint?.GetLeftPart(UriPartial.Authority) ?? string.Empty,
            IdentityTableEndpoint is null ? string.Empty : IdentityTableName);
        return "sha256:" + Convert.ToHexStringLower(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(material)));
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool ReadBoolean(Func<string, string?> read, string name) =>
        read(name)?.Trim().ToLowerInvariant() switch
        {
            null or "" or "false" => false,
            "true" => true,
            _ => throw new InvalidOperationException($"{name} must be true or false.")
        };

    // Packaged files (policies, privacy profile, scopes) live next to the worker; relative
    // paths resolve there rather than against the host's working directory.
    private static string Resolve(string path) =>
        Path.IsPathRooted(path) ? path : Path.Combine(AppContext.BaseDirectory, path);

    private static string? ResolveOptional(string? path) => Blank(path) is { } value ? Resolve(value) : null;

    private static string[] SplitList(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? []
            : value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private const int MaximumUriLength = 2048;

    private static Uri ParseUri(string value, string name) =>
        value.Length <= MaximumUriLength
        && !value.Any(char.IsControl)
        && !HasUnpairedSurrogate(value)
        && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            ? uri
            : throw new InvalidOperationException($"{name} must be an absolute HTTPS URL.");

    internal static bool HasUnpairedSurrogate(string value) =>
        HttpGuardHelpers.ContainsUnpairedSurrogate(value);

    private static void ValidatePath(string? path, string settingName, bool required = false)
    {
        if (path is null)
        {
            if (required)
            {
                throw new InvalidOperationException($"{settingName} must be set.");
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(path) || HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(path))
        {
            throw new InvalidOperationException(
                $"{settingName} must not be blank or contain control or invalid Unicode characters.");
        }
    }

    private static int ReadInt(Func<string, string?> read, string name, int fallback)
    {
        string? value = read(name);
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            ? parsed
            : throw new InvalidOperationException($"{name} must be an integer.");
    }

    private static FunctionCredentialMode ParseCredentialMode(string? value) =>
        value?.Trim().ToLowerInvariant() switch
        {
            null or "" or "managed-identity" => FunctionCredentialMode.ManagedIdentity,
            "azure-cli" => FunctionCredentialMode.AzureCli,
            _ => throw new InvalidOperationException(
                "BOWER_AZURE_CREDENTIAL must be managed-identity (azure-cli only in Development).")
        };

    private static ServiceBusTier ParseServiceBusTier(string? value) =>
        value?.Trim().ToLowerInvariant() switch
        {
            null or "" or "standard" => ServiceBusTier.Standard,
            "premium" => ServiceBusTier.Premium,
            _ => throw new InvalidOperationException("BOWER_SERVICEBUS_TIER must be standard or premium.")
        };
}

/// <summary>
/// Explicit credential source for Logs Ingestion, Service Bus and Table Storage. Managed identity
/// is the only deployable mode; Azure CLI exists for local development and is refused outside Development.
/// </summary>
public enum FunctionCredentialMode
{
    ManagedIdentity,
    AzureCli
}

/// <summary>Service Bus tier: determines pre-enqueue message size limits (Standard 256 KiB vs Premium 1 MiB).</summary>
public enum ServiceBusTier
{
    Standard,
    Premium
}
