using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Bower.Abstractions;

namespace Bower.Source.MicrosoftCloud;

/// <summary>
/// BOWER_MICROSOFT_CONFIG: the Microsoft cloud sources an operator selected for security
/// signal, each routed to one signed pack parser. There is no collect-everything form:
/// every input names one source kind, one tenant and one parser.
/// </summary>
/// <param name="PollIntervalSeconds">Wait between polls once an input has caught up.</param>
public sealed record MicrosoftCloudSourceConfiguration(
    string ApiVersion,
    string Kind,
    IReadOnlyList<MicrosoftCloudInputOptions> Inputs,
    int PollIntervalSeconds = 300);

/// <summary>The active parser of a loaded signed pack that maps this input's records.</summary>
public sealed record MicrosoftCloudRoute(string Pack, int Parser);

/// <summary>
/// An app registration that reads one tenant with a certificate (for example an MSP reading
/// a customer tenant). Client secrets are not supported: the certificate file is the only
/// credential, and it stays on disk with the collector's own file permissions.
/// </summary>
public sealed record MicrosoftCloudCertificateCredential(string ClientId, string CertificatePath);

/// <param name="Id">1 to 63 lowercase letters, digits or hyphens; names the cursor (<c>mscloud:&lt;id&gt;</c>).</param>
/// <param name="SourceKind">One of <see cref="MicrosoftCloudKinds"/>.</param>
/// <param name="TenantId">The Entra tenant the input reads (a GUID).</param>
/// <param name="Credential">Null: the collector's own Azure credential (BOWER_AZURE_CREDENTIAL).</param>
/// <param name="StartLookbackHours">How far back the first poll reads (no cursor yet).</param>
/// <param name="SettleDelaySeconds">A window ends this long before now, so late-written records are in the next one.</param>
/// <param name="OverlapSeconds">Each window starts this long before the last committed bound; re-read records deduplicate.</param>
/// <param name="MaxRecordsPerPoll">Records handed to the pack parser per poll before the cursor is committed.</param>
/// <param name="ComplianceStates">intune-device-compliance only: the device compliance states that become records.</param>
/// <param name="EnvironmentUrl">dataverse-audit only: the environment's Web API host (https://org.crm6.dynamics.com).</param>
/// <param name="AuditActions">dataverse-audit only: Dataverse audit action codes to request (default security-relevant).</param>
/// <param name="RecordTypes">power-platform-activity only: Office 365 audit record types to keep (default all Power Platform types).</param>
/// <param name="PublisherIdentifier">power-platform-activity only: the publisher GUID sent for throttling quota.</param>
/// <param name="StartSubscription">power-platform-activity only: start the Audit.General subscription if it is missing. Never stopped.</param>
/// <param name="AuditTables">dataverse-audit only: logical table names required when opting into row create, update or delete actions (1, 2, 3).</param>
public sealed record MicrosoftCloudInputOptions(
    string Id,
    string SourceKind,
    string TenantId,
    MicrosoftCloudRoute Route,
    MicrosoftCloudCertificateCredential? Credential = null,
    int StartLookbackHours = 24,
    int SettleDelaySeconds = 300,
    int OverlapSeconds = 600,
    int MaxRecordsPerPoll = 1_000,
    IReadOnlyList<string>? ComplianceStates = null,
    string? EnvironmentUrl = null,
    IReadOnlyList<int>? AuditActions = null,
    IReadOnlyList<int>? RecordTypes = null,
    string? PublisherIdentifier = null,
    bool StartSubscription = false,
    IReadOnlyList<string>? AuditTables = null)
{
    /// <summary>Durable cursor key in the queue database's source cursor table.</summary>
    [JsonIgnore]
    public string SourceId => "mscloud:" + Id;
}

/// <summary>Source kinds. Each kind names one API and one record shape.</summary>
public static class MicrosoftCloudKinds
{
    /// <summary>Microsoft Graph <c>deviceManagement/auditEvents</c>.</summary>
    public const string IntuneAudit = "intune-audit";

    /// <summary>Daily Microsoft Graph <c>deviceManagement/managedDevices</c> compliance snapshot.</summary>
    public const string IntuneDeviceCompliance = "intune-device-compliance";

    /// <summary>Dataverse Web API <c>/api/data/v9.2/audits</c>.</summary>
    public const string DataverseAudit = "dataverse-audit";

    /// <summary>Office 365 Management Activity API <c>Audit.General</c>, filtered to Power Platform record types only.</summary>
    public const string PowerPlatformActivity = "power-platform-activity";

    /// <summary>Microsoft Graph <c>auditLogs/provisioning</c>.</summary>
    public const string EntraProvisioning = "entra-provisioning";

    public static readonly IReadOnlyList<string> All =
    [
        IntuneAudit,
        IntuneDeviceCompliance,
        DataverseAudit,
        PowerPlatformActivity,
        EntraProvisioning
    ];
}

public static class MicrosoftCloudSourceConfigurationLoader
{
    public const int MaximumInputs = 16;
    public const int MaximumOverlapSeconds = 43_200;
    private const int MaximumBytes = 262_144;

    /// <summary>Default compliance states kept by the compliance snapshot: everything that needs attention.</summary>
    public static readonly IReadOnlyList<string> DefaultComplianceStates = ["noncompliant", "inGracePeriod", "conflict", "error"];

    /// <summary>
    /// Default Dataverse audit actions: sharing (14, 48, 49), role assignment (53-56),
    /// role privilege changes (57-59), table/column deletion and audit setting changes (100-111).
    /// Row CRUD (1, 2, 3) is opt-in per table only.
    /// </summary>
    public static readonly IReadOnlyList<int> DefaultDataverseAuditActions =
    [
        14, 48, 49,
        53, 54, 55, 56,
        57, 58, 59,
        100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111
    ];

    /// <summary>Power Platform Office 365 Management Activity API record types only (never the general Unified Audit Log).</summary>
    public static readonly IReadOnlyList<int> DefaultPowerPlatformRecordTypes = [256, 30, 45, 79, 187];

    private static readonly HashSet<int> AllowedPowerPlatformRecordTypes = [30, 45, 79, 187, 256];
    private static readonly HashSet<int> DataverseRowCrudActions = [1, 2, 3];

    private static readonly HashSet<string> ComplianceStateNames = new(
        // compliant is deliberately absent: compliant devices are never collected.
        ["unknown", "noncompliant", "conflict", "error", "inGracePeriod", "configManager"],
        StringComparer.Ordinal);

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static MicrosoftCloudSourceConfiguration LoadFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (HttpGuardHelpers.ContainsControlOrUnpairedSurrogate(path))
        {
            throw new ArgumentException("Microsoft cloud source configuration path must not contain control characters or unpaired surrogates.", nameof(path));
        }

        byte[]? bytes;
        try
        {
            bytes = HttpGuardHelpers.ReadBoundedFileBytes(path, MaximumBytes + 3);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new FileNotFoundException("Microsoft cloud source configuration file does not exist.", path, exception);
        }

        if (bytes is null)
        {
            throw new InvalidDataException("Microsoft cloud source configuration file exceeds 256 KiB.");
        }

        ReadOnlySpan<byte> span = bytes;
        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
        {
            span = span[3..];
        }

        if (span.Length > MaximumBytes)
        {
            throw new InvalidDataException("Microsoft cloud source configuration file exceeds 256 KiB.");
        }

        string json;
        try
        {
            json = StrictUtf8.GetString(span);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException("Microsoft cloud source configuration file must be valid UTF-8.", exception);
        }

        return Parse(json);
    }

    public static MicrosoftCloudSourceConfiguration Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (json.Length > 0 && json[0] == '\uFEFF')
        {
            json = json[1..];
        }

        if (HttpGuardHelpers.ContainsUnpairedSurrogate(json))
        {
            throw new InvalidDataException("Microsoft cloud source configuration must not contain unpaired UTF-16 surrogates.");
        }

        if (Encoding.UTF8.GetByteCount(json) > MaximumBytes)
        {
            throw new InvalidDataException("Microsoft cloud source configuration file exceeds 256 KiB.");
        }

        MicrosoftCloudSourceConfiguration? configuration;
        try
        {
            configuration = JsonSerializer.Deserialize(json, MicrosoftCloudJsonContext.Default.MicrosoftCloudSourceConfiguration);
        }
        catch (Exception exception) when (exception is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException($"Microsoft cloud source configuration is invalid: {exception.Message}", exception);
        }

        if (configuration is null
            || !string.Equals(configuration.ApiVersion, "bower.security/v1", StringComparison.Ordinal)
            || !string.Equals(configuration.Kind, "MicrosoftCloudSource", StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                "Microsoft cloud source configuration needs apiVersion bower.security/v1 and kind MicrosoftCloudSource.");
        }

        if (configuration.Inputs is not { Count: >= 1 and <= MaximumInputs })
        {
            throw new InvalidDataException($"Microsoft cloud source configuration must list 1 to {MaximumInputs} inputs.");
        }

        if (configuration.PollIntervalSeconds is < 60 or > 86_400)
        {
            throw new InvalidDataException("Microsoft cloud pollIntervalSeconds must be between 60 and 86400.");
        }

        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (MicrosoftCloudInputOptions input in configuration.Inputs)
        {
            Validate(input);
            if (!ids.Add(input.Id))
            {
                throw new InvalidDataException($"Microsoft cloud input {input.Id} is listed more than once.");
            }
        }

        return configuration;
    }

    private static void Validate(MicrosoftCloudInputOptions input)
    {
        if (input is null || !IsInputId(input.Id))
        {
            throw new InvalidDataException(
                "Microsoft cloud input id must be 1 to 63 lowercase letters, digits or hyphens and start with a letter or digit.");
        }

        string id = input.Id;
        if (!MicrosoftCloudKinds.All.Contains(input.SourceKind, StringComparer.Ordinal))
        {
            throw Invalid(id, $"sourceKind must be one of {string.Join(", ", MicrosoftCloudKinds.All)}.");
        }

        if (!Guid.TryParseExact(input.TenantId, "D", out Guid tenant) || tenant == Guid.Empty
            || !string.Equals(input.TenantId, tenant.ToString("D"), StringComparison.Ordinal))
        {
            throw Invalid(id, "tenantId must be a lowercase GUID.");
        }

        if (input.Route is null
            || string.IsNullOrWhiteSpace(input.Route.Pack)
            || input.Route.Pack.Length > 64
            || input.Route.Pack.Any(char.IsControl)
            || HasUnpairedSurrogate(input.Route.Pack)
            || input.Route.Parser < 0)
        {
            throw Invalid(id, "route needs a pack and a parser index of 0 or more.");
        }

        if (input.Credential is { } credential)
        {
            if (!Guid.TryParseExact(credential.ClientId, "D", out Guid client) || client == Guid.Empty)
            {
                throw Invalid(id, "credential.clientId must be a GUID.");
            }

            if (string.IsNullOrWhiteSpace(credential.CertificatePath)
                || credential.CertificatePath.Length > 1_024
                || credential.CertificatePath.Any(char.IsControl)
                || HasUnpairedSurrogate(credential.CertificatePath)
                || !Path.IsPathFullyQualified(credential.CertificatePath))
            {
                throw Invalid(id, "credential.certificatePath must be an absolute path to a PEM or PFX certificate with its private key.");
            }
        }

        if (input.StartLookbackHours is < 1 or > 168)
        {
            throw Invalid(id, "startLookbackHours must be between 1 and 168.");
        }

        if (input.SettleDelaySeconds is < 0 or > 86_400)
        {
            throw Invalid(id, "settleDelaySeconds must be between 0 and 86400.");
        }

        // Windows are at most 24 hours: an overlap near that would stop the committed bound
        // advancing (each window would end at or before it), so it is capped at 12 hours.
        if (input.OverlapSeconds is < 0 or > MaximumOverlapSeconds)
        {
            throw Invalid(id, $"overlapSeconds must be between 0 and {MaximumOverlapSeconds}.");
        }

        if (input.MaxRecordsPerPoll is < 1 or > 10_000)
        {
            throw Invalid(id, "maxRecordsPerPoll must be between 1 and 10000.");
        }

        bool compliance = input.SourceKind == MicrosoftCloudKinds.IntuneDeviceCompliance;
        if (input.ComplianceStates is not null)
        {
            if (!compliance)
            {
                throw Invalid(id, "complianceStates applies to intune-device-compliance only.");
            }

            if (input.ComplianceStates.Count is < 1 or > 6
                || input.ComplianceStates.Any(state => state is null || !ComplianceStateNames.Contains(state))
                || input.ComplianceStates.Distinct(StringComparer.Ordinal).Count() != input.ComplianceStates.Count)
            {
                throw Invalid(id, $"complianceStates must list distinct values from {string.Join(", ", ComplianceStateNames.Order(StringComparer.Ordinal))}.");
            }
        }

        bool dataverse = input.SourceKind == MicrosoftCloudKinds.DataverseAudit;
        if (dataverse)
        {
            if (string.IsNullOrWhiteSpace(input.EnvironmentUrl) || !TryGetDataverseHost(input.EnvironmentUrl, out _))
            {
                throw Invalid(id, "environmentUrl must be an HTTPS Dataverse host (https://<environment>.crm*.dynamics.com) with no path or query.");
            }

            if (input.AuditActions is not null)
            {
                if (input.AuditActions.Count is < 1 or > 64
                    || input.AuditActions.Any(action => action is < 1 or > 999)
                    || input.AuditActions.Distinct().Count() != input.AuditActions.Count)
                {
                    throw Invalid(id, "auditActions must list 1 to 64 distinct Dataverse audit action codes between 1 and 999.");
                }

                if (input.AuditActions.Any(DataverseRowCrudActions.Contains) && input.AuditTables is not { Count: > 0 })
                {
                    throw Invalid(id, "row create, update and delete actions (1, 2, 3) require an explicit auditTables allow-list.");
                }
            }

            if (input.AuditTables is not null)
            {
                if (input.AuditTables.Count is < 1 or > 32
                    || input.AuditTables.Any(table => !IsLogicalTableName(table))
                    || input.AuditTables.Distinct(StringComparer.Ordinal).Count() != input.AuditTables.Count)
                {
                    throw Invalid(id, "auditTables must list 1 to 32 distinct lowercase Dataverse logical table names.");
                }
            }
        }
        else if (input.EnvironmentUrl is not null || input.AuditActions is not null || input.AuditTables is not null)
        {
            throw Invalid(id, "environmentUrl, auditActions and auditTables apply to dataverse-audit only.");
        }

        bool powerPlatform = input.SourceKind == MicrosoftCloudKinds.PowerPlatformActivity;
        if (powerPlatform)
        {
            if (input.RecordTypes is not null)
            {
                if (input.RecordTypes.Count is < 1 or > 5
                    || input.RecordTypes.Any(code => !AllowedPowerPlatformRecordTypes.Contains(code))
                    || input.RecordTypes.Distinct().Count() != input.RecordTypes.Count)
                {
                    throw Invalid(id, "recordTypes must list a distinct subset of Power Platform record types (30, 45, 79, 187, 256).");
                }
            }

            if (input.PublisherIdentifier is not null)
            {
                if (!Guid.TryParseExact(input.PublisherIdentifier, "D", out Guid publisher) || publisher == Guid.Empty
                    || !string.Equals(input.PublisherIdentifier, publisher.ToString("D"), StringComparison.Ordinal))
                {
                    throw Invalid(id, "publisherIdentifier must be a lowercase GUID.");
                }
            }
        }
        else if (input.RecordTypes is not null || input.PublisherIdentifier is not null || input.StartSubscription)
        {
            throw Invalid(id, "recordTypes, publisherIdentifier and startSubscription apply to power-platform-activity only.");
        }
    }

    internal static IReadOnlyList<string> ComplianceStates(MicrosoftCloudInputOptions input) =>
        input.ComplianceStates ?? DefaultComplianceStates;

    internal static IReadOnlyList<int> DataverseAuditActions(MicrosoftCloudInputOptions input) =>
        input.AuditActions ?? DefaultDataverseAuditActions;

    internal static IReadOnlyList<int> PowerPlatformRecordTypes(MicrosoftCloudInputOptions input) =>
        input.RecordTypes ?? DefaultPowerPlatformRecordTypes;

    internal static string PublisherIdentifier(MicrosoftCloudInputOptions input) =>
        input.PublisherIdentifier ?? input.TenantId;

    internal static string DataverseHost(MicrosoftCloudInputOptions input) =>
        TryGetDataverseHost(input.EnvironmentUrl, out string host)
            ? host
            : throw new InvalidDataException($"Microsoft cloud input {input.Id}: invalid Dataverse environmentUrl.");

    internal static bool TryGetDataverseHost(string? environmentUrl, out string host)
    {
        host = string.Empty;
        if (string.IsNullOrWhiteSpace(environmentUrl)
            || environmentUrl.Length > 256
            || environmentUrl.Any(char.IsControl)
            || HasUnpairedSurrogate(environmentUrl)
            || !Uri.TryCreate(environmentUrl, UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || !uri.IsDefaultPort
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment)
            || (uri.AbsolutePath.Length > 0 && uri.AbsolutePath != "/"))
        {
            return false;
        }

        string candidate = uri.IdnHost.ToLowerInvariant();
        string[] labels = candidate.Split('.');
        if (labels.Length != 4
            || labels[2] != "dynamics"
            || labels[3] != "com"
            || !IsDnsLabel(labels[0])
            || !IsCrmLabel(labels[1]))
        {
            return false;
        }

        host = candidate;
        return true;

        static bool IsDnsLabel(string label) =>
            label.Length is >= 1 and <= 63
            && (char.IsAsciiLetterLower(label[0]) || char.IsAsciiDigit(label[0]))
            && (char.IsAsciiLetterLower(label[^1]) || char.IsAsciiDigit(label[^1]))
            && label.All(character => char.IsAsciiLetterLower(character) || char.IsAsciiDigit(character) || character == '-');

        static bool IsCrmLabel(string label) =>
            label.StartsWith("crm", StringComparison.Ordinal)
            && label.Length is >= 3 and <= 6
            && label[3..].All(char.IsAsciiDigit);
    }

    private static bool IsLogicalTableName(string? name) =>
        name is { Length: >= 1 and <= 64 }
        && char.IsAsciiLetterLower(name[0])
        && name.All(character => char.IsAsciiLetterLower(character) || char.IsAsciiDigit(character) || character == '_');

    private static bool IsInputId(string? id) =>
        id is { Length: >= 1 and <= 63 }
        && (char.IsAsciiLetterLower(id[0]) || char.IsAsciiDigit(id[0]))
        && id.All(character => char.IsAsciiLetterLower(character) || char.IsAsciiDigit(character) || character == '-');

    private static InvalidDataException Invalid(string id, string message) => new($"Microsoft cloud input {id}: {message}");

    internal static bool HasUnpairedSurrogate(string value) =>
        HttpGuardHelpers.ContainsUnpairedSurrogate(value);

    internal static string Format(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fffffff'Z'", CultureInfo.InvariantCulture);
}

[JsonSourceGenerationOptions(
    JsonSerializerDefaults.Web,
    NumberHandling = JsonNumberHandling.Strict,
    PropertyNameCaseInsensitive = false,
    AllowDuplicateProperties = false,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectRequiredConstructorParameters = true,
    RespectNullableAnnotations = true)]
[JsonSerializable(typeof(MicrosoftCloudSourceConfiguration))]
[JsonSerializable(typeof(IReadOnlyList<MicrosoftCloudInputStatus>))]
internal sealed partial class MicrosoftCloudJsonContext : JsonSerializerContext;
