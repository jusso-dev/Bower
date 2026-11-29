using System.Text.Json.Serialization;
using Bower.Integrity;

namespace Bower.Management.Api;

// ---------------------------------------------------------------------------
// Managed Producer Scopes & Dev-Team Onboarding
// ---------------------------------------------------------------------------

public sealed record ProducerScopeRequest(
    string Environment,
    string Producer,
    string ApplicationName,
    string ApplicationEnvironment,
    string Reason,
    string? CollectorId = null,
    string? TenantId = null,
    string? Instance = null,
    string? SourceHostname = null,
    string? SourceIpAddress = null,
    int? SourcePort = null,
    string? PackId = null);

public sealed record ProducerScopeRecord(
    string Id,
    string? CollectorId,
    string Environment,
    string Producer,
    string ApplicationName,
    string ApplicationEnvironment,
    string? TenantId,
    string? Instance,
    string? SourceHostname,
    string? SourceIpAddress,
    int? SourcePort,
    string? PackId,
    string Reason,
    string Status,
    string AuthorObjectId,
    string AuthorName,
    DateTimeOffset CreatedAt,
    string? ReviewerObjectId,
    string? ReviewerName,
    DateTimeOffset? ReviewedAt,
    string? ReviewReason);

public sealed record ProducerScopeWireApplication(
    string Name,
    string Environment,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TenantId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Instance = null);

public sealed record ProducerScopeWireSource(
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Hostname = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? IpAddress = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? Port = null);

public sealed record ProducerScopeWireItem(
    string Producer,
    ProducerScopeWireApplication Application,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ProducerScopeWireSource? Source = null);

public sealed record SignedProducerScopeDeployment(
    string Kind,
    string CollectorId,
    string Environment,
    string IssuedAt,
    string ExpiresAt,
    string ScopesHash,
    IReadOnlyList<ProducerScopeWireItem> Scopes,
    DetachedSignature Signature)
{
    public const string CurrentKind = "bower.producer-scopes/v1";
}

public sealed record ProducerScopeOnboardingKit(
    string ScopeId,
    string Status,
    string Producer,
    string ApplicationName,
    string ApplicationEnvironment,
    string PackId,
    string CollectorHint,
    string ProducerScopeJson,
    string DotNetSnippet,
    string CurlSnippet);

// ---------------------------------------------------------------------------
// Managed Collector Endpoint & AMA Output Config
// ---------------------------------------------------------------------------

public sealed record CollectorEndpointConfigRequest(
    string Environment,
    string OutputMode,
    string Reason,
    string? CollectorId = null,
    string? AmaSyslogFacility = null,
    int? AmaSyslogMaxBytes = null,
    string? AmaSpoolPath = null,
    int? IngestRatePerMinute = null,
    bool IntakePaused = false,
    int? HeartbeatIntervalSeconds = null);

public sealed record CollectorEndpointConfigRecord(
    string Id,
    string? CollectorId,
    string Environment,
    string OutputMode,
    string? AmaSyslogFacility,
    int? AmaSyslogMaxBytes,
    string? AmaSpoolPath,
    int? IngestRatePerMinute,
    bool IntakePaused,
    int? HeartbeatIntervalSeconds,
    string Reason,
    string Status,
    string ConfigHash,
    string AuthorObjectId,
    string AuthorName,
    DateTimeOffset CreatedAt,
    string? ReviewerObjectId,
    string? ReviewerName,
    DateTimeOffset? ReviewedAt,
    string? ReviewReason);

public sealed record SignedCollectorEndpointConfig(
    string Kind,
    string CollectorId,
    string Environment,
    string ConfigId,
    string ConfigHash,
    string OutputMode,
    string? AmaSyslogFacility,
    int? AmaSyslogMaxBytes,
    string? AmaSpoolPath,
    int? IngestRatePerMinute,
    bool IntakePaused,
    int? HeartbeatIntervalSeconds,
    string IssuedAt,
    string ExpiresAt,
    DetachedSignature Signature)
{
    public const string CurrentKind = "bower.collector-endpoint-config/v1";
}

public sealed record CollectorEndpointConfigEnvPreview(
    string ConfigId,
    string ConfigHash,
    string EnvContent);

// ---------------------------------------------------------------------------
// Agent Endpoint Registry & Controls (Docker / Cloud / AWS Agents)
// ---------------------------------------------------------------------------

public sealed record AgentHeartbeatRequest(
    string AgentId,
    string AgentType,
    string Hostname,
    string Environment,
    string Version,
    string CollectorUrl,
    long EventsForwarded = 0,
    long EventsDropped = 0,
    string? LastErrorCode = null);

public sealed record AgentHeartbeatResponse(
    string AgentId,
    string Status,
    string? DesiredCollectorUrl,
    bool Paused);

public sealed record AgentEndpointRecord(
    string Id,
    string AgentType,
    string Hostname,
    string Environment,
    string Version,
    string CollectorUrl,
    string? DesiredCollectorUrl,
    string Status,
    bool DesiredPaused,
    string PrincipalObjectId,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt,
    long EventsForwarded,
    long EventsDropped,
    string? LastErrorCode);

public sealed record AgentTargetRequest(
    string CollectorUrl,
    string Reason);

// ---------------------------------------------------------------------------
// Fleet / Environment Bulk Actions
// ---------------------------------------------------------------------------

public sealed record FleetBulkCommandRequest(
    string Command,
    string Reason,
    string? Environment = null,
    IReadOnlyList<string>? CollectorIds = null,
    int? LifetimeMinutes = null,
    int? MaxCollectors = null);

public sealed record FleetBulkPolicyRequest(
    string PolicyHash,
    string Reason,
    string? Environment = null,
    IReadOnlyList<string>? CollectorIds = null,
    int? MaxCollectors = null);

public sealed record FleetBulkPrivacyProfileRequest(
    string VersionId,
    string Reason,
    string? Environment = null,
    IReadOnlyList<string>? CollectorIds = null,
    int? MaxCollectors = null);

public sealed record FleetBulkItemResult(
    string CollectorId,
    string Outcome,
    string? Detail = null);

public sealed record FleetBulkActionResult(
    string Action,
    int Matched,
    int Succeeded,
    int Skipped,
    IReadOnlyList<FleetBulkItemResult> Results);
