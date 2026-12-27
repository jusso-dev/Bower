using System.Text.Json;
using System.Text.Json.Serialization;
using Bower.Core;
using Bower.Jobs;

namespace Bower.Collector;

// Collector HTTP bodies. These named records replace anonymous types so serialization is
// source generated (Native AOT). Property names and declaration order are the wire
// contract: with Web defaults they serialize to the same camelCase JSON as before.

internal sealed record ErrorResponse(string Error);

internal sealed record HealthResponse(string Status);

internal sealed record IngestResponse(
    string? EventId,
    string Decision,
    bool Queued,
    bool Duplicate,
    IReadOnlyList<string> Reasons,
    IngestPolicyResponse? Policy)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Remediation { get; init; }

    /// <summary>Present only when true: accepted, but counted instead of queued.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool Suppressed { get; init; }
}

internal sealed record IngestPolicyResponse(string PolicyId, string PolicyVersion, string PolicyHash, int Score);

internal sealed record StatusResponse(
    string Status,
    string Version,
    StatusPolicyResponse Policy,
    LedgerResponse Ledger,
    StatusQueueResponse Queue,
    IReadOnlyList<BackgroundJobStatus> Jobs)
{
    public EventIdentityConflictSnapshot? EventIdentityConflicts { get; init; }

    /// <summary>Selection counters since start. Metadata only.</summary>
    public Bower.Core.PipelineMetricsSnapshot? Pipeline { get; init; }

    /// <summary>Intake attempts and queue-capacity refusals since start. Metadata only.</summary>
    public Bower.Core.IntakeMetricsSnapshot? Intake { get; init; }

    /// <summary>Expected sources; omitted when BOWER_SOURCE_EXPECTATIONS is not set.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Core.SourceSilenceStatus>? Sources { get; init; }

    /// <summary>Adaptive request concurrency of the output; omitted when it has none.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Bower.Abstractions.OutputConcurrencySnapshot? Delivery { get; init; }

    /// <summary>Syslog listener counters; omitted when BOWER_SYSLOG_CONFIG is not set. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Source.Syslog.SyslogListenerStatus>? Syslog { get; init; }
    /// <summary>Relay counters since start; omitted unless BOWER_RELAY_LISTEN_URL is set.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Relay.RelayStatusSnapshot? Relay { get; init; }

    /// <summary>Busiest sources by accepted event count (at most 50), for bower top. Metadata only.</summary>
    public IReadOnlyList<Bower.Abstractions.SourceActivity>? Activity { get; init; }

    /// <summary>Tap sessions and frame counters since start. Metadata only.</summary>
    public Bower.Core.EventTapSnapshot? Tap { get; init; }
    /// <summary>Windows Event Log subscription counters; omitted when BOWER_WINDOWS_EVENTLOG_CONFIG is not set. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Source.WindowsEventLog.WindowsEventSubscriptionStatus>? WindowsEventLog { get; init; }

    /// <summary>WEC runtime client counts from <c>wecutil gr</c>; omitted when no WEC subscriptions are configured. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Source.WindowsEventLog.WecSubscriptionRuntimeStatus>? WecRuntime { get; init; }

    /// <summary>Native WEF listener per-client counters; omitted when BOWER_WEF_LISTEN_URL is not set. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Source.WindowsEventLog.WefClientStatus>? WefEndpoint { get; init; }

    /// <summary>File tail input counters; omitted when BOWER_FILE_CONFIG is not set. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Source.File.FileTailInputStatus>? FileTail { get; init; }

    /// <summary>Microsoft cloud input counters; omitted when BOWER_MICROSOFT_CONFIG is not set. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Source.MicrosoftCloud.MicrosoftCloudInputStatus>? MicrosoftCloud { get; init; }

    /// <summary>
    /// Queue database pages against the limit at which new events are refused: in-use bytes,
    /// free-list bytes, the limit and the settlement ceiling, so host checks never recompute
    /// them. Omitted when it cannot be read.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public StatusQueuePagesResponse? QueuePages { get; init; }

    /// <summary>
    /// Id of the configured output; omitted when there is none. Evidence runners refuse to
    /// claim Sentinel delivery for outputs outside their Sentinel allowlist (<c>http</c>, <c>s3</c>).
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Output { get; init; }

    /// <summary>Last acknowledgement and last delivery failure code since start-up. Metadata only.</summary>
    public StatusDeliveryActivityResponse? DeliveryActivity { get; init; }

    /// <summary>Queue volume watermarks, queue files and page use. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public QueueStorageStatus? Storage { get; init; }

    /// <summary>Unclean-shutdown check and temporary-file cleanup at the last start. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public CrashRecoveryStatus? Recovery { get; init; }

    /// <summary>Free-space health for configured spool and archive volumes. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<VolumeHealthStatus>? Volumes { get; init; }

    /// <summary>Most recent in-process configuration hot reload outcome. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ConfigReloadStatus? Reload { get; init; }

    /// <summary>True when HTTP intake is paused by a signed administrator command.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool IntakePaused { get; init; }
}

/// <summary>First server-sent event of a tap session: its effective filters and caps.</summary>
internal sealed record TapStartFrame(
    string SchemaVersion,
    string SessionId,
    string TapPoint,
    string? Source,
    string? EventType,
    int Limit,
    int DurationSeconds,
    int Sample,
    int MaximumEventsPerSecond,
    int MaximumEventBytes);

/// <summary>Last server-sent event of a tap session. Metadata only.</summary>
internal sealed record TapEndFrame(
    string SchemaVersion,
    string SessionId,
    string Reason,
    long FramesSent,
    long FramesDropped,
    long FramesRateLimited);

internal sealed record StatusPolicyResponse(
    string Hash,
    IReadOnlyList<StatusPolicyItem> Policies,
    IReadOnlyList<StatusPackItem> Packs,
    string? PrivacyProfile,
    string? PrivacyProfileVersion,
    string PrivacyProfileHash,
    string PrivacyProfileSource,
    string? ManagedPrivacyProfileState,
    long? ManagedPrivacyProfileRevision);

internal sealed record StatusPolicyItem(string Id, string Version);

internal sealed record StatusPackItem(string Id, string Version, string PackHash,
    IReadOnlyList<string> ParserStatuses, string DetectionStatus, string DcrStatus);

internal sealed record LedgerResponse(long Sequence, string Hash);

internal sealed record StatusQueueResponse(
    long Queued,
    long Retrying,
    long Uploading,
    long Delivered,
    long DeadLettered,
    long TotalBytes,
    long UndeliveredBytes,
    DateTimeOffset? OldestUndelivered);

/// <summary>
/// Last acknowledgement and most recent delivery failure since start-up (<c>deliveryActivity</c>
/// in /v1/status). The code is a fixed string, for example <c>destination-azure-credential-failed</c>.
/// </summary>
internal sealed record StatusDeliveryActivityResponse(
    DateTimeOffset? LastSuccessfulDeliveryAt,
    string? LastFailureCode,
    DateTimeOffset? LastFailureAt);

/// <summary>Read-only page accounting of the queue database (<c>queuePages</c> in /v1/status).</summary>
internal sealed record StatusQueuePagesResponse(
    long PageSize,
    long PageLimitBytes,
    long UsedBytes,
    long FreeListBytes,
    double UsedPercent)
{
    /// <summary>Largest size the database may reach while settling a backlog (SQLite max_page_count).</summary>
    public long CeilingBytes { get; init; }

    public static StatusQueuePagesResponse From(Bower.Persistence.QueuePageUsage usage) =>
        new(usage.PageSize, usage.PageLimitBytes, usage.UsedBytes, usage.FreeListBytes, usage.UsedPercent)
        {
            CeilingBytes = usage.CeilingBytes
        };
}

internal sealed record CollectorRegistration(
    string CollectorId,
    string MachineName,
    string Environment,
    string Version,
    string ConfigurationHash,
    string PolicyHash,
    IReadOnlyList<SourceReport> Sources,
    IReadOnlyList<OutputReport> Outputs);

internal sealed record CollectorHeartbeat(
    string Version,
    string ConfigurationHash,
    string PolicyHash,
    long QueueDepth,
    string DeliveryStatus,
    IReadOnlyList<SourceReport> Sources,
    IReadOnlyList<OutputReport> Outputs,
    IReadOnlyList<BackgroundJobStatus> Jobs,
    long DeadLettered,
    LedgerResponse Ledger,
    string PrivacyProfileHash)
{
    // Heartbeat v2: additive. A body without schemaVersion is v1.
    public int SchemaVersion { get; init; } = 2;

    public int HeartbeatIntervalSeconds { get; init; } = 60;

    public long? OldestUndeliveredAgeSeconds { get; init; }

    public DateTimeOffset? LastSuccessfulDeliveryAt { get; init; }

    public CanaryReport? LastCanary { get; init; }

    public IReadOnlyList<string> CommandCapabilities { get; init; } = [];

    public IReadOnlyList<CommandResultReport> CommandResults { get; init; } = [];

    /// <summary>Queued events per redacted detector type since process start. Counts only.</summary>
    public RedactionSnapshot? Redactions { get; init; }

    /// <summary>Queue volume watermarks and queue use (additive; older management ignores it). Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public QueueStorageStatus? Storage { get; init; }

    /// <summary>WEC runtime status per configured WEC subscription (additive). Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Source.WindowsEventLog.WecSubscriptionRuntimeStatus>? WecRuntime { get; init; }

    /// <summary>Age in seconds of the oldest dead-lettered event, if any (additive). Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? OldestDeadLetterAgeSeconds { get; init; }

    /// <summary>Last start's unclean-shutdown and recovery check (additive). Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public CrashRecoveryStatus? Recovery { get; init; }

    /// <summary>Selection counters since process start for the console visual pipeline view. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public PipelineMetricsSnapshot? Pipeline { get; init; }

    /// <summary>Top busiest sources (capped) for the console visual pipeline view. Metadata only.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Bower.Abstractions.SourceActivity>? Activity { get; init; }
}

/// <summary>
/// Heartbeat v2 response. A v1 management API answers with its collector record instead,
/// which has no schemaVersion: the collector then takes no commands and keeps its results.
/// </summary>
internal sealed record ManagementHeartbeatResponse(
    int? SchemaVersion,
    IReadOnlyList<JsonElement>? Commands,
    IReadOnlyList<string>? AcknowledgedResults);

internal sealed record SourceReport(string Id, string Type, string Status, long? LagSeconds, DateTimeOffset? LastEventAt);

internal sealed record OutputReport(
    string Id,
    string Type,
    string Status,
    DateTimeOffset? LastAcknowledgedAt,
    string? LastErrorCode);

/// <summary>Source-generated metadata for collector HTTP bodies (strict camelCase, no duplicate properties).</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    NumberHandling = JsonNumberHandling.Strict,
    AllowDuplicateProperties = false)]
[JsonSerializable(typeof(JsonElement))]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(HealthResponse))]
[JsonSerializable(typeof(IngestResponse))]
[JsonSerializable(typeof(StatusResponse))]
[JsonSerializable(typeof(TapStartFrame))]
[JsonSerializable(typeof(TapEndFrame))]
[JsonSerializable(typeof(CollectorRegistration))]
[JsonSerializable(typeof(CollectorHeartbeat))]
[JsonSerializable(typeof(ManagedPrivacyProfileDocument))]
[JsonSerializable(typeof(ManagementHeartbeatResponse))]
[JsonSerializable(typeof(ManagementCommandDocument))]
[JsonSerializable(typeof(CommandLedgerDocument))]
[JsonSerializable(typeof(ManagementCredentialState))]
[JsonSerializable(typeof(CollectorEnrolmentRequest))]
[JsonSerializable(typeof(CollectorCredentialRotationRequest))]
[JsonSerializable(typeof(IssuedCollectorCredential))]
[JsonSerializable(typeof(ConfigReloadStatus))]
internal sealed partial class CollectorJsonContext : JsonSerializerContext;
