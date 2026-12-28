using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Bower.Contracts;
using Bower.Core;
using Bower.Output.AmaSyslog;
using Bower.Packs;
using Bower.Redaction.Privacy;

namespace Bower.Collector;

/// <summary>
/// Collector configuration read once from environment variables and validated before the
/// host starts. Invalid or unsafe combinations fail fast instead of degrading silently.
/// </summary>
public sealed record CollectorSettings
{
    public const int MinimumIngestTokenLength = 32;
    public const int MaximumIngestTokenLength = 16_384;
    public const int MaximumBearerTokenLength = 16_384;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public required string ListenUrl { get; init; }

    public required string QueuePath { get; init; }

    public required string PolicyDirectory { get; init; }

    public required string CollectorId { get; init; }

    public string Version { get; init; } = BowerVersion.Current;

    public string Environment { get; init; } = "unknown";

    public long MaximumQueueBytes { get; init; } = 10L * 1024 * 1024 * 1024;

    /// <summary>How long acknowledged events stay in the queue for duplicate detection.</summary>
    public TimeSpan DeliveredRetention { get; init; } = TimeSpan.FromDays(7);

    /// <summary>Opt-in dead-letter retention (BOWER_DEAD_LETTER_RETENTION_DAYS, 1–3650). Null disables dead-letter purging.</summary>
    public TimeSpan? DeadLetterRetention { get; init; }

    /// <summary>
    /// Acknowledged events younger than this are kept even under storage pressure
    /// (BOWER_QUEUE_PRESSURE_RETENTION_MINUTES, default 60, at most the retention). Older
    /// acknowledged events are purged early, oldest first, when queue pages or free disk
    /// space run low; that only shortens duplicate detection.
    /// </summary>
    public TimeSpan PressureRetentionFloor { get; init; } = TimeSpan.FromHours(1);

    public string? IngestToken { get; init; }

    /// <summary>Metadata-only string representation; never emits IngestToken or secret paths/values.</summary>
    public override string ToString() =>
        $"CollectorSettings {{ CollectorId = {CollectorId}, Environment = {Environment}, OutputType = {OutputType}, ListenUrl = {ListenUrl}, IngestToken = {(string.IsNullOrEmpty(IngestToken) ? "<unset>" : "<redacted>")} }}";

    /// <summary>One revocable credential per producer: lines of "&lt;producer&gt; sha256:&lt;hex&gt;".</summary>
    public string? IngestTokensFile { get; init; }

    public string? ProducerScopesFile { get; init; }

    /// <summary>Inline producer scopes for hosts without a mounted configuration file.</summary>
    public string? ProducerScopesJson { get; init; }

    /// <summary>Explicit legacy mode: every producer belongs to one trusted domain.</summary>
    public bool SingleTrustDomain { get; init; }

    /// <summary>Signed .bowerpack archives to load policies and privacy profile from.</summary>
    public IReadOnlyList<string> Packs { get; init; } = [];

    /// <summary>PEM public keys trusted to sign packs.</summary>
    public IReadOnlyList<string> PackTrustedKeyFiles { get; init; } = [];

    public string? PrivacyProfilePath { get; init; }

    /// <summary>
    /// <c>local</c> (default): BOWER_PRIVACY_PROFILE, one pack profile or the built-in default.
    /// <c>management</c>: the signed version assigned in the management API (cached locally).
    /// </summary>
    public string PrivacyProfileSource { get; init; } = PrivacyProfileSources.Local;

    /// <summary>PEM public keys trusted to sign managed privacy profiles.</summary>
    public IReadOnlyList<string> ManagedPrivacyTrustedKeyFiles { get; init; } = [];

    /// <summary>Cache directory for the managed privacy profile; null means next to the queue database.</summary>
    public string? ManagedPrivacyDirectory { get; init; }

    /// <summary>
    /// BOWER_MANAGED_PRIVACY_ALLOW_DEFAULT=true: accept events under the built-in default
    /// privacy profile before the first managed sync resolves. Off by default: a management
    /// mode collector without a verified cache refuses ingest (503) until then.
    /// </summary>
    public bool ManagedPrivacyAllowDefault { get; init; }

    public bool UsesManagedPrivacyProfile =>
        string.Equals(PrivacyProfileSource, PrivacyProfileSources.Management, StringComparison.Ordinal);

    /// <summary>Resolved managed privacy profile cache directory.</summary>
    public string ManagedPrivacyCacheDirectory =>
        ManagedPrivacyDirectory
        ?? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(QueuePath)) ?? ".", "managed-privacy");

    public string? PrivacyHmacKeyFile { get; init; }

    public string PrivacyHmacKeyId { get; init; } = "k1";

    public bool AllowUnauthenticatedIngest { get; init; }

    public int IngestRequestsPerSecond { get; init; } = 500;

    public int MaximumDeliveryAttempts { get; init; } = 20;

    public TimeSpan DeliveryLeaseDuration { get; init; } = TimeSpan.FromMinutes(5);

    public TimeSpan DeliveryTimeout { get; init; } = TimeSpan.FromMinutes(4);

    /// <summary>
    /// Free-space watermarks for the queue volume (BOWER_STORAGE_WARNING_FREE_BYTES,
    /// BOWER_STORAGE_WARNING_FREE_PERCENT, BOWER_STORAGE_CRITICAL_FREE_BYTES,
    /// BOWER_STORAGE_CRITICAL_FREE_PERCENT). Defaults: warning below max(1 GiB, 10%),
    /// critical (new events refused) below max(256 MiB, 5%).
    /// </summary>
    public Bower.Persistence.StorageWatermarkOptions StorageWatermarks { get; init; } = new();

    public QueueDeliveryOptions DeliveryOptions() => new()
    {
        MaximumDeliveryAttempts = MaximumDeliveryAttempts,
        LeaseDuration = DeliveryLeaseDuration,
        DeliveryTimeout = DeliveryTimeout
    };

    public string OutputType { get; init; } = "none";

    /// <summary>BOWER_HTTP_* settings (BOWER_OUTPUT=http); null when none is set.</summary>
    public HttpOutputSettings? HttpOutput { get; init; }

    public string AmaSpoolPath { get; init; } = Path.Combine(AppContext.BaseDirectory, "spool");

    /// <summary>BOWER_AMA_SYSLOG_SOCKET: the local syslog daemon's datagram socket (BOWER_OUTPUT=ama-syslog).</summary>
    public string AmaSyslogSocket { get; init; } = "/dev/log";

    /// <summary>
    /// BOWER_AMA_SYSLOG_FACILITY: <c>local0</c> to <c>local7</c> (numbers 16 to 23 also
    /// accepted), <c>local4</c> by default. The collection rule's <c>facility</c> must match.
    /// Held as the facility number; null when the value was not one of those.
    /// </summary>
    public int? AmaSyslogFacility { get; init; } = 20;

    /// <summary>BOWER_AMA_SYSLOG_MAX_BYTES: whole datagram limit; keep it at least 512 below rsyslog's MaxMessageSize.</summary>
    public int AmaSyslogMaximumBytes { get; init; } = AmaSyslogOutputOptions.DefaultMaximumMessageBytes;

    /// <summary>BOWER_AMA_SYSLOG_BUSY_WAIT_SECONDS: how long one message may wait for a full daemon queue.</summary>
    public TimeSpan AmaSyslogBusyWait { get; init; } = AmaSyslogOutputOptions.DefaultBusyWait;

    public string StreamName { get; init; } = "Custom-BowerSecurity";

    public Uri? DceEndpoint { get; init; }

    public string? DcrImmutableId { get; init; }

    public AzureCredentialMode AzureCredential { get; init; } = AzureCredentialMode.ManagedIdentity;

    /// <summary>S3 output settings (BOWER_S3_*, BOWER_OUTPUT=s3); null when none is set.</summary>
    public Bower.Output.S3.S3OutputOptions? S3Output { get; init; }

    public string? AzureClientId { get; init; }

    public Uri? ManagementEndpoint { get; init; }

    /// <summary>JSON file of applications that must keep sending events (BOWER_SOURCE_EXPECTATIONS).</summary>
    public string? SourceExpectationsPath { get; init; }

    /// <summary>Directory for the verifiable long-term archive (BOWER_ARCHIVE_PATH).</summary>
    public string? ArchivePath { get; init; }

    /// <summary>
    /// How often to queue a <c>collector_health</c> record (BOWER_HEALTH_RECORD_INTERVAL_SECONDS,
    /// 60-3600). Null (unset or 0) disables the record.
    /// </summary>
    public TimeSpan? HealthRecordInterval { get; init; }

    /// <summary>JSON file of syslog listeners and pack routes (BOWER_SYSLOG_CONFIG).</summary>
    public string? SyslogConfigPath { get; init; }

    /// <summary>JSON file of Windows Event Log subscriptions and pack parsers (BOWER_WINDOWS_EVENTLOG_CONFIG). Windows only.</summary>
    public string? WindowsEventLogConfigPath { get; init; }

    /// <summary>JSON file of security-selected local files and their pack routes (BOWER_FILE_CONFIG).</summary>
    public string? FileTailConfigPath { get; init; }

    /// <summary>JSON file of Microsoft cloud API inputs (Intune) and their pack routes (BOWER_MICROSOFT_CONFIG).</summary>
    public string? MicrosoftCloudConfigPath { get; init; }

    /// <summary>
    /// BOWER_POLICY_WATCH (default false): watch the policy directory, local privacy profile
    /// and configured signed pack files and hot-reload atomically on change.
    /// </summary>
    public bool PolicyWatchEnabled { get; init; }

    /// <summary>
    /// BOWER_POLICY_WATCH_DEBOUNCE_MS (default 500, range 100-30000): coalescing delay after
    /// a watched policy/pack file changes before validating and hot-reloading.
    /// </summary>
    public TimeSpan PolicyWatchDebounce { get; init; } = TimeSpan.FromMilliseconds(500);

    public string? ManagementScope { get; init; }

    /// <summary>
    /// Explicit HTTP(S) proxy for the management channel (BOWER_MANAGEMENT_PROXY). Unset: the
    /// runtime's standard HTTPS_PROXY, HTTP_PROXY and NO_PROXY variables apply.
    /// </summary>
    public Uri? ManagementProxy { get; init; }

    /// <summary>Proxy user name (BOWER_MANAGEMENT_PROXY_USERNAME); the password comes from a file.</summary>
    public string? ManagementProxyUsername { get; init; }

    /// <summary>File holding the proxy password (BOWER_MANAGEMENT_PROXY_PASSWORD_FILE). Never logged.</summary>
    public string? ManagementProxyPasswordFile { get; init; }

    /// <summary>
    /// PEM bundle of extra roots trusted for the management channel (BOWER_MANAGEMENT_CA_BUNDLE),
    /// for example a TLS-inspection proxy CA. Merged with the system roots; verification stays on.
    /// </summary>
    public string? ManagementCaBundle { get; init; }

    /// <summary>PEM public keys trusted to sign management commands (BOWER_MANAGEMENT_COMMAND_TRUSTED_KEYS).</summary>
    public IReadOnlyList<string> ManagementCommandTrustedKeyFiles { get; init; } = [];

    /// <summary>
    /// How the collector authenticates to management (BOWER_MANAGEMENT_AUTH): <c>entra</c>
    /// (default, a machine token for BOWER_MANAGEMENT_SCOPE) or <c>enrolment</c> (a one-time
    /// token exchanged for a key-bound credential, for hosts without an Azure identity).
    /// </summary>
    public string ManagementAuthentication { get; init; } = ManagementAuthenticationModes.Entra;

    /// <summary>
    /// File holding a one-time enrolment token (BOWER_MANAGEMENT_ENROLMENT_TOKEN_FILE). Read
    /// only to enrol; the token is never stored, logged or reported. A new token in the file
    /// re-enrols the collector, which returns it to Pending.
    /// </summary>
    public string? ManagementEnrolmentTokenFile { get; init; }

    /// <summary>BOWER_TAP_ENABLED (default true): serve <c>GET /v1/tap</c> for <c>bower tap</c>.</summary>
    public bool TapEnabled { get; init; } = true;

    /// <summary>BOWER_TAP_MAX_SESSIONS: concurrent tap sessions (1-16, default 2).</summary>
    public int TapMaximumSessions { get; init; } = 2;

    /// <summary>BOWER_TAP_MAX_EVENTS_PER_SECOND: frames per second per session (1-1000, default 20).</summary>
    public int TapMaximumEventsPerSecond { get; init; } = 20;

    /// <summary>BOWER_TAP_MAX_DURATION_SECONDS: longest session (1-3600, default 300).</summary>
    public int TapMaximumDurationSeconds { get; init; } = 300;

    /// <summary>BOWER_TAP_MAX_EVENTS: most frames per session (1-10000, default 1000).</summary>
    public int TapMaximumEvents { get; init; } = 1000;

    /// <summary>BOWER_TAP_MAX_EVENT_BYTES: larger accepted events show metadata only (1024-1048576, default 16384).</summary>
    public int TapMaximumEventBytes { get; init; } = 16_384;

    /// <summary>
    /// BOWER_TAP_PRODUCERS: tokens-file producer ids allowed to tap besides the shared
    /// BOWER_INGEST_TOKEN ("default"). Producer credentials cannot tap unless listed.
    /// </summary>
    public IReadOnlyList<string> TapProducers { get; init; } = [];

    /// <summary>
    /// BOWER_ORIGIN_PRODUCERS: tokens-file producer ids trusted to report where an event came
    /// from (the cloud forwarder's X-Bower-Origin header: CloudWatch Logs log group and stream).
    /// Any other producer's header is ignored, so an application cannot choose its own origin.
    /// Empty by default: no producer is trusted.
    /// </summary>
    public IReadOnlyList<string> OriginProducers { get; init; } = [];

    public EventTapOptions TapOptions() => new()
    {
        Enabled = TapEnabled,
        MaximumSessions = TapMaximumSessions,
        MaximumEventsPerSecond = TapMaximumEventsPerSecond,
        MaximumDuration = TimeSpan.FromSeconds(TapMaximumDurationSeconds),
        MaximumEvents = TapMaximumEvents,
        MaximumEventBytes = TapMaximumEventBytes
    };

    /// <summary>
    /// Relay this collector delivers to (BOWER_RELAY_URL, BOWER_OUTPUT=relay): an https URL
    /// with no path, credentials or query. The connection uses mutual TLS.
    /// </summary>
    public Uri? RelayUrl { get; init; }

    /// <summary>PEM client certificate presented to the relay (BOWER_RELAY_CLIENT_CERTIFICATE_FILE).</summary>
    public string? RelayClientCertificateFile { get; init; }

    /// <summary>PEM private key of the client certificate (BOWER_RELAY_CLIENT_KEY_FILE). Never logged.</summary>
    public string? RelayClientKeyFile { get; init; }

    /// <summary>PEM roots trusted for the relay's server certificate (BOWER_RELAY_CA_BUNDLE), merged with the system roots.</summary>
    public string? RelayCaBundle { get; init; }

    /// <summary>
    /// BOWER_MANAGEMENT_VIA_RELAY=true: management traffic goes through the relay's management
    /// tunnel. TLS to management stays end to end, so the relay sees only ciphertext.
    /// </summary>
    public bool ManagementViaRelay { get; init; }

    /// <summary>
    /// Relay role (BOWER_RELAY_LISTEN_URL): an https listener for downstream collectors,
    /// separate from BOWER_LISTEN_URL and always mutual TLS.
    /// </summary>
    public Uri? RelayListenUrl { get; init; }

    /// <summary>PEM server certificate of the relay listener (BOWER_RELAY_CERTIFICATE_FILE).</summary>
    public string? RelayCertificateFile { get; init; }

    /// <summary>PEM private key of the relay listener certificate (BOWER_RELAY_KEY_FILE). Never logged.</summary>
    public string? RelayKeyFile { get; init; }

    /// <summary>JSON file of downstream collector ids and pinned client certificates (BOWER_RELAY_DOWNSTREAMS_FILE).</summary>
    public string? RelayDownstreamsFile { get; init; }

    /// <summary>
    /// BOWER_RELAY_MANAGEMENT_TUNNEL=true: downstream collectors may open a byte tunnel to this
    /// relay's own BOWER_MANAGEMENT_ENDPOINT, and nowhere else.
    /// </summary>
    public bool RelayManagementTunnel { get; init; }

    public bool IsRelay => RelayListenUrl is not null;

    /// <summary>
    /// Opt-in native Windows Event Forwarding HTTPS listener (BOWER_WEF_LISTEN_URL): a separate
    /// mutual-TLS listener accepting MS-WSMV / WS-Eventing push requests on Linux, macOS or Windows.
    /// </summary>
    public Uri? WefListenUrl { get; init; }

    /// <summary>PEM server certificate of the native WEF listener (BOWER_WEF_CERTIFICATE_FILE).</summary>
    public string? WefCertificateFile { get; init; }

    /// <summary>PEM private key of the native WEF listener certificate (BOWER_WEF_KEY_FILE). Never logged.</summary>
    public string? WefKeyFile { get; init; }

    /// <summary>PEM bundle of CA certificates trusted to issue WEF client certificates (BOWER_WEF_CLIENT_CA_BUNDLE).</summary>
    public string? WefClientCaBundle { get; init; }

    /// <summary>JSON file of WEF subscriptions and pack parsers (BOWER_WEF_CONFIG).</summary>
    public string? WefConfigPath { get; init; }

    public bool HasWefListener => WefListenUrl is not null;

    /// <summary>
    /// Deletes the enrolment token file once management has consumed or refused the token
    /// (BOWER_MANAGEMENT_ENROLMENT_TOKEN_REMOVE_AFTER_USE). The native installers set it so a
    /// pre-seeded token never stays on disk. Not part of the configuration hash.
    /// </summary>
    public bool ManagementEnrolmentTokenRemoveAfterUse { get; init; }

    public bool UsesEnrolment =>
        string.Equals(ManagementAuthentication, ManagementAuthenticationModes.Enrolment, StringComparison.Ordinal);

    /// <summary>Key-bound credential directory: <c>management-credential</c> next to the queue database.</summary>
    public string ManagementCredentialDirectory =>
        Path.Combine(Path.GetDirectoryName(Path.GetFullPath(QueuePath)) ?? ".", "management-credential");

    /// <summary>Durable command ledger directory: <c>management-commands</c> next to the queue database.</summary>
    public string ManagementCommandDirectory =>
        Path.Combine(Path.GetDirectoryName(Path.GetFullPath(QueuePath)) ?? ".", "management-commands");

    public bool IsLoopbackListener =>
        Uri.TryCreate(ListenUrl, UriKind.Absolute, out Uri? listen) && IsLoopback(listen.Host);

    public static CollectorSettings FromEnvironment(Func<string, string?>? read = null)
    {
        read ??= System.Environment.GetEnvironmentVariable;
        string collectorId = Blank(read("BOWER_COLLECTOR_ID")) ?? System.Environment.MachineName;
        string? tokenFile = Blank(read("BOWER_INGEST_TOKEN_FILE"));
        string? token = Blank(read("BOWER_INGEST_TOKEN"));
        if (tokenFile is not null)
        {
            token = ReadBoundedSecretFile(tokenFile, "BOWER_INGEST_TOKEN_FILE");
        }

        string? managementEndpoint = Blank(read("BOWER_MANAGEMENT_ENDPOINT"));
        string? dceEndpoint = Blank(read("BOWER_DCE_ENDPOINT"));
        CollectorSettings settings = new()
        {
            ListenUrl = Blank(read("BOWER_LISTEN_URL")) ?? "http://127.0.0.1:4319",
            QueuePath = Blank(read("BOWER_QUEUE_PATH"))
                ?? Path.Combine(AppContext.BaseDirectory, "data", "bower.db"),
            PolicyDirectory = Blank(read("BOWER_POLICY_DIRECTORY"))
                ?? Path.Combine(Directory.GetCurrentDirectory(), "policies", "default"),
            CollectorId = collectorId,
            Environment = Blank(read("BOWER_ENVIRONMENT")) ?? "unknown",
            MaximumQueueBytes = ReadInt64(read, "BOWER_QUEUE_MAX_BYTES", 10L * 1024 * 1024 * 1024),
            PressureRetentionFloor = ReadTimeSpanMinutes(read, "BOWER_QUEUE_PRESSURE_RETENTION_MINUTES", 60),
            DeliveredRetention = ReadTimeSpanHours(read, "BOWER_QUEUE_RETENTION_HOURS", 7 * 24),
            DeadLetterRetention = ReadOptionalDays(read, "BOWER_DEAD_LETTER_RETENTION_DAYS"),
            IngestToken = string.IsNullOrWhiteSpace(token) ? null : token,
            IngestTokensFile = Blank(read("BOWER_INGEST_TOKENS_FILE")),
            ProducerScopesFile = Blank(read("BOWER_PRODUCER_SCOPES_FILE")),
            ProducerScopesJson = Blank(read("BOWER_PRODUCER_SCOPES_JSON")),
            SingleTrustDomain = ReadBoolean(read, "BOWER_SINGLE_TRUST_DOMAIN"),
            Packs = SplitList(read("BOWER_PACKS")),
            PackTrustedKeyFiles = SplitList(read("BOWER_PACK_TRUSTED_KEYS")),
            PrivacyProfilePath = Blank(read("BOWER_PRIVACY_PROFILE")),
            PrivacyProfileSource = Blank(read("BOWER_PRIVACY_PROFILE_SOURCE"))?.Trim().ToLowerInvariant()
                ?? PrivacyProfileSources.Local,
            ManagedPrivacyTrustedKeyFiles = SplitList(read("BOWER_MANAGED_PRIVACY_TRUSTED_KEYS")),
            ManagedPrivacyDirectory = Blank(read("BOWER_MANAGED_PRIVACY_DIRECTORY")),
            ManagedPrivacyAllowDefault = ReadBoolean(read, "BOWER_MANAGED_PRIVACY_ALLOW_DEFAULT"),
            PrivacyHmacKeyFile = Blank(read("BOWER_PRIVACY_HMAC_KEY_FILE")),
            PrivacyHmacKeyId = Blank(read("BOWER_PRIVACY_HMAC_KEY_ID")) ?? "k1",
            AllowUnauthenticatedIngest = ReadBoolean(read, "BOWER_ALLOW_UNAUTHENTICATED_INGEST"),
            IngestRequestsPerSecond = ReadInt32(read, "BOWER_INGEST_RATE_PER_SECOND", 500),
            MaximumDeliveryAttempts = ReadInt32(read, "BOWER_MAX_DELIVERY_ATTEMPTS", 20),
            DeliveryLeaseDuration = ReadTimeSpanSeconds(read, "BOWER_DELIVERY_LEASE_SECONDS", 300),
            DeliveryTimeout = ReadTimeSpanSeconds(read, "BOWER_DELIVERY_TIMEOUT_SECONDS", 240),
            StorageWatermarks = new Bower.Persistence.StorageWatermarkOptions
            {
                WarningFreeBytes = ReadInt64(read, "BOWER_STORAGE_WARNING_FREE_BYTES", 1024L * 1024 * 1024),
                WarningFreePercent = ReadInt32(read, "BOWER_STORAGE_WARNING_FREE_PERCENT", 10),
                CriticalFreeBytes = ReadInt64(read, "BOWER_STORAGE_CRITICAL_FREE_BYTES", 256L * 1024 * 1024),
                CriticalFreePercent = ReadInt32(read, "BOWER_STORAGE_CRITICAL_FREE_PERCENT", 5)
            },
            OutputType = (Blank(read("BOWER_OUTPUT")) ?? "none").Trim().ToLowerInvariant(),
            HttpOutput = HttpOutputSettings.FromEnvironment(read),
            AmaSpoolPath = Blank(read("BOWER_AMA_SPOOL_PATH"))
                ?? Path.Combine(AppContext.BaseDirectory, "spool"),
            AmaSyslogSocket = Blank(read("BOWER_AMA_SYSLOG_SOCKET")) ?? "/dev/log",
            AmaSyslogFacility = Blank(read("BOWER_AMA_SYSLOG_FACILITY")) is { } facility
                ? AmaSyslogOutputOptions.TryParseFacility(facility, out int number) ? number : null
                : 20,
            AmaSyslogMaximumBytes = ReadInt32(read, "BOWER_AMA_SYSLOG_MAX_BYTES", AmaSyslogOutputOptions.DefaultMaximumMessageBytes),
            AmaSyslogBusyWait = TimeSpan.FromSeconds(ReadInt32(read, "BOWER_AMA_SYSLOG_BUSY_WAIT_SECONDS", 2)),
            StreamName = Blank(read("BOWER_STREAM_NAME")) ?? "Custom-BowerSecurity",
            DceEndpoint = ReadUrl(dceEndpoint, "BOWER_DCE_ENDPOINT"),
            DcrImmutableId = Blank(read("BOWER_DCR_ID")),
            AzureCredential = ParseCredentialMode(read("BOWER_AZURE_CREDENTIAL")),
            AzureClientId = Blank(read("BOWER_AZURE_CLIENT_ID")),
            S3Output = Bower.Output.S3.S3OutputOptions.FromEnvironment(read, collectorId),
            ManagementEndpoint = ReadHttpOrHttpsUrl(managementEndpoint, "BOWER_MANAGEMENT_ENDPOINT"),
            ManagementScope = Blank(read("BOWER_MANAGEMENT_SCOPE")),
            ManagementProxy = ReadProxy(Blank(read("BOWER_MANAGEMENT_PROXY"))),
            ManagementProxyUsername = Blank(read("BOWER_MANAGEMENT_PROXY_USERNAME")),
            ManagementProxyPasswordFile = Blank(read("BOWER_MANAGEMENT_PROXY_PASSWORD_FILE")),
            ManagementCaBundle = Blank(read("BOWER_MANAGEMENT_CA_BUNDLE")),
            ManagementCommandTrustedKeyFiles = SplitList(read("BOWER_MANAGEMENT_COMMAND_TRUSTED_KEYS")),
            ManagementAuthentication = Blank(read("BOWER_MANAGEMENT_AUTH"))?.Trim().ToLowerInvariant()
                ?? ManagementAuthenticationModes.Entra,
            ManagementEnrolmentTokenFile = Blank(read("BOWER_MANAGEMENT_ENROLMENT_TOKEN_FILE")),
            RelayUrl = ReadUrl(Blank(read("BOWER_RELAY_URL")), "BOWER_RELAY_URL"),
            RelayClientCertificateFile = Blank(read("BOWER_RELAY_CLIENT_CERTIFICATE_FILE")),
            RelayClientKeyFile = Blank(read("BOWER_RELAY_CLIENT_KEY_FILE")),
            RelayCaBundle = Blank(read("BOWER_RELAY_CA_BUNDLE")),
            ManagementViaRelay = ReadBoolean(read, "BOWER_MANAGEMENT_VIA_RELAY"),
            RelayListenUrl = ReadUrl(Blank(read("BOWER_RELAY_LISTEN_URL")), "BOWER_RELAY_LISTEN_URL"),
            RelayCertificateFile = Blank(read("BOWER_RELAY_CERTIFICATE_FILE")),
            RelayKeyFile = Blank(read("BOWER_RELAY_KEY_FILE")),
            RelayDownstreamsFile = Blank(read("BOWER_RELAY_DOWNSTREAMS_FILE")),
            RelayManagementTunnel = ReadBoolean(read, "BOWER_RELAY_MANAGEMENT_TUNNEL"),
            WefListenUrl = ReadUrl(Blank(read("BOWER_WEF_LISTEN_URL")), "BOWER_WEF_LISTEN_URL"),
            WefCertificateFile = Blank(read("BOWER_WEF_CERTIFICATE_FILE")),
            WefKeyFile = Blank(read("BOWER_WEF_KEY_FILE")),
            WefClientCaBundle = Blank(read("BOWER_WEF_CLIENT_CA_BUNDLE")),
            WefConfigPath = Blank(read("BOWER_WEF_CONFIG")),
            ManagementEnrolmentTokenRemoveAfterUse = ReadBoolean(read, "BOWER_MANAGEMENT_ENROLMENT_TOKEN_REMOVE_AFTER_USE"),
            SourceExpectationsPath = Blank(read("BOWER_SOURCE_EXPECTATIONS")),
            ArchivePath = Blank(read("BOWER_ARCHIVE_PATH")),
            HealthRecordInterval = ReadOptionalTimeSpanSeconds(read, "BOWER_HEALTH_RECORD_INTERVAL_SECONDS"),
            SyslogConfigPath = Blank(read("BOWER_SYSLOG_CONFIG")),
            TapEnabled = ReadBoolean(read, "BOWER_TAP_ENABLED", true),
            TapMaximumSessions = ReadInt32(read, "BOWER_TAP_MAX_SESSIONS", 2),
            TapMaximumEventsPerSecond = ReadInt32(read, "BOWER_TAP_MAX_EVENTS_PER_SECOND", 20),
            TapMaximumDurationSeconds = ReadInt32(read, "BOWER_TAP_MAX_DURATION_SECONDS", 300),
            TapMaximumEvents = ReadInt32(read, "BOWER_TAP_MAX_EVENTS", 1000),
            TapMaximumEventBytes = ReadInt32(read, "BOWER_TAP_MAX_EVENT_BYTES", 16_384),
            TapProducers = SplitList(read("BOWER_TAP_PRODUCERS")),
            OriginProducers = SplitList(read("BOWER_ORIGIN_PRODUCERS")),
            WindowsEventLogConfigPath = Blank(read("BOWER_WINDOWS_EVENTLOG_CONFIG")),
            FileTailConfigPath = Blank(read("BOWER_FILE_CONFIG")),
            MicrosoftCloudConfigPath = Blank(read("BOWER_MICROSOFT_CONFIG")),
            PolicyWatchEnabled = ReadBoolean(read, "BOWER_POLICY_WATCH"),
            PolicyWatchDebounce = TimeSpan.FromMilliseconds(ReadInt32(read, "BOWER_POLICY_WATCH_DEBOUNCE_MS", 500))
        };
        settings.Validate();
        return settings;
    }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(ListenUrl)
            || ListenUrl.Any(char.IsControl)
            || HasUnpairedSurrogate(ListenUrl)
            || !Uri.TryCreate(ListenUrl, UriKind.Absolute, out Uri? listen)
            || listen.Scheme is not ("http" or "https")
            || !string.IsNullOrEmpty(listen.UserInfo)
            || !string.IsNullOrEmpty(listen.Query)
            || !string.IsNullOrEmpty(listen.Fragment))
        {
            throw new InvalidOperationException("BOWER_LISTEN_URL must be an absolute HTTP(S) URL without credentials, query or fragment.");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(CollectorId);
        if (CollectorId.Any(char.IsControl) || HasUnpairedSurrogate(CollectorId))
        {
            throw new InvalidOperationException("BOWER_COLLECTOR_ID must not contain control or unpaired surrogate characters.");
        }

        if (string.IsNullOrWhiteSpace(Environment) || Environment.Any(char.IsControl) || HasUnpairedSurrogate(Environment))
        {
            throw new InvalidOperationException("BOWER_ENVIRONMENT must be non-empty and must not contain control or unpaired surrogate characters.");
        }

        if (string.IsNullOrWhiteSpace(StreamName) || StreamName.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)) || HasUnpairedSurrogate(StreamName))
        {
            throw new InvalidOperationException("BOWER_STREAM_NAME must be non-empty and must not contain whitespace, control or unpaired surrogate characters.");
        }

        if (DcrImmutableId is not null && (DcrImmutableId.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)) || HasUnpairedSurrogate(DcrImmutableId)))
        {
            throw new InvalidOperationException("BOWER_DCR_ID must not contain whitespace, control or unpaired surrogate characters.");
        }

        if (string.IsNullOrWhiteSpace(PrivacyHmacKeyId)
            || PrivacyHmacKeyId.Length > 128
            || PrivacyHmacKeyId.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch) || ch == ':')
            || HasUnpairedSurrogate(PrivacyHmacKeyId))
        {
            throw new InvalidOperationException(
                "BOWER_PRIVACY_HMAC_KEY_ID must be 1-128 valid characters without colons, whitespace or control characters.");
        }

        if (!Enum.IsDefined(AzureCredential))
        {
            throw new InvalidOperationException(
                "BOWER_AZURE_CREDENTIAL must be managed-identity, workload-identity, environment or azure-cli.");
        }

        // App Service passes an unresolved Key Vault or App Configuration reference
        // literally, including when it is quoted or wrapped. Never accept that
        // predictable configuration string as a bearer credential.
        if (IngestToken is not null && ContainsSettingReference(IngestToken))
        {
            throw new InvalidOperationException(
                "BOWER_INGEST_TOKEN contains an unresolved Key Vault or App Configuration reference.");
        }

        if (IngestToken is not null && (IngestToken.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) || HasUnpairedSurrogate(IngestToken)))
        {
            throw new InvalidOperationException(
                "BOWER_INGEST_TOKEN must not contain whitespace, control or unpaired surrogate characters.");
        }

        if (IngestToken is not null && IngestToken.Length < MinimumIngestTokenLength)
        {
            throw new InvalidOperationException(
                $"BOWER_INGEST_TOKEN must contain at least {MinimumIngestTokenLength} characters.");
        }

        if (IngestToken is not null && IngestToken.Length > MaximumIngestTokenLength)
        {
            throw new InvalidOperationException(
                $"BOWER_INGEST_TOKEN must be at most {MaximumIngestTokenLength} characters.");
        }

        // Fail closed: a collector reachable from other hosts must authenticate producers.
        if (IngestToken is null && IngestTokensFile is null && !AllowUnauthenticatedIngest && !IsLoopbackListener)
        {
            throw new InvalidOperationException(
                "BOWER_LISTEN_URL is not loopback, so BOWER_INGEST_TOKEN, BOWER_INGEST_TOKEN_FILE " +
                "or BOWER_INGEST_TOKENS_FILE is required. Set BOWER_ALLOW_UNAUTHENTICATED_INGEST=true " +
                "only on an isolated network you control.");
        }

        if ((ProducerScopesFile is not null && ProducerScopesJson is not null)
            || (SingleTrustDomain && (ProducerScopesFile is not null || ProducerScopesJson is not null)))
        {
            throw new InvalidOperationException("Producer scopes file, inline scopes and single trust domain mode are mutually exclusive.");
        }

        if (Packs.Count > 0 && PackTrustedKeyFiles.Count == 0)
        {
            throw new InvalidOperationException(
                "BOWER_PACKS requires BOWER_PACK_TRUSTED_KEYS; packs are never loaded unverified.");
        }

        if (MaximumQueueBytes < 1_048_576)
        {
            throw new InvalidOperationException("BOWER_QUEUE_MAX_BYTES must be at least 1 MiB.");
        }

        if (DeliveredRetention < TimeSpan.FromHours(1) || DeliveredRetention > TimeSpan.FromDays(90))
        {
            throw new InvalidOperationException(
                "BOWER_QUEUE_RETENTION_HOURS must be between 1 and 2160.");
        }

        if (DeadLetterRetention is { } dlqRetention
            && (dlqRetention < TimeSpan.FromDays(1) || dlqRetention > TimeSpan.FromDays(3650)))
        {
            throw new InvalidOperationException(
                "BOWER_DEAD_LETTER_RETENTION_DAYS must be between 1 and 3650.");
        }

        if (PressureRetentionFloor < TimeSpan.FromMinutes(1) || PressureRetentionFloor > DeliveredRetention)
        {
            throw new InvalidOperationException(
                "BOWER_QUEUE_PRESSURE_RETENTION_MINUTES must be at least 1 and at most BOWER_QUEUE_RETENTION_HOURS.");
        }

        if (IngestRequestsPerSecond is < 1 or > 100_000)
        {
            throw new InvalidOperationException(
                "BOWER_INGEST_RATE_PER_SECOND must be between 1 and 100000.");
        }

        if (MaximumDeliveryAttempts is < 1 or > 1_000)
        {
            throw new InvalidOperationException(
                "BOWER_MAX_DELIVERY_ATTEMPTS must be between 1 and 1000.");
        }

        DeliveryOptions().Validate();
        StorageWatermarks.Validate();

        if (HealthRecordInterval is { } healthInterval
            && (healthInterval < TimeSpan.FromSeconds(60) || healthInterval > TimeSpan.FromHours(1)))
        {
            throw new InvalidOperationException(
                "BOWER_HEALTH_RECORD_INTERVAL_SECONDS must be 0 (off) or between 60 and 3600.");
        }

        if (PolicyWatchDebounce < TimeSpan.FromMilliseconds(100) || PolicyWatchDebounce > TimeSpan.FromSeconds(30))
        {
            throw new InvalidOperationException(
                "BOWER_POLICY_WATCH_DEBOUNCE_MS must be between 100 and 30000.");
        }

        if (OutputType is not ("none" or "ama-spool" or "azure-logs-ingestion" or "relay" or "s3" or "http" or "ama-syslog"))
        {
            throw new InvalidOperationException($"Unsupported BOWER_OUTPUT value: {OutputType}");
        }

        if (OutputType == "ama-syslog")
        {
            if (OperatingSystem.IsWindows())
            {
                // Windows has no datagram Unix sockets and no /dev/log.
                throw new InvalidOperationException(
                    "BOWER_OUTPUT=ama-syslog writes to a local syslog socket and runs on Linux only. On Windows use BOWER_OUTPUT=azure-logs-ingestion.");
            }

            if (AmaSyslogOutputOptions.SocketPathProblem(AmaSyslogSocket) is { } problem)
            {
                throw new InvalidOperationException($"BOWER_AMA_SYSLOG_SOCKET {problem}.");
            }

            if (AmaSyslogFacility is null)
            {
                throw new InvalidOperationException(
                    $"BOWER_AMA_SYSLOG_FACILITY must be one of {string.Join(", ", AmaSyslogOutputOptions.FacilityNames)} (or 16 to 23), the facilities the collection rule can collect.");
            }

            if (AmaSyslogMaximumBytes < AmaSyslogOutputOptions.MinimumMessageBytes
                || AmaSyslogMaximumBytes > AmaSyslogOutputOptions.MaximumMessageBytesLimit)
            {
                throw new InvalidOperationException(
                    $"BOWER_AMA_SYSLOG_MAX_BYTES must be between {AmaSyslogOutputOptions.MinimumMessageBytes} and {AmaSyslogOutputOptions.MaximumMessageBytesLimit}.");
            }

            // One message may wait this long, and the batch must still settle inside the
            // delivery timeout and lease: keep it well below BOWER_DELIVERY_TIMEOUT_SECONDS.
            if (AmaSyslogBusyWait < TimeSpan.FromSeconds(1)
                || AmaSyslogBusyWait > AmaSyslogOutputOptions.MaximumBusyWait
                || AmaSyslogBusyWait >= DeliveryTimeout)
            {
                throw new InvalidOperationException(
                    "BOWER_AMA_SYSLOG_BUSY_WAIT_SECONDS must be between 1 and 30 and below BOWER_DELIVERY_TIMEOUT_SECONDS.");
            }
        }

        if (OutputType == "azure-logs-ingestion"
            && (DceEndpoint is null || string.IsNullOrWhiteSpace(DcrImmutableId)))
        {
            throw new InvalidOperationException(
                "BOWER_DCE_ENDPOINT and BOWER_DCR_ID are required for azure-logs-ingestion.");
        }

        if (DceEndpoint is not null
            && (!DceEndpoint.IsAbsoluteUri
                || DceEndpoint.Scheme != Uri.UriSchemeHttps
                || string.IsNullOrEmpty(DceEndpoint.Host)
                || !string.IsNullOrEmpty(DceEndpoint.UserInfo)
                || !string.IsNullOrEmpty(DceEndpoint.Query)
                || !string.IsNullOrEmpty(DceEndpoint.Fragment)))
        {
            throw new InvalidOperationException(
                "BOWER_DCE_ENDPOINT must be an absolute https:// URL without credentials, query strings or fragments.");
        }

        if (OutputType == "s3" ? S3Output is null : S3Output is not null)
        {
            throw new InvalidOperationException(
                "BOWER_OUTPUT=s3 requires BOWER_S3_BUCKET and BOWER_S3_REGION, and BOWER_S3_* settings require BOWER_OUTPUT=s3.");
        }

        // The key segment is always the collector's own id.
        (S3Output is null ? null : S3Output with { CollectorId = CollectorId })?.Validate();

        if (ManagementAuthentication is not (ManagementAuthenticationModes.Entra or ManagementAuthenticationModes.Enrolment))
        {
            throw new InvalidOperationException("BOWER_MANAGEMENT_AUTH must be entra or enrolment.");
        }

        if (UsesEnrolment && ManagementEndpoint is null)
        {
            throw new InvalidOperationException("BOWER_MANAGEMENT_AUTH=enrolment requires BOWER_MANAGEMENT_ENDPOINT.");
        }

        if (ManagementEnrolmentTokenFile is not null && !UsesEnrolment)
        {
            throw new InvalidOperationException(
                "BOWER_MANAGEMENT_ENROLMENT_TOKEN_FILE requires BOWER_MANAGEMENT_AUTH=enrolment.");
        }

        if (ManagementEnrolmentTokenRemoveAfterUse && ManagementEnrolmentTokenFile is null)
        {
            throw new InvalidOperationException(
                "BOWER_MANAGEMENT_ENROLMENT_TOKEN_REMOVE_AFTER_USE requires BOWER_MANAGEMENT_ENROLMENT_TOKEN_FILE.");
        }

        if (ManagementEndpoint is not null)
        {
            if (!ManagementEndpoint.IsAbsoluteUri
                || ManagementEndpoint.Scheme is not ("http" or "https")
                || string.IsNullOrEmpty(ManagementEndpoint.Host)
                || !string.IsNullOrEmpty(ManagementEndpoint.UserInfo)
                || !string.IsNullOrEmpty(ManagementEndpoint.Query)
                || !string.IsNullOrEmpty(ManagementEndpoint.Fragment))
            {
                throw new InvalidOperationException(
                    "BOWER_MANAGEMENT_ENDPOINT must be an absolute http:// or https:// URL without credentials, query strings or fragments.");
            }

            if (!UsesEnrolment && string.IsNullOrWhiteSpace(ManagementScope))
            {
                throw new InvalidOperationException(
                    "BOWER_MANAGEMENT_SCOPE is required when BOWER_MANAGEMENT_ENDPOINT is set.");
            }

            // The heartbeat carries a bearer token or assertion; never send it in cleartext.
            if (ManagementEndpoint.Scheme != Uri.UriSchemeHttps && !IsLoopback(ManagementEndpoint.Host))
            {
                throw new InvalidOperationException(
                    "BOWER_MANAGEMENT_ENDPOINT must use HTTPS unless it targets loopback.");
            }
        }

        ValidateManagementConnection();
        ValidatePrivacyProfileSource();
        ValidateRelay();
        ValidateWef();
        HttpOutputSettings.Validate(OutputType, HttpOutput, CollectorId);
        ValidateTap();
    }

    private void ValidateTap()
    {
        static void Range(long value, long minimum, long maximum, string name)
        {
            if (value < minimum || value > maximum)
            {
                throw new InvalidOperationException(
                    string.Create(CultureInfo.InvariantCulture, $"{name} must be between {minimum} and {maximum}."));
            }
        }

        Range(TapMaximumSessions, 1, 16, "BOWER_TAP_MAX_SESSIONS");
        Range(TapMaximumEventsPerSecond, 1, 1_000, "BOWER_TAP_MAX_EVENTS_PER_SECOND");
        Range(TapMaximumDurationSeconds, 1, 3_600, "BOWER_TAP_MAX_DURATION_SECONDS");
        Range(TapMaximumEvents, 1, 10_000, "BOWER_TAP_MAX_EVENTS");
        Range(TapMaximumEventBytes, 1_024, 1_048_576, "BOWER_TAP_MAX_EVENT_BYTES");
        if (TapProducers.Any(producer => producer.Length is < 1 or > 64 || producer.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) || HasUnpairedSurrogate(producer)))
        {
            throw new InvalidOperationException("BOWER_TAP_PRODUCERS must list producer ids of 1 to 64 characters.");
        }

        if (OriginProducers.Any(producer => producer.Length is < 1 or > 64
            || producer.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
            || HasUnpairedSurrogate(producer)
            || producer is "anonymous"))
        {
            throw new InvalidOperationException(
                "BOWER_ORIGIN_PRODUCERS must list tokens-file producer ids of 1 to 64 characters; anonymous cannot be trusted.");
        }
    }

    /// <summary>
    /// Downstream (BOWER_OUTPUT=relay) and relay (BOWER_RELAY_LISTEN_URL) settings. One hop
    /// only: a relay never delivers to another relay.
    /// </summary>
    private void ValidateRelay()
    {
        bool relayOutput = string.Equals(OutputType, "relay", StringComparison.Ordinal);
        bool clientSettings = RelayUrl is not null || RelayClientCertificateFile is not null
            || RelayClientKeyFile is not null || RelayCaBundle is not null;
        if (clientSettings && !relayOutput)
        {
            throw new InvalidOperationException(
                "BOWER_RELAY_URL, BOWER_RELAY_CLIENT_CERTIFICATE_FILE, BOWER_RELAY_CLIENT_KEY_FILE and " +
                "BOWER_RELAY_CA_BUNDLE require BOWER_OUTPUT=relay.");
        }

        if (relayOutput)
        {
            if (RelayUrl is null || !IsValidHttpsOrigin(RelayUrl))
            {
                throw new InvalidOperationException(
                    "BOWER_OUTPUT=relay requires BOWER_RELAY_URL: an absolute https:// URL with a host and no " +
                    "credentials, path or query.");
            }

            if (RelayClientCertificateFile is null || RelayClientKeyFile is null)
            {
                throw new InvalidOperationException(
                    "BOWER_OUTPUT=relay requires BOWER_RELAY_CLIENT_CERTIFICATE_FILE and BOWER_RELAY_CLIENT_KEY_FILE: " +
                    "the relay accepts only pinned client certificates.");
            }
        }

        if (ManagementViaRelay)
        {
            if (!relayOutput || ManagementEndpoint is null)
            {
                throw new InvalidOperationException(
                    "BOWER_MANAGEMENT_VIA_RELAY requires BOWER_OUTPUT=relay and BOWER_MANAGEMENT_ENDPOINT.");
            }

            // An Entra token needs a route to Entra ID, which a collector behind a relay lacks.
            if (!UsesEnrolment)
            {
                throw new InvalidOperationException("BOWER_MANAGEMENT_VIA_RELAY requires BOWER_MANAGEMENT_AUTH=enrolment.");
            }

            if (ManagementProxy is not null)
            {
                throw new InvalidOperationException("BOWER_MANAGEMENT_VIA_RELAY cannot be combined with BOWER_MANAGEMENT_PROXY.");
            }
        }

        bool serverSettings = RelayCertificateFile is not null || RelayKeyFile is not null
            || RelayDownstreamsFile is not null || RelayManagementTunnel;
        if (serverSettings && RelayListenUrl is null)
        {
            throw new InvalidOperationException(
                "BOWER_RELAY_CERTIFICATE_FILE, BOWER_RELAY_KEY_FILE, BOWER_RELAY_DOWNSTREAMS_FILE and " +
                "BOWER_RELAY_MANAGEMENT_TUNNEL require BOWER_RELAY_LISTEN_URL.");
        }

        if (RelayListenUrl is null)
        {
            return;
        }

        if (!IsValidHttpsOrigin(RelayListenUrl) || RelayListenUrl.IsDefaultPort)
        {
            throw new InvalidOperationException(
                "BOWER_RELAY_LISTEN_URL must be an absolute https:// URL with an explicit port and no " +
                "credentials, path or query.");
        }

        if (RelayCertificateFile is null || RelayKeyFile is null || RelayDownstreamsFile is null)
        {
            throw new InvalidOperationException(
                "BOWER_RELAY_LISTEN_URL requires BOWER_RELAY_CERTIFICATE_FILE, BOWER_RELAY_KEY_FILE and " +
                "BOWER_RELAY_DOWNSTREAMS_FILE.");
        }

        if (relayOutput)
        {
            throw new InvalidOperationException(
                "A relay cannot use BOWER_OUTPUT=relay: relays deliver to the destination, one hop only.");
        }

        if (RelayManagementTunnel && ManagementEndpoint is null)
        {
            throw new InvalidOperationException("BOWER_RELAY_MANAGEMENT_TUNNEL requires BOWER_MANAGEMENT_ENDPOINT.");
        }

        // The tunnel opens a direct TCP connection to the management host.
        if (RelayManagementTunnel && ManagementProxy is not null)
        {
            throw new InvalidOperationException(
                "BOWER_RELAY_MANAGEMENT_TUNNEL connects directly and cannot be combined with BOWER_MANAGEMENT_PROXY.");
        }
    }

    private void ValidateWef()
    {
        bool companionSettings = WefCertificateFile is not null || WefKeyFile is not null
            || WefClientCaBundle is not null || WefConfigPath is not null;
        if (companionSettings && WefListenUrl is null)
        {
            throw new InvalidOperationException(
                "BOWER_WEF_CERTIFICATE_FILE, BOWER_WEF_KEY_FILE, BOWER_WEF_CLIENT_CA_BUNDLE and " +
                "BOWER_WEF_CONFIG require BOWER_WEF_LISTEN_URL.");
        }

        if (WefListenUrl is null)
        {
            return;
        }

        if (!IsValidHttpsOrigin(WefListenUrl) || WefListenUrl.IsDefaultPort)
        {
            throw new InvalidOperationException(
                "BOWER_WEF_LISTEN_URL must be an absolute https:// URL with an explicit port and no " +
                "credentials, path or query.");
        }

        if (WefCertificateFile is null || WefKeyFile is null || WefClientCaBundle is null || WefConfigPath is null)
        {
            throw new InvalidOperationException(
                "BOWER_WEF_LISTEN_URL requires BOWER_WEF_CERTIFICATE_FILE, BOWER_WEF_KEY_FILE, " +
                "BOWER_WEF_CLIENT_CA_BUNDLE and BOWER_WEF_CONFIG.");
        }
    }

    internal static bool IsValidHttpsOrigin(Uri url) =>
        url.IsAbsoluteUri
        && url.Scheme == Uri.UriSchemeHttps
        && !string.IsNullOrEmpty(url.Host)
        && string.IsNullOrEmpty(url.UserInfo)
        && url.AbsolutePath == "/"
        && string.IsNullOrEmpty(url.Query)
        && string.IsNullOrEmpty(url.Fragment);

    /// <summary>Proxy, CA bundle and command keys apply to the management channel only.</summary>
    private void ValidateManagementConnection()
    {
        bool connectionSettings = ManagementProxy is not null || ManagementProxyUsername is not null
            || ManagementProxyPasswordFile is not null || ManagementCaBundle is not null
            || ManagementCommandTrustedKeyFiles.Count > 0;
        if (connectionSettings && ManagementEndpoint is null)
        {
            throw new InvalidOperationException(
                "BOWER_MANAGEMENT_PROXY, BOWER_MANAGEMENT_CA_BUNDLE and BOWER_MANAGEMENT_COMMAND_TRUSTED_KEYS " +
                "require BOWER_MANAGEMENT_ENDPOINT.");
        }

        // Messages never echo the proxy URL: it may have been written with credentials.
        if (ManagementProxy is not null && !IsValidProxy(ManagementProxy))
        {
            throw new InvalidOperationException(
                "BOWER_MANAGEMENT_PROXY must be an absolute http:// or https:// URL with a host and no " +
                "credentials, path or query. Put credentials in BOWER_MANAGEMENT_PROXY_USERNAME and " +
                "BOWER_MANAGEMENT_PROXY_PASSWORD_FILE.");
        }

        if ((ManagementProxyUsername is null) != (ManagementProxyPasswordFile is null))
        {
            throw new InvalidOperationException(
                "BOWER_MANAGEMENT_PROXY_USERNAME and BOWER_MANAGEMENT_PROXY_PASSWORD_FILE must be set together.");
        }

        if (ManagementProxyUsername is not null && ManagementProxy is null)
        {
            throw new InvalidOperationException("BOWER_MANAGEMENT_PROXY_USERNAME requires BOWER_MANAGEMENT_PROXY.");
        }
    }

    internal static bool IsValidProxy(Uri proxy) =>
        proxy.IsAbsoluteUri
        && proxy.Scheme is "http" or "https"
        && !string.IsNullOrEmpty(proxy.Host)
        && string.IsNullOrEmpty(proxy.UserInfo)
        && proxy.AbsolutePath == "/"
        && string.IsNullOrEmpty(proxy.Query)
        && string.IsNullOrEmpty(proxy.Fragment);

    private void ValidatePrivacyProfileSource()
    {
        if (PrivacyProfileSource is not (PrivacyProfileSources.Local or PrivacyProfileSources.Management))
        {
            throw new InvalidOperationException("BOWER_PRIVACY_PROFILE_SOURCE must be local or management.");
        }

        if (!UsesManagedPrivacyProfile)
        {
            return;
        }

        if (ManagementEndpoint is null)
        {
            throw new InvalidOperationException(
                "BOWER_PRIVACY_PROFILE_SOURCE=management requires BOWER_MANAGEMENT_ENDPOINT and BOWER_MANAGEMENT_SCOPE.");
        }

        if (ManagedPrivacyTrustedKeyFiles.Count == 0)
        {
            throw new InvalidOperationException(
                "BOWER_PRIVACY_PROFILE_SOURCE=management requires BOWER_MANAGED_PRIVACY_TRUSTED_KEYS; " +
                "managed privacy profiles are never loaded unverified.");
        }

        if (PrivacyProfilePath is not null)
        {
            throw new InvalidOperationException(
                "BOWER_PRIVACY_PROFILE cannot be combined with BOWER_PRIVACY_PROFILE_SOURCE=management.");
        }
    }

    /// <summary>
    /// Hash of non-secret settings reported to management, so configuration drift is
    /// visible. Tokens, keys and mounted file contents are excluded; inline scopes
    /// participate in the hash without being exposed as configuration values.
    /// </summary>
    public string ConfigurationHash()
    {
        string material = string.Join(
            '\u001f',
            ListenUrl,
            OutputType,
            StreamName,
            DceEndpoint?.ToString() ?? string.Empty,
            DcrImmutableId ?? string.Empty,
            AzureCredential.ToString(),
            MaximumQueueBytes.ToString(CultureInfo.InvariantCulture),
            DeliveredRetention.TotalHours.ToString(CultureInfo.InvariantCulture),
            IngestRequestsPerSecond.ToString(CultureInfo.InvariantCulture),
            MaximumDeliveryAttempts.ToString(CultureInfo.InvariantCulture),
            (IngestToken is not null || IngestTokensFile is not null).ToString(),
            PrivacyHmacKeyId,
            SingleTrustDomain.ToString(),
            ProducerScopesFile ?? string.Empty);
        if (ProducerScopesJson is not null)
        {
            material += '\u001f' + "producer-scopes-json:" + ProducerScopesJson;
        }
        // Appended only when set so existing configuration hashes are unchanged.
        if (DeliveryLeaseDuration != TimeSpan.FromMinutes(5) || DeliveryTimeout != TimeSpan.FromMinutes(4))
        {
            material += '\u001f' + "delivery-lease-seconds:" + DeliveryLeaseDuration.TotalSeconds.ToString(CultureInfo.InvariantCulture)
                + '\u001f' + "delivery-timeout-seconds:" + DeliveryTimeout.TotalSeconds.ToString(CultureInfo.InvariantCulture);
        }

        if (SourceExpectationsPath is not null)
        {
            material += '\u001f' + "source-expectations:" + SourceExpectationsPath;
        }

        if (ArchivePath is not null)
        {
            material += '\u001f' + "archive:" + ArchivePath;
        }

        if (HealthRecordInterval is { } health)
        {
            material += '\u001f' + "health-record-seconds:" + health.TotalSeconds.ToString(CultureInfo.InvariantCulture);
        }

        if (SyslogConfigPath is not null)
        {
            material += '\u001f' + "syslog:" + SyslogConfigPath;
        }

        if (WindowsEventLogConfigPath is not null)
        {
            material += '\u001f' + "windows-eventlog:" + WindowsEventLogConfigPath;
        }

        if (FileTailConfigPath is not null)
        {
            material += '\u001f' + "file-tail:" + FileTailConfigPath;
        }

        if (MicrosoftCloudConfigPath is not null)
        {
            material += '\u001f' + "microsoft-cloud:" + MicrosoftCloudConfigPath;
        }

        if (PressureRetentionFloor != TimeSpan.FromHours(1))
        {
            material += '\u001f' + "pressure-retention-minutes:"
                + PressureRetentionFloor.TotalMinutes.ToString(CultureInfo.InvariantCulture);
        }

        if (DeadLetterRetention is { } dlqRetention)
        {
            material += '\u001f' + "dead-letter-retention-days:"
                + dlqRetention.TotalDays.ToString(CultureInfo.InvariantCulture);
        }

        if (StorageWatermarks != new Bower.Persistence.StorageWatermarkOptions())
        {
            material += '\u001f' + "storage-watermarks:"
                + string.Join(',',
                    StorageWatermarks.WarningFreeBytes.ToString(CultureInfo.InvariantCulture),
                    StorageWatermarks.WarningFreePercent.ToString(CultureInfo.InvariantCulture),
                    StorageWatermarks.CriticalFreeBytes.ToString(CultureInfo.InvariantCulture),
                    StorageWatermarks.CriticalFreePercent.ToString(CultureInfo.InvariantCulture));
        }

        if (UsesManagedPrivacyProfile)
        {
            // Appended only in management mode so existing local configuration hashes are unchanged.
            material += '\u001f' + "privacy-source:" + PrivacyProfileSource
                + '\u001f' + "privacy-allow-default:" + ManagedPrivacyAllowDefault.ToString();
        }

        // Appended only when set so existing configuration hashes are unchanged. The proxy
        // contributes scheme, host and port only; credentials never enter the hash.
        if (ManagementProxy is not null)
        {
            material += '\u001f' + "management-proxy:" + ManagementProxy.Scheme + "://" + ManagementProxy.Host
                + ":" + ManagementProxy.Port.ToString(CultureInfo.InvariantCulture)
                + '\u001f' + "management-proxy-auth:" + (ManagementProxyUsername is not null).ToString();
        }

        if (ManagementCaBundle is not null)
        {
            material += '\u001f' + "management-ca:" + ManagementCaBundle;
        }

        if (ManagementCommandTrustedKeyFiles.Count > 0)
        {
            material += '\u001f' + "management-commands:True";
        }

        if (UsesEnrolment)
        {
            material += '\u001f' + "management-auth:enrolment";
        }

        // Appended only when set so existing configuration hashes are unchanged. No credential
        // is configured for S3, so none can enter the hash.
        if (S3Output is not null)
        {
            material += '\u001f' + "s3:" + S3Output.HashMaterial();
        }

        // Relay settings, appended only when set. Hosts, ports and paths only, never file contents.
        if (RelayUrl is not null)
        {
            material += '\u001f' + "relay-url:" + RelayUrl.Host + ":" + RelayUrl.Port.ToString(CultureInfo.InvariantCulture)
                + '\u001f' + "relay-ca:" + (RelayCaBundle ?? string.Empty);
        }

        if (ManagementViaRelay)
        {
            material += '\u001f' + "management-via-relay:True";
        }

        if (RelayListenUrl is not null)
        {
            material += '\u001f' + "relay-listen:" + RelayListenUrl.Host + ":" + RelayListenUrl.Port.ToString(CultureInfo.InvariantCulture)
                + '\u001f' + "relay-downstreams:" + RelayDownstreamsFile
                + '\u001f' + "relay-tunnel:" + RelayManagementTunnel.ToString();
        }

        if (WefListenUrl is not null)
        {
            material += '\u001f' + "wef-listen:" + WefListenUrl.Host + ":" + WefListenUrl.Port.ToString(CultureInfo.InvariantCulture)
                + '\u001f' + "wef-config:" + WefConfigPath
                + '\u001f' + "wef-client-ca:" + WefClientCaBundle;
        }

        // HTTP output settings, appended only when set. Never the token.
        if (HttpOutput is not null)
        {
            material += '\u001f' + HttpOutput.HashMaterial();
        }

        return "sha256:" + Convert.ToHexStringLower(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(material)));
    }

    /// <summary>Policy, pack and privacy profile sources for <see cref="PolicyBundle.Load"/>.</summary>
    /// <param name="observeManaged">
    /// Management mode: receives the verified cached document (or null when there is none),
    /// read once with the bundle so the ingest gate and the active profile always agree.
    /// </param>
    public PolicyBundleSources PolicySources(Action<VerifiedManagedPrivacyProfile?>? observeManaged = null) => new()
    {
        PolicyDirectory = PolicyDirectory,
        Packs = Packs,
        PackTrustedKeyFiles = PackTrustedKeyFiles,
        PrivacyProfilePath = PrivacyProfilePath,
        PrivacyHmacKeyFile = PrivacyHmacKeyFile,
        PrivacyHmacKeyId = PrivacyHmacKeyId,
        PrivacyProfileSource = PrivacyProfileSource,
        // A cached explicit clear resolves to the built-in default (null profile).
        ManagedPrivacyProfile = UsesManagedPrivacyProfile ? key => LoadManagedProfile(key, observeManaged) : null
    };

    private LoadedPrivacyProfile? LoadManagedProfile(byte[]? key, Action<VerifiedManagedPrivacyProfile?>? observe)
    {
        VerifiedManagedPrivacyProfile? cached = ManagedPrivacyProfileCache.LoadVerified(this, key);
        observe?.Invoke(cached);
        return cached?.Profile;
    }

    private static Uri? ReadProxy(string? value)
    {
        if (value is null)
        {
            return null;
        }

        // The value is never echoed: a proxy URL may carry credentials.
        return !value.Any(char.IsControl) && !HasUnpairedSurrogate(value) && Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? proxy)
            ? proxy
            : throw new InvalidOperationException("BOWER_MANAGEMENT_PROXY must be an absolute http:// or https:// URL.");
    }

    private static Uri? ReadUrl(string? value, string name)
    {
        if (value is null)
        {
            return null;
        }

        return !value.Any(char.IsControl) && !HasUnpairedSurrogate(value) && Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? url)
            ? url
            : throw new InvalidOperationException($"{name} must be an absolute https:// URL.");
    }

    private static Uri? ReadHttpOrHttpsUrl(string? value, string name)
    {
        if (value is null)
        {
            return null;
        }

        return !value.Any(char.IsControl) && !HasUnpairedSurrogate(value) && Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? url)
            ? url
            : throw new InvalidOperationException($"{name} must be an absolute http:// or https:// URL.");
    }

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

    internal static bool IsValidBearerToken(string? token) =>
        !string.IsNullOrWhiteSpace(token)
        && token.Length <= MaximumBearerTokenLength
        && !token.Any(static c => c < 0x21 || c > 0x7E);

    internal static string? ReadBoundedFileStrictUtf8(string path, int maximumBytes, bool clearBuffer = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (path.Any(char.IsControl) || HasUnpairedSurrogate(path))
        {
            throw new ArgumentException("File path must not contain control characters or unpaired surrogates.", nameof(path));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(maximumBytes);
        int rawLimit = maximumBytes <= int.MaxValue - 3 ? maximumBytes + 3 : int.MaxValue;
        using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] buffer = new byte[(int)Math.Min((long)rawLimit + 1, 8192)];
        using MemoryStream copy = new();
        try
        {
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (copy.Length + read > rawLimit)
                {
                    return null;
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

                if (span.Length > maximumBytes)
                {
                    return null;
                }

                return StrictUtf8.GetString(span);
            }
            finally
            {
                if (clearBuffer)
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
        }
        finally
        {
            if (clearBuffer)
            {
                CryptographicOperations.ZeroMemory(buffer);
                if (copy.TryGetBuffer(out ArraySegment<byte> segment) && segment.Array is not null)
                {
                    CryptographicOperations.ZeroMemory(segment.Array);
                }
            }
        }
    }

    private static string ReadBoundedSecretFile(string path, string settingName)
    {
        try
        {
            string? content = ReadBoundedFileStrictUtf8(path, 4096, clearBuffer: true);
            if (content is null)
            {
                throw new InvalidOperationException($"{settingName} must be at most 4096 bytes.");
            }

            return content.Trim();
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidOperationException($"{settingName} must be valid UTF-8.", exception);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new InvalidOperationException($"{settingName} must name an existing readable file.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new InvalidOperationException($"{settingName} must name a readable file.");
        }
    }

    private static TimeSpan ReadTimeSpanSeconds(Func<string, string?> read, string name, long fallback)
    {
        long seconds = ReadInt64(read, name, fallback);
        if (seconds < -365_000_000 || seconds > 365_000_000)
        {
            throw new InvalidOperationException($"{name} is out of range.");
        }

        return TimeSpan.FromSeconds(seconds);
    }

    private static TimeSpan? ReadOptionalTimeSpanSeconds(Func<string, string?> read, string name)
    {
        long seconds = ReadInt64(read, name, 0);
        if (seconds == 0)
        {
            return null;
        }

        if (seconds < -365_000_000 || seconds > 365_000_000)
        {
            throw new InvalidOperationException($"{name} is out of range.");
        }

        return TimeSpan.FromSeconds(seconds);
    }

    private static TimeSpan ReadTimeSpanMinutes(Func<string, string?> read, string name, long fallback)
    {
        long minutes = ReadInt64(read, name, fallback);
        if (minutes < -10_000_000 || minutes > 10_000_000)
        {
            throw new InvalidOperationException($"{name} is out of range.");
        }

        return TimeSpan.FromMinutes(minutes);
    }

    private static TimeSpan ReadTimeSpanHours(Func<string, string?> read, string name, long fallback)
    {
        long hours = ReadInt64(read, name, fallback);
        if (hours < -100_000 || hours > 100_000)
        {
            throw new InvalidOperationException($"{name} is out of range.");
        }

        return TimeSpan.FromHours(hours);
    }

    private static bool ReadBoolean(Func<string, string?> read, string name, bool fallback = false) =>
        Blank(read(name))?.Trim().ToLowerInvariant() switch
        {
            null => fallback,
            "false" => false,
            "true" => true,
            _ => throw new InvalidOperationException($"{name} must be true or false.")
        };

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    /// <summary>
    /// True when an App Service reference marker appears anywhere in the value. ASCII
    /// case folding only, so no culture or Unicode mapping can change the result.
    /// </summary>
    internal static bool ContainsSettingReference(string value)
    {
        foreach (string marker in (ReadOnlySpan<string>)["@Microsoft.KeyVault(", "@Microsoft.AppConfiguration("])
        {
            for (int start = 0; start + marker.Length <= value.Length; start++)
            {
                if (System.Text.Ascii.EqualsIgnoreCase(value.AsSpan(start, marker.Length), marker))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string[] SplitList(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? []
            : value.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    internal static bool IsLoopback(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(host.Trim('[', ']'), out IPAddress? address)
            && IPAddress.IsLoopback(address);
    }

    /// <summary>
    /// A 32-bit setting. Anything outside the 32-bit range is refused here, never narrowed:
    /// a cast from a 64-bit value would wrap 4294967316 to 20 and pass the range check.
    /// </summary>
    private static int ReadInt32(Func<string, string?> read, string name, int fallback)
    {
        string? value = read(name);
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            ? parsed
            : throw new InvalidOperationException($"{name} must be an integer between {int.MinValue} and {int.MaxValue}.");
    }

    private static TimeSpan? ReadOptionalDays(Func<string, string?> read, string name)
    {
        string? raw = Blank(read(name));
        if (raw is null)
        {
            return null;
        }

        if (!long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long days))
        {
            throw new InvalidOperationException($"{name} must be an integer number of days.");
        }

        if (days is < -365_000 or > 365_000)
        {
            throw new InvalidOperationException($"{name} must be between 1 and 3650.");
        }

        return days == 0 ? null : TimeSpan.FromDays(days);
    }

    private static long ReadInt64(Func<string, string?> read, string name, long fallback)
    {
        string? value = read(name);
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            ? parsed
            : throw new InvalidOperationException($"{name} must be an integer.");
    }

    private static AzureCredentialMode ParseCredentialMode(string? value) =>
        value?.Trim().ToLowerInvariant() switch
        {
            null or "" or "managed-identity" => AzureCredentialMode.ManagedIdentity,
            "workload-identity" => AzureCredentialMode.WorkloadIdentity,
            "environment" => AzureCredentialMode.Environment,
            "azure-cli" => AzureCredentialMode.AzureCli,
            _ => throw new InvalidOperationException(
                "BOWER_AZURE_CREDENTIAL must be managed-identity, workload-identity, environment or azure-cli.")
        };
}

/// <summary>BOWER_MANAGEMENT_AUTH values.</summary>
public static class ManagementAuthenticationModes
{
    public const string Entra = "entra";
    public const string Enrolment = "enrolment";
}

/// <summary>Values of BOWER_PRIVACY_PROFILE_SOURCE.</summary>
public static class PrivacyProfileSources
{
    public const string Local = "local";
    public const string Management = "management";
}

/// <summary>
/// Explicit Azure credential source. Production uses one least-privilege source instead of
/// probing every credential type the way <c>DefaultAzureCredential</c> does.
/// </summary>
public enum AzureCredentialMode
{
    ManagedIdentity,
    WorkloadIdentity,
    Environment,
    AzureCli
}
