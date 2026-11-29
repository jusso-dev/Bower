using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bower.Integrity;
using Microsoft.Data.Sqlite;

namespace Bower.Management.Api;

public sealed partial class ManagementStore
{
    private static readonly string[] AllowedOutputModes =
        ["ama-syslog", "ama-spool", "azure-logs-ingestion", "relay", "http", "s3"];

    private static readonly string[] AllowedSyslogFacilities =
        ["local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"];

    private static readonly string[] AllowedAgentTypes =
        ["docker", "cloud-aws", "cloud-gcp", "aws-host"];

    private static async Task InitializeEndpointControlsAsync(
        SqliteConnection connection,
        CancellationToken cancellationToken)
    {
        await ExecuteAsync(
            connection,
            """
            CREATE TABLE IF NOT EXISTS producer_scope_requests (
                id TEXT PRIMARY KEY,
                collector_id TEXT NULL,
                environment TEXT NOT NULL,
                producer TEXT NOT NULL,
                application_name TEXT NOT NULL,
                application_environment TEXT NOT NULL,
                tenant_id TEXT NULL,
                instance TEXT NULL,
                source_hostname TEXT NULL,
                source_ip TEXT NULL,
                source_port INTEGER NULL,
                pack_id TEXT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                author_object_id TEXT NOT NULL,
                author_name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                reviewer_object_id TEXT NULL,
                reviewer_name TEXT NULL,
                reviewed_at TEXT NULL,
                review_reason TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_producer_scopes_env_status
                ON producer_scope_requests(environment, status);

            CREATE TABLE IF NOT EXISTS collector_endpoint_configs (
                id TEXT PRIMARY KEY,
                collector_id TEXT NULL,
                environment TEXT NOT NULL,
                output_mode TEXT NOT NULL,
                ama_syslog_facility TEXT NULL,
                ama_syslog_max_bytes INTEGER NULL,
                ama_spool_path TEXT NULL,
                ingest_rate_per_minute INTEGER NULL,
                intake_paused INTEGER NOT NULL DEFAULT 0,
                heartbeat_interval_seconds INTEGER NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                config_hash TEXT NOT NULL,
                author_object_id TEXT NOT NULL,
                author_name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                reviewer_object_id TEXT NULL,
                reviewer_name TEXT NULL,
                reviewed_at TEXT NULL,
                review_reason TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_endpoint_configs_env_status
                ON collector_endpoint_configs(environment, status);

            CREATE TABLE IF NOT EXISTS agent_endpoints (
                id TEXT PRIMARY KEY,
                agent_type TEXT NOT NULL,
                hostname TEXT NOT NULL,
                environment TEXT NOT NULL,
                version TEXT NOT NULL,
                collector_url TEXT NOT NULL,
                desired_collector_url TEXT NULL,
                status TEXT NOT NULL,
                desired_paused INTEGER NOT NULL DEFAULT 0,
                principal_object_id TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                events_forwarded INTEGER NOT NULL DEFAULT 0,
                events_dropped INTEGER NOT NULL DEFAULT 0,
                last_error_code TEXT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_agent_endpoints_env
                ON agent_endpoints(environment, status);
            """,
            cancellationToken);
    }

    // =========================================================================
    // 1. Managed Producer Scopes & Dev-Team Onboarding
    // =========================================================================

    public async Task<ProducerScopeRecord> CreateProducerScopeAsync(
        ProducerScopeRequest request,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string environment = RequireBoundedText(request.Environment, 64, nameof(request.Environment));
        string producer = RequireBoundedText(request.Producer, 64, nameof(request.Producer));
        if (producer.Any(char.IsWhiteSpace))
        {
            throw new ArgumentException("Producer id must not contain whitespace.", nameof(request));
        }

        string appName = RequireBoundedText(request.ApplicationName, 128, nameof(request.ApplicationName));
        string appEnv = RequireBoundedText(request.ApplicationEnvironment, 64, nameof(request.ApplicationEnvironment));
        string reason = RequireBoundedText(request.Reason, 500, nameof(request.Reason));
        string? collectorId = OptionalBoundedText(request.CollectorId, 128, nameof(request.CollectorId));
        string? tenantId = OptionalBoundedText(request.TenantId, 128, nameof(request.TenantId));
        string? instance = OptionalBoundedText(request.Instance, 128, nameof(request.Instance));
        string? sourceHostname = OptionalBoundedText(request.SourceHostname, 256, nameof(request.SourceHostname));
        string? sourceIp = OptionalBoundedText(request.SourceIpAddress, 64, nameof(request.SourceIpAddress));
        string? packId = OptionalBoundedText(request.PackId, 128, nameof(request.PackId)) ?? "owasp-asvs-app-logging";
        if (request.SourcePort is < 1 or > 65535)
        {
            throw new ArgumentException("Source port must be between 1 and 65535.", nameof(request));
        }

        string id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO producer_scope_requests (
                id, collector_id, environment, producer, application_name, application_environment,
                tenant_id, instance, source_hostname, source_ip, source_port, pack_id,
                reason, status, author_object_id, author_name, created_at)
            VALUES (
                $id, $collector, $env, $producer, $app_name, $app_env,
                $tenant, $instance, $src_host, $src_ip, $src_port, $pack,
                $reason, 'Pending', $author_id, $author_name, $now);
            """,
            [
                ("$id", id),
                ("$collector", collectorId),
                ("$env", environment),
                ("$producer", producer),
                ("$app_name", appName),
                ("$app_env", appEnv),
                ("$tenant", tenantId),
                ("$instance", instance),
                ("$src_host", sourceHostname),
                ("$src_ip", sourceIp),
                ("$src_port", request.SourcePort),
                ("$pack", packId),
                ("$reason", reason),
                ("$author_id", actorObjectId),
                ("$author_name", actorName),
                ("$now", Format(now))
            ],
            cancellationToken);

        await InsertAuditAsync(
            connection, transaction, "producer-scope.requested", id, actorObjectId, actorName,
            now, cancellationToken, "producer-scope");
        await transaction.CommitAsync(cancellationToken);

        return new ProducerScopeRecord(
            id, collectorId, environment, producer, appName, appEnv, tenantId, instance,
            sourceHostname, sourceIp, request.SourcePort, packId, reason, "Pending",
            actorObjectId, actorName, now, null, null, null, null);
    }

    public async Task<List<ProducerScopeRecord>> ListProducerScopesAsync(
        string? environment,
        string? status,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand command = connection.CreateCommand();
        List<string> clauses = [];
        if (!string.IsNullOrWhiteSpace(environment))
        {
            clauses.Add("environment = $env");
            command.Parameters.AddWithValue("$env", environment.Trim());
        }

        if (!string.IsNullOrWhiteSpace(status))
        {
            clauses.Add("status = $status");
            command.Parameters.AddWithValue("$status", status.Trim());
        }

        string where = clauses.Count == 0 ? string.Empty : "WHERE " + string.Join(" AND ", clauses);
        command.CommandText = $"SELECT * FROM producer_scope_requests {where} ORDER BY created_at DESC LIMIT 500;";
        List<ProducerScopeRecord> records = [];
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            records.Add(ReadProducerScope(reader));
        }

        return records;
    }

    public async Task<ProducerScopeRecord?> ReviewProducerScopeAsync(
        string id,
        bool approve,
        string reason,
        string reviewerObjectId,
        string reviewerName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        string trimmedReason = RequireBoundedText(reason, 500, nameof(reason));
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        ProducerScopeRecord? existing = await ReadProducerScopeByIdAsync(connection, transaction, id, cancellationToken);
        if (existing is null)
        {
            return null;
        }

        if (existing.Status != "Pending")
        {
            throw new CollectorStateException(id, existing.Status);
        }

        if (approve && string.Equals(existing.AuthorObjectId, reviewerObjectId, StringComparison.Ordinal))
        {
            throw new SelfApprovalException("The requester cannot approve their own producer scope request.");
        }

        string nextStatus = approve ? "Approved" : "Rejected";
        await CommandAsync(
            connection,
            transaction,
            """
            UPDATE producer_scope_requests SET
                status = $status,
                reviewer_object_id = $rev_id,
                reviewer_name = $rev_name,
                reviewed_at = $now,
                review_reason = $reason
            WHERE id = $id;
            """,
            [
                ("$status", nextStatus),
                ("$rev_id", reviewerObjectId),
                ("$rev_name", reviewerName),
                ("$now", Format(now)),
                ("$reason", trimmedReason),
                ("$id", id)
            ],
            cancellationToken);

        await InsertAuditAsync(
            connection, transaction, approve ? "producer-scope.approved" : "producer-scope.rejected",
            id, reviewerObjectId, reviewerName, now, cancellationToken, "producer-scope");
        await transaction.CommitAsync(cancellationToken);

        return existing with
        {
            Status = nextStatus,
            ReviewerObjectId = reviewerObjectId,
            ReviewerName = reviewerName,
            ReviewedAt = now,
            ReviewReason = trimmedReason
        };
    }

    public async Task<ProducerScopeRecord?> RevokeProducerScopeAsync(
        string id,
        string reason,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        string trimmedReason = RequireBoundedText(reason, 500, nameof(reason));
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        ProducerScopeRecord? existing = await ReadProducerScopeByIdAsync(connection, transaction, id, cancellationToken);
        if (existing is null)
        {
            return null;
        }

        if (existing.Status is "Revoked" or "Rejected")
        {
            throw new CollectorStateException(id, existing.Status);
        }

        await CommandAsync(
            connection,
            transaction,
            """
            UPDATE producer_scope_requests SET
                status = 'Revoked',
                reviewer_object_id = $rev_id,
                reviewer_name = $rev_name,
                reviewed_at = $now,
                review_reason = $reason
            WHERE id = $id;
            """,
            [
                ("$rev_id", actorObjectId),
                ("$rev_name", actorName),
                ("$now", Format(now)),
                ("$reason", trimmedReason),
                ("$id", id)
            ],
            cancellationToken);

        await InsertAuditAsync(
            connection, transaction, "producer-scope.revoked",
            id, actorObjectId, actorName, now, cancellationToken, "producer-scope");
        await transaction.CommitAsync(cancellationToken);

        return existing with
        {
            Status = "Revoked",
            ReviewerObjectId = actorObjectId,
            ReviewerName = actorName,
            ReviewedAt = now,
            ReviewReason = trimmedReason
        };
    }

    public async Task<ProducerScopeOnboardingKit?> BuildProducerScopeOnboardingKitAsync(
        string id,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        ProducerScopeRecord? scope = await ReadProducerScopeByIdAsync(connection, null, id, cancellationToken);
        if (scope is null)
        {
            return null;
        }

        JsonObject item = BuildScopeJsonObject(scope);
        string scopeJson = new JsonArray(item).ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        string packId = scope.PackId ?? "owasp-asvs-app-logging";
        string collectorHint = scope.CollectorId is null
            ? $"Any active collector in environment '{scope.Environment}' (e.g. http://127.0.0.1:4319)"
            : $"Collector '{scope.CollectorId}' in environment '{scope.Environment}'";

        string dotNetSnippet =
            $$"""
            builder.Services.AddBower(options =>
            {
                options.Endpoint = Environment.GetEnvironmentVariable("BOWER_COLLECTOR_URL") ?? "http://127.0.0.1:4319";
                options.IngestToken = Environment.GetEnvironmentVariable("BOWER_INGEST_TOKEN");
                options.ApplicationName = "{{scope.ApplicationName}}";
                options.Environment = "{{scope.ApplicationEnvironment}}";
            });
            """;

        string curlSnippet =
            $$$"""
            curl -fsS -X POST "${BOWER_COLLECTOR_URL:-http://127.0.0.1:4319}/v1/events" \
              -H "Authorization: Bearer ${BOWER_INGEST_TOKEN}" \
              -H "Content-Type: application/json" \
              -d '{"schemaVersion":"1.0.0","eventId":"'"$(uuidgen)"'","timeGenerated":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","eventCategory":"authentication","eventType":"authentication_failure","eventAction":"authentication.attempt","eventResult":"failure","eventOutcomeReason":"InvalidCredentials","application":{"name":"{{{scope.ApplicationName}}}","environment":"{{{scope.ApplicationEnvironment}}}"},"actor":{"username":"canary@example.test"},"source":{"ipAddress":"192.0.2.10"},"request":{"correlationId":"onboarding-smoke-1"}}'
            """;

        return new ProducerScopeOnboardingKit(
            scope.Id,
            scope.Status,
            scope.Producer,
            scope.ApplicationName,
            scope.ApplicationEnvironment,
            packId,
            collectorHint,
            scopeJson,
            dotNetSnippet,
            curlSnippet);
    }

    public async Task<SignedProducerScopeDeployment?> BuildSignedProducerScopeDeploymentAsync(
        string collectorId,
        string principalObjectId,
        ManagementCommandSigner signer,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signer);
        await using SqliteConnection connection = await OpenAsync(cancellationToken);

        (string? status, string? boundPrincipal, string? environment) =
            await ReadCollectorIdentityAsync(connection, collectorId, cancellationToken);
        if (status is null)
        {
            return null;
        }

        if (!string.Equals(boundPrincipal, principalObjectId, StringComparison.Ordinal))
        {
            throw new CollectorIdentityConflictException(collectorId);
        }

        if (status != nameof(CollectorStatus.Active))
        {
            throw new CollectorStateException(collectorId, status);
        }

        List<ProducerScopeWireItem> scopes = [];
        JsonArray canonicalScopes = [];
        await using (SqliteCommand cmd = connection.CreateCommand())
        {
            cmd.CommandText = """
                SELECT * FROM producer_scope_requests
                WHERE status = 'Approved'
                  AND environment = $env
                  AND (collector_id IS NULL OR collector_id = $collector)
                ORDER BY producer ASC, application_name ASC, application_environment ASC, id ASC
                LIMIT 1024;
                """;
            cmd.Parameters.AddWithValue("$env", environment!);
            cmd.Parameters.AddWithValue("$collector", collectorId);
            await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                ProducerScopeRecord record = ReadProducerScope(reader);
                ProducerScopeWireSource? source = record.SourceHostname is not null
                    || record.SourceIpAddress is not null
                    || record.SourcePort is not null
                    ? new ProducerScopeWireSource(record.SourceHostname, record.SourceIpAddress, record.SourcePort)
                    : null;
                scopes.Add(new ProducerScopeWireItem(
                    record.Producer,
                    new ProducerScopeWireApplication(
                        record.ApplicationName,
                        record.ApplicationEnvironment,
                        record.TenantId,
                        record.Instance),
                    source));
                canonicalScopes.Add((JsonNode)BuildScopeJsonObject(record));
            }
        }

        string scopesHash = "sha256:" + Sha256Hex.Of(CanonicalJson.Bytes(canonicalScopes));
        string issued = ManagementCommandSigner.FormatTimestamp(now);
        string expires = ManagementCommandSigner.FormatTimestamp(now.AddHours(24));

        JsonObject signedPayload = new()
        {
            ["kind"] = SignedProducerScopeDeployment.CurrentKind,
            ["collectorId"] = collectorId,
            ["environment"] = environment!,
            ["issuedAt"] = issued,
            ["expiresAt"] = expires,
            ["scopesHash"] = scopesHash,
            ["scopes"] = canonicalScopes
        };

        DetachedSignature signature = signer.SignCanonical(signedPayload);
        return new SignedProducerScopeDeployment(
            SignedProducerScopeDeployment.CurrentKind,
            collectorId,
            environment!,
            issued,
            expires,
            scopesHash,
            scopes,
            signature);
    }

    // =========================================================================
    // 2. Managed Collector Endpoint & AMA Output Config
    // =========================================================================

    public async Task<CollectorEndpointConfigRecord> CreateEndpointConfigAsync(
        CollectorEndpointConfigRequest request,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string environment = RequireBoundedText(request.Environment, 64, nameof(request.Environment));
        string outputMode = RequireBoundedText(request.OutputMode, 64, nameof(request.OutputMode)).ToLowerInvariant();
        if (!AllowedOutputModes.Contains(outputMode, StringComparer.Ordinal))
        {
            throw new ArgumentException(
                $"OutputMode must be one of: {string.Join(", ", AllowedOutputModes)}.", nameof(request));
        }

        string reason = RequireBoundedText(request.Reason, 500, nameof(request.Reason));
        string? collectorId = OptionalBoundedText(request.CollectorId, 128, nameof(request.CollectorId));
        string? facility = OptionalBoundedText(request.AmaSyslogFacility, 16, nameof(request.AmaSyslogFacility))?.ToLowerInvariant();
        if (facility is not null && !AllowedSyslogFacilities.Contains(facility, StringComparer.Ordinal))
        {
            throw new ArgumentException("AmaSyslogFacility must be local0 through local7.", nameof(request));
        }

        if (request.AmaSyslogMaxBytes is < 1024 or > 65507)
        {
            throw new ArgumentException("AmaSyslogMaxBytes must be between 1024 and 65507.", nameof(request));
        }

        string? spoolPath = OptionalBoundedText(request.AmaSpoolPath, 256, nameof(request.AmaSpoolPath));
        if (spoolPath is not null && (spoolPath.Contains("..", StringComparison.Ordinal) || spoolPath.Any(char.IsControl)))
        {
            throw new ArgumentException("AmaSpoolPath must be a clean absolute path without '..'.", nameof(request));
        }

        if (request.IngestRatePerMinute is < 1 or > 100_000)
        {
            throw new ArgumentException("IngestRatePerMinute must be between 1 and 100000.", nameof(request));
        }

        if (request.HeartbeatIntervalSeconds is < 15 or > MaximumHeartbeatIntervalSeconds)
        {
            throw new ArgumentException(
                $"HeartbeatIntervalSeconds must be between 15 and {MaximumHeartbeatIntervalSeconds}.", nameof(request));
        }

        string id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        string configHash = "sha256:" + Sha256Hex.Of(CanonicalJson.Bytes(new JsonObject
        {
            ["collectorId"] = collectorId,
            ["environment"] = environment,
            ["outputMode"] = outputMode,
            ["amaSyslogFacility"] = facility,
            ["amaSyslogMaxBytes"] = request.AmaSyslogMaxBytes,
            ["amaSpoolPath"] = spoolPath,
            ["ingestRatePerMinute"] = request.IngestRatePerMinute,
            ["intakePaused"] = request.IntakePaused,
            ["heartbeatIntervalSeconds"] = request.HeartbeatIntervalSeconds
        }));

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO collector_endpoint_configs (
                id, collector_id, environment, output_mode, ama_syslog_facility,
                ama_syslog_max_bytes, ama_spool_path, ingest_rate_per_minute,
                intake_paused, heartbeat_interval_seconds, reason, status, config_hash,
                author_object_id, author_name, created_at)
            VALUES (
                $id, $collector, $env, $output, $facility,
                $max_bytes, $spool, $rate,
                $paused, $hb, $reason, 'Pending', $hash,
                $author_id, $author_name, $now);
            """,
            [
                ("$id", id),
                ("$collector", collectorId),
                ("$env", environment),
                ("$output", outputMode),
                ("$facility", facility),
                ("$max_bytes", request.AmaSyslogMaxBytes),
                ("$spool", spoolPath),
                ("$rate", request.IngestRatePerMinute),
                ("$paused", request.IntakePaused ? 1 : 0),
                ("$hb", request.HeartbeatIntervalSeconds),
                ("$reason", reason),
                ("$hash", configHash),
                ("$author_id", actorObjectId),
                ("$author_name", actorName),
                ("$now", Format(now))
            ],
            cancellationToken);

        await InsertAuditAsync(
            connection, transaction, "endpoint-config.requested", id, actorObjectId, actorName,
            now, cancellationToken, "endpoint-config");
        await transaction.CommitAsync(cancellationToken);

        return new CollectorEndpointConfigRecord(
            id, collectorId, environment, outputMode, facility, request.AmaSyslogMaxBytes,
            spoolPath, request.IngestRatePerMinute, request.IntakePaused, request.HeartbeatIntervalSeconds,
            reason, "Pending", configHash, actorObjectId, actorName, now, null, null, null, null);
    }

    public async Task<List<CollectorEndpointConfigRecord>> ListEndpointConfigsAsync(
        string? environment,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand cmd = connection.CreateCommand();
        if (!string.IsNullOrWhiteSpace(environment))
        {
            cmd.CommandText = "SELECT * FROM collector_endpoint_configs WHERE environment = $env ORDER BY created_at DESC LIMIT 250;";
            cmd.Parameters.AddWithValue("$env", environment.Trim());
        }
        else
        {
            cmd.CommandText = "SELECT * FROM collector_endpoint_configs ORDER BY created_at DESC LIMIT 250;";
        }

        List<CollectorEndpointConfigRecord> records = [];
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            records.Add(ReadEndpointConfig(reader));
        }

        return records;
    }

    public async Task<CollectorEndpointConfigRecord?> ReviewEndpointConfigAsync(
        string id,
        bool approve,
        string reason,
        string reviewerObjectId,
        string reviewerName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        string trimmedReason = RequireBoundedText(reason, 500, nameof(reason));
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        CollectorEndpointConfigRecord? existing = await ReadEndpointConfigByIdAsync(connection, transaction, id, cancellationToken);
        if (existing is null)
        {
            return null;
        }

        if (existing.Status != "Pending")
        {
            throw new CollectorStateException(id, existing.Status);
        }

        if (approve && string.Equals(existing.AuthorObjectId, reviewerObjectId, StringComparison.Ordinal))
        {
            throw new SelfApprovalException("The requester cannot approve their own endpoint configuration.");
        }

        if (approve)
        {
            // Supersede any previous approved config with the exact same scope.
            if (existing.CollectorId is null)
            {
                await CommandAsync(
                    connection,
                    transaction,
                    "UPDATE collector_endpoint_configs SET status = 'Superseded' WHERE status = 'Approved' AND environment = $env AND collector_id IS NULL;",
                    [("$env", existing.Environment)],
                    cancellationToken);
            }
            else
            {
                await CommandAsync(
                    connection,
                    transaction,
                    "UPDATE collector_endpoint_configs SET status = 'Superseded' WHERE status = 'Approved' AND environment = $env AND collector_id = $collector;",
                    [("$env", existing.Environment), ("$collector", existing.CollectorId)],
                    cancellationToken);
            }
        }

        string nextStatus = approve ? "Approved" : "Rejected";
        await CommandAsync(
            connection,
            transaction,
            """
            UPDATE collector_endpoint_configs SET
                status = $status,
                reviewer_object_id = $rev_id,
                reviewer_name = $rev_name,
                reviewed_at = $now,
                review_reason = $reason
            WHERE id = $id;
            """,
            [
                ("$status", nextStatus),
                ("$rev_id", reviewerObjectId),
                ("$rev_name", reviewerName),
                ("$now", Format(now)),
                ("$reason", trimmedReason),
                ("$id", id)
            ],
            cancellationToken);

        await InsertAuditAsync(
            connection, transaction, approve ? "endpoint-config.approved" : "endpoint-config.rejected",
            id, reviewerObjectId, reviewerName, now, cancellationToken, "endpoint-config");
        await transaction.CommitAsync(cancellationToken);

        return existing with
        {
            Status = nextStatus,
            ReviewerObjectId = reviewerObjectId,
            ReviewerName = reviewerName,
            ReviewedAt = now,
            ReviewReason = trimmedReason
        };
    }

    public async Task<SignedCollectorEndpointConfig?> BuildSignedEndpointConfigDeploymentAsync(
        string collectorId,
        string principalObjectId,
        ManagementCommandSigner signer,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signer);
        await using SqliteConnection connection = await OpenAsync(cancellationToken);

        (string? status, string? boundPrincipal, string? environment) =
            await ReadCollectorIdentityAsync(connection, collectorId, cancellationToken);
        if (status is null)
        {
            return null;
        }

        if (!string.Equals(boundPrincipal, principalObjectId, StringComparison.Ordinal))
        {
            throw new CollectorIdentityConflictException(collectorId);
        }

        if (status != nameof(CollectorStatus.Active))
        {
            throw new CollectorStateException(collectorId, status);
        }

        // Prefer collector-specific approved config, falling back to environment default.
        CollectorEndpointConfigRecord? active = null;
        await using (SqliteCommand cmd = connection.CreateCommand())
        {
            cmd.CommandText = """
                SELECT * FROM collector_endpoint_configs
                WHERE status = 'Approved'
                  AND environment = $env
                  AND (collector_id = $collector OR collector_id IS NULL)
                ORDER BY CASE WHEN collector_id = $collector THEN 0 ELSE 1 END, reviewed_at DESC
                LIMIT 1;
                """;
            cmd.Parameters.AddWithValue("$env", environment!);
            cmd.Parameters.AddWithValue("$collector", collectorId);
            await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                active = ReadEndpointConfig(reader);
            }
        }

        if (active is null)
        {
            return null;
        }

        string issued = ManagementCommandSigner.FormatTimestamp(now);
        string expires = ManagementCommandSigner.FormatTimestamp(now.AddHours(24));
        JsonObject payload = new()
        {
            ["kind"] = SignedCollectorEndpointConfig.CurrentKind,
            ["collectorId"] = collectorId,
            ["environment"] = environment!,
            ["configId"] = active.Id,
            ["configHash"] = active.ConfigHash,
            ["outputMode"] = active.OutputMode,
            ["amaSyslogFacility"] = active.AmaSyslogFacility,
            ["amaSyslogMaxBytes"] = active.AmaSyslogMaxBytes,
            ["amaSpoolPath"] = active.AmaSpoolPath,
            ["ingestRatePerMinute"] = active.IngestRatePerMinute,
            ["intakePaused"] = active.IntakePaused,
            ["heartbeatIntervalSeconds"] = active.HeartbeatIntervalSeconds,
            ["issuedAt"] = issued,
            ["expiresAt"] = expires
        };

        DetachedSignature signature = signer.SignCanonical(payload);
        return new SignedCollectorEndpointConfig(
            SignedCollectorEndpointConfig.CurrentKind,
            collectorId,
            environment!,
            active.Id,
            active.ConfigHash,
            active.OutputMode,
            active.AmaSyslogFacility,
            active.AmaSyslogMaxBytes,
            active.AmaSpoolPath,
            active.IngestRatePerMinute,
            active.IntakePaused,
            active.HeartbeatIntervalSeconds,
            issued,
            expires,
            signature);
    }

    public async Task<CollectorEndpointConfigEnvPreview?> BuildEndpointConfigEnvPreviewAsync(
        string id,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        CollectorEndpointConfigRecord? config = await ReadEndpointConfigByIdAsync(connection, null, id, cancellationToken);
        if (config is null)
        {
            return null;
        }

        StringBuilder sb = new();
        sb.AppendLine(CultureInfo.InvariantCulture, $"# Managed Bower collector endpoint config ({config.Id}, {config.ConfigHash})");
        sb.AppendLine(CultureInfo.InvariantCulture, $"BOWER_ENVIRONMENT={config.Environment}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"BOWER_OUTPUT={config.OutputMode}");
        if (config.AmaSyslogFacility is not null)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"BOWER_AMA_SYSLOG_FACILITY={config.AmaSyslogFacility}");
        }

        if (config.AmaSyslogMaxBytes is { } maxBytes)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"BOWER_AMA_SYSLOG_MAX_BYTES={maxBytes}");
        }

        if (config.AmaSpoolPath is not null)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"BOWER_AMA_SPOOL_PATH={config.AmaSpoolPath}");
        }

        if (config.IngestRatePerMinute is { } rate)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"BOWER_INGEST_RATE_PER_MINUTE={rate}");
        }

        if (config.HeartbeatIntervalSeconds is { } interval)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"BOWER_MANAGEMENT_HEARTBEAT_SECONDS={interval}");
        }

        return new CollectorEndpointConfigEnvPreview(config.Id, config.ConfigHash, sb.ToString());
    }

    // =========================================================================
    // 3. Agent Endpoint Registry & Controls
    // =========================================================================

    public async Task<AgentHeartbeatResponse> HeartbeatAgentAsync(
        AgentHeartbeatRequest request,
        string principalObjectId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string agentId = RequireBoundedText(request.AgentId, 128, nameof(request.AgentId));
        string agentType = RequireBoundedText(request.AgentType, 32, nameof(request.AgentType)).ToLowerInvariant();
        if (!AllowedAgentTypes.Contains(agentType, StringComparer.Ordinal))
        {
            throw new ArgumentException($"AgentType must be one of: {string.Join(", ", AllowedAgentTypes)}.", nameof(request));
        }

        string hostname = RequireBoundedText(request.Hostname, 256, nameof(request.Hostname));
        string environment = RequireBoundedText(request.Environment, 64, nameof(request.Environment));
        string version = RequireBoundedText(request.Version, 64, nameof(request.Version));
        string collectorUrl = ValidateCollectorTargetUrl(request.CollectorUrl);
        string? lastError = OptionalBoundedText(request.LastErrorCode, 128, nameof(request.LastErrorCode));
        if (request.EventsForwarded < 0 || request.EventsDropped < 0)
        {
            throw new ArgumentException("Agent event counters must be non-negative.", nameof(request));
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        string? existingStatus = null;
        string? boundPrincipal = null;
        string? desiredCollectorUrl = null;
        bool desiredPaused = false;
        await using (SqliteCommand select = connection.CreateCommand())
        {
            select.Transaction = transaction;
            select.CommandText = "SELECT status, principal_object_id, desired_collector_url, desired_paused FROM agent_endpoints WHERE id = $id;";
            select.Parameters.AddWithValue("$id", agentId);
            await using SqliteDataReader reader = await select.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                existingStatus = reader.GetString(0);
                boundPrincipal = reader.GetString(1);
                desiredCollectorUrl = reader.IsDBNull(2) ? null : reader.GetString(2);
                desiredPaused = reader.GetInt64(3) != 0;
            }
        }

        if (boundPrincipal is not null && !string.Equals(boundPrincipal, principalObjectId, StringComparison.Ordinal))
        {
            throw new CollectorIdentityConflictException(agentId);
        }

        string nextStatus = existingStatus switch
        {
            null => "Pending",
            "Approved" => "Active",
            _ => existingStatus
        };

        await CommandAsync(
            connection,
            transaction,
            """
            INSERT INTO agent_endpoints (
                id, agent_type, hostname, environment, version, collector_url,
                status, desired_paused, principal_object_id, first_seen_at, last_seen_at,
                events_forwarded, events_dropped, last_error_code)
            VALUES (
                $id, $type, $host, $env, $ver, $url,
                $status, 0, $principal, $now, $now,
                $forwarded, $dropped, $err)
            ON CONFLICT(id) DO UPDATE SET
                agent_type = excluded.agent_type,
                hostname = excluded.hostname,
                environment = excluded.environment,
                version = excluded.version,
                collector_url = excluded.collector_url,
                status = $status,
                last_seen_at = excluded.last_seen_at,
                events_forwarded = excluded.events_forwarded,
                events_dropped = excluded.events_dropped,
                last_error_code = excluded.last_error_code;
            """,
            [
                ("$id", agentId),
                ("$type", agentType),
                ("$host", hostname),
                ("$env", environment),
                ("$ver", version),
                ("$url", collectorUrl),
                ("$status", nextStatus),
                ("$principal", principalObjectId),
                ("$now", Format(now)),
                ("$forwarded", request.EventsForwarded),
                ("$dropped", request.EventsDropped),
                ("$err", lastError)
            ],
            cancellationToken);

        if (existingStatus is null)
        {
            await InsertAuditAsync(
                connection, transaction, "agent.registered", agentId, principalObjectId, hostname,
                now, cancellationToken, "agent");
        }

        await transaction.CommitAsync(cancellationToken);
        bool paused = desiredPaused || nextStatus is "Suspended" or "Revoked" or "Pending";
        return new AgentHeartbeatResponse(agentId, nextStatus, desiredCollectorUrl, paused);
    }

    public async Task<List<AgentEndpointRecord>> ListAgentsAsync(
        string? environment,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand cmd = connection.CreateCommand();
        if (!string.IsNullOrWhiteSpace(environment))
        {
            cmd.CommandText = "SELECT * FROM agent_endpoints WHERE environment = $env ORDER BY last_seen_at DESC LIMIT 500;";
            cmd.Parameters.AddWithValue("$env", environment.Trim());
        }
        else
        {
            cmd.CommandText = "SELECT * FROM agent_endpoints ORDER BY last_seen_at DESC LIMIT 500;";
        }

        List<AgentEndpointRecord> records = [];
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            records.Add(ReadAgentEndpoint(reader));
        }

        return records;
    }

    public async Task<AgentEndpointRecord?> DecideAgentAsync(
        string agentId,
        string action,
        string reason,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        _ = RequireBoundedText(reason, 500, nameof(reason));
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        AgentEndpointRecord? existing = await ReadAgentByIdAsync(connection, transaction, agentId, cancellationToken);
        if (existing is null)
        {
            return null;
        }

        (string nextStatus, bool nextPaused) = action switch
        {
            "approve" when existing.Status == "Pending" => ("Approved", false),
            "suspend" when existing.Status is "Approved" or "Active" => ("Suspended", true),
            "reinstate" when existing.Status == "Suspended" => ("Approved", false),
            "revoke" when existing.Status != "Revoked" => ("Revoked", true),
            "pause" when existing.Status is "Approved" or "Active" => (existing.Status, true),
            "resume" when existing.Status is "Approved" or "Active" => (existing.Status, false),
            _ => throw new CollectorStateException(agentId, existing.Status)
        };

        await CommandAsync(
            connection,
            transaction,
            "UPDATE agent_endpoints SET status = $status, desired_paused = $paused WHERE id = $id;",
            [("$status", nextStatus), ("$paused", nextPaused ? 1 : 0), ("$id", agentId)],
            cancellationToken);

        await InsertAuditAsync(
            connection, transaction, $"agent.{action}", agentId, actorObjectId, actorName,
            now, cancellationToken, "agent");
        await transaction.CommitAsync(cancellationToken);

        return existing with { Status = nextStatus, DesiredPaused = nextPaused };
    }

    public async Task<AgentEndpointRecord?> AssignAgentTargetAsync(
        string agentId,
        string collectorUrl,
        string reason,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        string validatedUrl = ValidateCollectorTargetUrl(collectorUrl);
        _ = RequireBoundedText(reason, 500, nameof(reason));
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);

        AgentEndpointRecord? existing = await ReadAgentByIdAsync(connection, transaction, agentId, cancellationToken);
        if (existing is null)
        {
            return null;
        }

        if (existing.Status == "Revoked")
        {
            throw new CollectorStateException(agentId, existing.Status);
        }

        await CommandAsync(
            connection,
            transaction,
            "UPDATE agent_endpoints SET desired_collector_url = $url WHERE id = $id;",
            [("$url", validatedUrl), ("$id", agentId)],
            cancellationToken);

        await InsertAuditAsync(
            connection, transaction, "agent.target-assigned", agentId, actorObjectId, actorName,
            now, cancellationToken, "agent");
        await transaction.CommitAsync(cancellationToken);

        return existing with { DesiredCollectorUrl = validatedUrl };
    }

    // =========================================================================
    // 4. Fleet / Environment Bulk Actions
    // =========================================================================

    public async Task<FleetBulkActionResult> BulkIssueCommandAsync(
        FleetBulkCommandRequest request,
        ManagementCommandSigner signer,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(signer);
        if (!CollectorCommandTypes.All.Contains(request.Command, StringComparer.Ordinal))
        {
            throw new ArgumentException("Unknown command.", nameof(request));
        }

        string reason = RequireBoundedText(request.Reason, 500, nameof(request.Reason));
        int lifetime = request.LifetimeMinutes ?? DefaultCommandLifetimeMinutes;
        if (lifetime is < 1 or > MaximumCommandLifetimeMinutes)
        {
            throw new ArgumentException("Command lifetime must be 1–60 minutes.", nameof(request));
        }

        IReadOnlyList<string> targetIds = await ResolveBulkTargetsAsync(
            request.Environment, request.CollectorIds, request.MaxCollectors, cancellationToken);

        List<FleetBulkItemResult> results = new(targetIds.Count);
        int succeeded = 0;
        foreach (string collectorId in targetIds)
        {
            try
            {
                CollectorCommandRecord? issued = await IssueCommandAsync(
                    collectorId, request.Command, reason, lifetime, signer,
                    actorObjectId, actorName, now, cancellationToken);
                if (issued is null)
                {
                    results.Add(new FleetBulkItemResult(collectorId, "skipped", "not-found"));
                }
                else
                {
                    succeeded++;
                    results.Add(new FleetBulkItemResult(collectorId, "issued", issued.Id));
                }
            }
            catch (CollectorStateException)
            {
                results.Add(new FleetBulkItemResult(collectorId, "skipped", "not-active"));
            }
            catch (CollectorCommandCapabilityException)
            {
                results.Add(new FleetBulkItemResult(collectorId, "skipped", "unsupported-capability"));
            }
            catch (CollectorCommandLimitException)
            {
                results.Add(new FleetBulkItemResult(collectorId, "skipped", "command-limit-reached"));
            }
        }

        await WriteBulkAuditAsync(
            $"fleet.bulk-command:{request.Command}",
            request.Environment ?? "explicit-list",
            actorObjectId, actorName, now, cancellationToken);

        return new FleetBulkActionResult(
            $"command:{request.Command}",
            targetIds.Count,
            succeeded,
            targetIds.Count - succeeded,
            results);
    }

    public async Task<FleetBulkActionResult> BulkAssignPolicyAsync(
        FleetBulkPolicyRequest request,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string policyHash = RequireBoundedText(request.PolicyHash, 256, nameof(request.PolicyHash));
        string reason = RequireBoundedText(request.Reason, 500, nameof(request.Reason));

        IReadOnlyList<string> targetIds = await ResolveBulkTargetsAsync(
            request.Environment, request.CollectorIds, request.MaxCollectors, cancellationToken);

        List<FleetBulkItemResult> results = new(targetIds.Count);
        int succeeded = 0;
        foreach (string collectorId in targetIds)
        {
            CollectorRecord? updated = await SetDesiredPolicyAsync(
                collectorId, policyHash, reason, actorObjectId, actorName, now, cancellationToken);
            if (updated is not null)
            {
                succeeded++;
                results.Add(new FleetBulkItemResult(collectorId, "assigned", policyHash));
            }
            else
            {
                results.Add(new FleetBulkItemResult(collectorId, "skipped", "not-found"));
            }
        }

        await WriteBulkAuditAsync(
            "fleet.bulk-policy-assign",
            request.Environment ?? "explicit-list",
            actorObjectId, actorName, now, cancellationToken);

        return new FleetBulkActionResult(
            "assign-policy",
            targetIds.Count,
            succeeded,
            targetIds.Count - succeeded,
            results);
    }

    public async Task<FleetBulkActionResult> BulkAssignPrivacyProfileAsync(
        FleetBulkPrivacyProfileRequest request,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string versionId = RequireBoundedText(request.VersionId, 128, nameof(request.VersionId));
        string reason = RequireBoundedText(request.Reason, 500, nameof(request.Reason));

        IReadOnlyList<string> targetIds = await ResolveBulkTargetsAsync(
            request.Environment, request.CollectorIds, request.MaxCollectors, cancellationToken);

        List<FleetBulkItemResult> results = new(targetIds.Count);
        int succeeded = 0;
        foreach (string collectorId in targetIds)
        {
            try
            {
                CollectorRecord? updated = await AssignPrivacyProfileAsync(
                    collectorId, versionId, reason, actorObjectId, actorName, now, cancellationToken);
                if (updated is not null)
                {
                    succeeded++;
                    results.Add(new FleetBulkItemResult(collectorId, "assigned", versionId));
                }
                else
                {
                    results.Add(new FleetBulkItemResult(collectorId, "skipped", "not-found"));
                }
            }
            catch (CollectorStateException)
            {
                results.Add(new FleetBulkItemResult(collectorId, "skipped", "invalid-state"));
            }
        }

        await WriteBulkAuditAsync(
            "fleet.bulk-privacy-profile-assign",
            request.Environment ?? "explicit-list",
            actorObjectId, actorName, now, cancellationToken);

        return new FleetBulkActionResult(
            "assign-privacy-profile",
            targetIds.Count,
            succeeded,
            targetIds.Count - succeeded,
            results);
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private async Task<IReadOnlyList<string>> ResolveBulkTargetsAsync(
        string? environment,
        IReadOnlyList<string>? explicitIds,
        int? maxCollectors,
        CancellationToken cancellationToken)
    {
        int cap = maxCollectors is { } m ? Math.Clamp(m, 1, 100) : 100;
        if (explicitIds is { Count: > 0 })
        {
            return explicitIds
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Select(id => id.Trim())
                .Distinct(StringComparer.Ordinal)
                .Take(cap)
                .ToArray();
        }

        if (string.IsNullOrWhiteSpace(environment))
        {
            throw new ArgumentException("Specify either environment or collectorIds.");
        }

        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteCommand cmd = connection.CreateCommand();
        cmd.CommandText = """
            SELECT id FROM collectors
            WHERE environment = $env AND status != 'Revoked'
            ORDER BY id ASC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$env", environment.Trim());
        cmd.Parameters.AddWithValue("$limit", cap);
        List<string> ids = [];
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            ids.Add(reader.GetString(0));
        }

        return ids;
    }

    private async Task WriteBulkAuditAsync(
        string action,
        string targetId,
        string actorObjectId,
        string actorName,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = await OpenAsync(cancellationToken);
        await using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        await InsertAuditAsync(
            connection, transaction, action, targetId, actorObjectId, actorName,
            now, cancellationToken, "fleet");
        await transaction.CommitAsync(cancellationToken);
    }

    private static async Task<(string? Status, string? Principal, string? Environment)> ReadCollectorIdentityAsync(
        SqliteConnection connection,
        string collectorId,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand cmd = connection.CreateCommand();
        cmd.CommandText = "SELECT status, principal_object_id, environment FROM collectors WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", collectorId);
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? (reader.GetString(0), reader.GetString(1), reader.GetString(2))
            : (null, null, null);
    }

    private static string ValidateCollectorTargetUrl(string? url)
    {
        string trimmed = RequireBoundedText(url, 512, nameof(url));
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? parsed)
            || !string.IsNullOrEmpty(parsed.UserInfo)
            || !string.IsNullOrEmpty(parsed.Query)
            || !string.IsNullOrEmpty(parsed.Fragment)
            || (parsed.Scheme != Uri.UriSchemeHttps
                && !(parsed.Scheme == Uri.UriSchemeHttp && parsed.IsLoopback)))
        {
            throw new ArgumentException(
                "CollectorUrl must be an HTTPS URL (or loopback HTTP) without credentials or query parameters.",
                nameof(url));
        }

        return parsed.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }

    private static string RequireBoundedText(string? value, int maxLength, string name)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"{name} is required.", name);
        }

        string trimmed = value.Trim();
        if (trimmed.Length > maxLength || trimmed.Any(char.IsControl))
        {
            throw new ArgumentException($"{name} exceeds {maxLength} characters or contains control characters.", name);
        }

        return trimmed;
    }

    private static string? OptionalBoundedText(string? value, int maxLength, string name)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return RequireBoundedText(value, maxLength, name);
    }

    private static JsonObject BuildScopeJsonObject(ProducerScopeRecord record)
    {
        JsonObject app = new()
        {
            ["name"] = record.ApplicationName,
            ["environment"] = record.ApplicationEnvironment
        };
        if (record.TenantId is not null) app["tenantId"] = record.TenantId;
        if (record.Instance is not null) app["instance"] = record.Instance;

        JsonObject item = new()
        {
            ["producer"] = record.Producer,
            ["application"] = app
        };
        if (record.SourceHostname is not null || record.SourceIpAddress is not null || record.SourcePort is not null)
        {
            JsonObject source = new();
            if (record.SourceHostname is not null) source["hostname"] = record.SourceHostname;
            if (record.SourceIpAddress is not null) source["ipAddress"] = record.SourceIpAddress;
            if (record.SourcePort is { } port) source["port"] = port;
            item["source"] = source;
        }

        return item;
    }

    private static async Task<ProducerScopeRecord?> ReadProducerScopeByIdAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string id,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT * FROM producer_scope_requests WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadProducerScope(reader) : null;
    }

    private static ProducerScopeRecord ReadProducerScope(SqliteDataReader reader) =>
        new(
            reader.GetString(reader.GetOrdinal("id")),
            ReadOptionalString(reader, "collector_id"),
            reader.GetString(reader.GetOrdinal("environment")),
            reader.GetString(reader.GetOrdinal("producer")),
            reader.GetString(reader.GetOrdinal("application_name")),
            reader.GetString(reader.GetOrdinal("application_environment")),
            ReadOptionalString(reader, "tenant_id"),
            ReadOptionalString(reader, "instance"),
            ReadOptionalString(reader, "source_hostname"),
            ReadOptionalString(reader, "source_ip"),
            reader.IsDBNull(reader.GetOrdinal("source_port")) ? null : reader.GetInt32(reader.GetOrdinal("source_port")),
            ReadOptionalString(reader, "pack_id"),
            reader.GetString(reader.GetOrdinal("reason")),
            reader.GetString(reader.GetOrdinal("status")),
            reader.GetString(reader.GetOrdinal("author_object_id")),
            reader.GetString(reader.GetOrdinal("author_name")),
            Parse(reader.GetString(reader.GetOrdinal("created_at"))),
            ReadOptionalString(reader, "reviewer_object_id"),
            ReadOptionalString(reader, "reviewer_name"),
            ParseOptional(reader, "reviewed_at"),
            ReadOptionalString(reader, "review_reason"));

    private static async Task<CollectorEndpointConfigRecord?> ReadEndpointConfigByIdAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string id,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT * FROM collector_endpoint_configs WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadEndpointConfig(reader) : null;
    }

    private static CollectorEndpointConfigRecord ReadEndpointConfig(SqliteDataReader reader) =>
        new(
            reader.GetString(reader.GetOrdinal("id")),
            ReadOptionalString(reader, "collector_id"),
            reader.GetString(reader.GetOrdinal("environment")),
            reader.GetString(reader.GetOrdinal("output_mode")),
            ReadOptionalString(reader, "ama_syslog_facility"),
            reader.IsDBNull(reader.GetOrdinal("ama_syslog_max_bytes")) ? null : reader.GetInt32(reader.GetOrdinal("ama_syslog_max_bytes")),
            ReadOptionalString(reader, "ama_spool_path"),
            reader.IsDBNull(reader.GetOrdinal("ingest_rate_per_minute")) ? null : reader.GetInt32(reader.GetOrdinal("ingest_rate_per_minute")),
            reader.GetInt64(reader.GetOrdinal("intake_paused")) != 0,
            reader.IsDBNull(reader.GetOrdinal("heartbeat_interval_seconds")) ? null : reader.GetInt32(reader.GetOrdinal("heartbeat_interval_seconds")),
            reader.GetString(reader.GetOrdinal("reason")),
            reader.GetString(reader.GetOrdinal("status")),
            reader.GetString(reader.GetOrdinal("config_hash")),
            reader.GetString(reader.GetOrdinal("author_object_id")),
            reader.GetString(reader.GetOrdinal("author_name")),
            Parse(reader.GetString(reader.GetOrdinal("created_at"))),
            ReadOptionalString(reader, "reviewer_object_id"),
            ReadOptionalString(reader, "reviewer_name"),
            ParseOptional(reader, "reviewed_at"),
            ReadOptionalString(reader, "review_reason"));

    private static async Task<AgentEndpointRecord?> ReadAgentByIdAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string id,
        CancellationToken cancellationToken)
    {
        await using SqliteCommand cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT * FROM agent_endpoints WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        await using SqliteDataReader reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadAgentEndpoint(reader) : null;
    }

    private static AgentEndpointRecord ReadAgentEndpoint(SqliteDataReader reader) =>
        new(
            reader.GetString(reader.GetOrdinal("id")),
            reader.GetString(reader.GetOrdinal("agent_type")),
            reader.GetString(reader.GetOrdinal("hostname")),
            reader.GetString(reader.GetOrdinal("environment")),
            reader.GetString(reader.GetOrdinal("version")),
            reader.GetString(reader.GetOrdinal("collector_url")),
            ReadOptionalString(reader, "desired_collector_url"),
            reader.GetString(reader.GetOrdinal("status")),
            reader.GetInt64(reader.GetOrdinal("desired_paused")) != 0,
            reader.GetString(reader.GetOrdinal("principal_object_id")),
            Parse(reader.GetString(reader.GetOrdinal("first_seen_at"))),
            Parse(reader.GetString(reader.GetOrdinal("last_seen_at"))),
            reader.GetInt64(reader.GetOrdinal("events_forwarded")),
            reader.GetInt64(reader.GetOrdinal("events_dropped")),
            ReadOptionalString(reader, "last_error_code"));
}

public sealed class SelfApprovalException(string message) : Exception(message);
