# Bower on Azure — Day-2 Operations Runbook

This runbook covers routine monitoring, KQL diagnostics, credential and key rotation, online SQLite WAL backups and restore drills, DCR health checks, signed evidence verification, and safe teardown for Bower hosted via `deploy/azure/main.bicep`.

---

## 1. Log Analytics & Sentinel KQL Queries

### 1.1 Verify live event arrival in `BowerSecurity_CL`

```kusto
BowerSecurity_CL
| where TimeGenerated > ago(1h)
| summarize Events = count(), DistinctCollectors = dcount(CollectorId), LatestEvent = max(TimeGenerated)
    by ApplicationName, ApplicationEnvironment, EventCategory
| order by Events desc
```

### 1.2 Deduplicated compliance query (at-least-once safe)

Because Bower's durable delivery boundary is at-least-once, analytics and reconciliation queries must deduplicate by `EventId`:

```kusto
BowerSecurity_CL
| where TimeGenerated > ago(24h)
| summarize arg_max(TimeGenerated, *) by EventId
| project TimeGenerated, EventId, CollectorId, ApplicationName, EventCategory, EventType, EventResult, PolicyHash, PrivacyDetected
| order by TimeGenerated desc
```

### 1.3 Detect redaction activity and privacy hits

```kusto
BowerSecurity_CL
| where TimeGenerated > ago(24h)
| where isnotnull(PrivacyDetected) and array_length(PrivacyDetected) > 0
| summarize RedactedEvents = count() by ApplicationName, CollectorId, bin(TimeGenerated, 1h)
| order by TimeGenerated desc
```

### 1.4 Container Apps stderr / startup and probe errors

```kusto
ContainerAppConsoleLogs_CL
| where TimeGenerated > ago(2h)
| where ContainerAppName_s in ("bower-management-api", "bower-web", "bower-collector")
| where Log_s has_any ("fail", "error", "unhealthy", "rejected", "KeyVault")
| project TimeGenerated, ContainerAppName_s, RevisionName_s, Log_s
| order by TimeGenerated desc
```

### 1.5 Application Gateway WAF v2 blocked requests

```kusto
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.NETWORK" and Category == "ApplicationGatewayFirewallLog"
| where TimeGenerated > ago(24h) and action_s == "Blocked"
| summarize Blocked = count() by clientIp_s, requestUri_s, ruleId_s, Message
| order by Blocked desc
```

### 1.6 Key Vault secret access audit

```kusto
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.KEYVAULT" and Category == "AuditEvent"
| where TimeGenerated > ago(24h)
| project TimeGenerated, OperationName, ResultType, CallerIPAddress, identity_claim_oid_g, requestUri_s
| order by TimeGenerated desc
```

---

## 2. Online SQLite WAL Backup & Restore Drill

Both `management.db` (`bower-management-data` NFSv3 share) and `queue.db` (`bower-collector-queue` NFSv3 share) run in SQLite WAL mode. **Never back up a live SQLite WAL file by copying `.db` alone** — always use SQLite's online backup API (`.backup` or `VACUUM INTO`) so the WAL journal is checkpointed consistently.

### 2.1 Taking a consistent backup of `management.db`

Run from an authorised Azure Bastion / VNet jump host with the NFS share mounted read-only (or via a short maintenance pause of `bower-management-api` for an exact quiescent copy):

```bash
# Scale bower-management-api to 0 briefly (<30s maintenance window) for an exact cold snapshot,
# OR run sqlite3 online .backup inside a maintenance container attached to the NFS share.
BACKUP_TS=$(date -u +%Y%m%dT%H%M%SZ)
sqlite3 /mnt/bower-management/management.db ".backup '/tmp/management-${BACKUP_TS}.db'"
sqlite3 "/tmp/management-${BACKUP_TS}.db" "PRAGMA integrity_check;"
# Upload encrypted backup to your dedicated immutable backup storage account (separate from Bower RG)
```

### 2.2 Quarterly isolated restore drill

1. Provision a temporary staging resource group (`rg-bower-restore-drill`) in `australiaeast`.
2. Copy the verified `management-<ts>.db` backup into the staging `bower-management-data` NFS share before starting `bower-management-api`.
3. Start `bower-management-api` and `bower-web`, run `./deploy/azure/verify.sh -g rg-bower-restore-drill`, sign in as `Bower.Viewer`, and confirm collector inventory, approval audit log, and privacy profiles match production counts.
4. Record drill duration (RTO) and backup age (RPO), then destroy the drill resource group via `destroy.sh`.

---

## 3. Credential, Key & Certificate Rotation

### 3.1 Rotating the Collector Ingest Bearer Token

1. Set a new version of `bower-collector-ingest-token` in Key Vault (never echo the value):
   ```bash
   az keyvault secret set --vault-name "$KV_NAME" --name bower-collector-ingest-token --value "$(openssl rand -hex 32)" --output none
   ```
2. Restart the `bower-collector` revision so the Container Apps Key Vault reference resolves the latest secret version (or wait for Container Apps' automatic 30-minute secret refresh).
3. Update scoped application producers via your secret manager (Key Vault / CSI) and verify `/v1/events` returns HTTP `202`.

### 3.2 Rotating Application Gateway TLS Certificate

Upload the renewed PFX certificate as a new version of `bower-tls-cert` in Key Vault. Because `deploy/azure/main.bicep` references the **versionless** secret URI (`https://<kv>.vault.azure.net/secrets/bower-tls-cert`), Application Gateway automatically polls and adopts the renewed certificate within 4 hours with zero downtime.

### 3.3 Rotating Enrolled Collector Credentials

In the Management Console (requires `Bower.Administrator`), issue the signed `rotate-credential` command to the target collector. The collector generates a fresh ECDSA P-256 keypair, registers the new public key with the API, and retires the prior key without dropping queued telemetry.

---

## 4. DCR Health & Signed Evidence Verification

Run `bower doctor` against your workspace and DCR after every Bicep change or pack update (see [Diagnose DCR issues](../operations/doctor-and-dcr.md) and [Prove delivery](../operations/evidence-bundles.md)):

```bash
# Verify DCR schema matches SentinelSchema.Default and permissions are intact
bower doctor --workspace-id <workspace-guid> --dcr-id <dcr-immutable-id>

# Generate and verify a KQL-backed signed evidence bundle proving arrival in BowerSecurity_CL
bower evidence verify --bundle ./evidence-bundle.json --trust-key ./evidence-pub.pem
```

Remember the Bower evidence invariant: **an HTTP 202 from the collector or HTTP 204 from Azure Logs Ingestion is never proof of Sentinel delivery.** Only a verified KQL query against `BowerSecurity_CL` satisfies audit proof.

---

## 5. Scaling Guidelines

| Component | Horizontal Scaling | Vertical Scaling |
| --- | --- | --- |
| `bower-web` | Autoscale `2–4` (or up to `10`) replicas freely (stateless nginx SPA) | `0.25 vCPU / 0.5 GiB` is sufficient for >1,000 concurrent console users |
| `bower-management-api` | **Must remain `1..1`** (SQLite WAL single writer) | Scale vertically (`1.0 vCPU / 2 GiB`) for large fleets (>500 collectors) |
| `bower-collector` | **Must remain `1..1` per NFS share** (SQLite WAL single writer); add additional named collector instances with separate shares or adopt `deploy/azure-function/` for elastic HTTP intake | Scale vertically up to `2.0 vCPU / 4 GiB` and tune `BOWER_QUEUE_MAX_BYTES` |
| Application Gateway WAF v2 | Autoscale `2–4` (or up to `10`) across Zones 1–3 | Handled automatically by `WAF_v2` |

---

## 6. Safe Teardown

Always preview before deleting a non-production resource group:

```bash
# Dry-run inventory preview (deletes nothing)
./deploy/azure/destroy.sh --resource-group rg-bower-dev

# Explicit confirmed teardown
BOWER_ALLOW_DESTROY=yes ./deploy/azure/destroy.sh --resource-group rg-bower-dev --confirm
```

Key Vault retains soft-deleted secrets for 90 days due to purge protection. Remove any `CanNotDelete` resource locks explicitly before tearing down a retired production environment.
