# Microsoft cloud sources

Some Microsoft products hold security-relevant admin and audit data that is hard to get
into Microsoft Sentinel in a stable shape. The Bower collector can pull it directly from the
Microsoft API, keep only what a signed pack selects, redact it and deliver it through the
same durable queue, Data Collection Rule and Logs Ingestion API as every other source. Rows
land in `BowerSecurity_CL` (see [the table reference](../reference/sentinel-table.md)); there
is no new table to create.

Five source kinds are supported across three signed packs:
[`microsoft-intune`](../../packs/microsoft-intune),
[`microsoft-power-platform`](../../packs/microsoft-power-platform) and
[`microsoft-entra-provisioning`](../../packs/microsoft-entra-provisioning).

| Source kind | API | Pack | What becomes an event |
|---|---|---|---|
| `intune-audit` | Graph `GET /v1.0/deviceManagement/auditEvents` | `microsoft-intune` (parser 0) | Every Intune admin action: who did what to which resource, the result, the actor's IP address and the **names** of changed properties |
| `intune-device-compliance` | Graph `GET /v1.0/deviceManagement/managedDevices` (once per UTC day) | `microsoft-intune` (parser 1) | One event per device that needs attention: noncompliant, in grace period, conflict or error (configurable) |
| `dataverse-audit` | Dataverse `GET /api/data/v9.2/audits` | `microsoft-power-platform` (parser 0) | Security-relevant Dataverse audit records: sharing, role assignments, role privilege changes, schema deletions and audit setting changes (row CRUD opt-in per table; `changedata` is never requested) |
| `power-platform-activity` | Office 365 Management Activity API (`Audit.General`, Power Platform record types only) | `microsoft-power-platform` (parser 1) | Power Platform admin, DLP policy, Power Apps and Power Automate activity (`256`, `30`, `45`, `79`, `187`); all other workloads are dropped in memory before redaction and persistence |
| `entra-provisioning` | Graph `GET /v1.0/auditLogs/provisioning` | `microsoft-entra-provisioning` (parser 0) | Entra ID HR-driven and SCIM provisioning actions, status, error code and category (never error reason text or modified property values) |

## Out-of-scope and deferred Microsoft sources

Bower is not a long-term audit archive and does not duplicate native Microsoft Sentinel
connectors. Recorded decisions for other Microsoft sources:

| Source | Decision | Why |
|---|---|---|
| Intune operational logs | **Not collected** | Microsoft offers no API for enrolment and policy-processing operational logs; use Intune diagnostic settings (`IntuneOperationalLogs`) where available. |
| Defender for Cloud Apps | **Defer** | Activities already reach Microsoft Defender XDR (`CloudAppEvents`) and Sentinel through Microsoft's native connectors. The standalone activity API uses a portal-scoped token model; a Bower collector would duplicate the native path. |
| Purview audit (Audit Search API) | **Skip** | It is the Unified Audit Log, which belongs to a dedicated long-term audit archive workstream rather than Bower. |
| Teams admin and audit | **Skip** | Teams admin and user activity is in the Unified Audit Log (`MicrosoftTeams` workload); call records are a telephony dataset rather than an admin audit gap. |
| Unified Audit Log (general), Entra sign-in and Entra audit logs | **Skip** | Out of scope: Bower reads `Audit.General` only to extract the five Power Platform record types and drops every other workload in memory. |

## Before you start

1. Active tenant licences for the sources you enable (Intune for Intune sources; Power Platform / Dataverse with auditing enabled for Power Platform sources; Entra ID P1 or P2 for Entra provisioning).
2. A dedicated app registration (or the collector's managed identity) with least-privilege
   read-only permissions and admin consent:

   | Source kind | Permission | Preconditions |
   |---|---|---|
   | `intune-audit` | Graph `DeviceManagementApps.Read.All` | Least privileged permission Microsoft documents for `auditEvents` |
   | `intune-device-compliance` | Graph `DeviceManagementManagedDevices.Read.All` | Least privileged read of managed devices |
   | `dataverse-audit` | Application user with custom role granting `prvReadAuditSummary` | Per environment; auditing enabled for the environment and target tables |
   | `power-platform-activity` | Office 365 Management APIs `ActivityFeed.Read` | Unified audit logging enabled; `Audit.General` subscription started (or `startSubscription: true`); Purview activity logging enabled on production environments for maker activity |
   | `entra-provisioning` | Graph `AuditLog.Read.All` and `Directory.Read.All` | Entra ID P1 or P2; Microsoft documents both as least privileged for `/auditLogs/provisioning` |

   No `ReadWrite` permission is needed or used.
3. A collector that loads the required signed packs (`BOWER_PACKS`, signed by a key in
   `BOWER_PACK_TRUSTED_KEYS`).

## Turn it on

Create `/etc/bower/microsoft.json` (owned by the collector account, mode 0600):

```json
{
  "apiVersion": "bower.security/v1",
  "kind": "MicrosoftCloudSource",
  "pollIntervalSeconds": 300,
  "inputs": [
    {
      "id": "intune-audit",
      "sourceKind": "intune-audit",
      "tenantId": "00000000-0000-0000-0000-000000000000",
      "route": { "pack": "microsoft-intune", "parser": 0 }
    },
    {
      "id": "intune-compliance",
      "sourceKind": "intune-device-compliance",
      "tenantId": "00000000-0000-0000-0000-000000000000",
      "route": { "pack": "microsoft-intune", "parser": 1 }
    },
    {
      "id": "dataverse-prod",
      "sourceKind": "dataverse-audit",
      "tenantId": "00000000-0000-0000-0000-000000000000",
      "environmentUrl": "https://contoso-prod.crm6.dynamics.com",
      "route": { "pack": "microsoft-power-platform", "parser": 0 }
    },
    {
      "id": "power-platform-activity",
      "sourceKind": "power-platform-activity",
      "tenantId": "00000000-0000-0000-0000-000000000000",
      "startSubscription": false,
      "route": { "pack": "microsoft-power-platform", "parser": 1 }
    },
    {
      "id": "entra-provisioning",
      "sourceKind": "entra-provisioning",
      "tenantId": "00000000-0000-0000-0000-000000000000",
      "route": { "pack": "microsoft-entra-provisioning", "parser": 0 }
    }
  ]
}
```

Then set, and restart the collector:

```bash
BOWER_MICROSOFT_CONFIG=/etc/bower/microsoft.json
BOWER_PRIVACY_PROFILE=/etc/bower/privacy/microsoft-cloud.yaml   # deploy/privacy/microsoft-cloud.yaml
BOWER_PRIVACY_HMAC_KEY_FILE=/etc/bower/privacy-hmac.key
```

The privacy profile replaces user principal names, user object ids, calling user ids,
resource display names, identity display names and email addresses with keyed HMAC
pseudonyms (distinct for every address, so two people with the same initial never share
one). Without it, the default Australian redaction still masks email addresses, but you
lose the ability to follow one person across events.

Check it with `bower doctor --collector-url URL` or `GET /v1/status`: the `microsoftCloud` block lists each
input's state, committed time, page, record and drop counters, retries and failure code.
It never shows record content, URLs or tokens.

### Credentials

By default an input uses the collector's one configured Azure credential
(`BOWER_AZURE_CREDENTIAL`: managed identity, workload identity, environment or Azure CLI).
Grant the required permissions above to that identity.

An MSP reading a customer tenant can give the input its own certificate-based app
registration in that tenant instead:

```json
"credential": {
  "clientId": "00000000-0000-0000-0000-000000000000",
  "certificatePath": "/etc/bower/certs/customer-a.pem"
}
```

The PEM holds the certificate and its private key, readable only by the collector account.
Client secrets are not accepted.

### Input settings

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `id` | | 1 to 63 lowercase letters, digits, hyphens | Names the cursor (`mscloud:<id>`) and the source adapter |
| `sourceKind` | | see the table above | The API and record shape |
| `tenantId` | | lowercase GUID | The tenant read |
| `route` | | an active parser of a loaded signed pack | Start-up fails without one |
| `startLookbackHours` | 24 | 1 to 168 | How far back the first poll reads |
| `settleDelaySeconds` | 300 | 0 to 86400 | Windows end this long before now, so late-written records fall in the next one |
| `overlapSeconds` | 600 | 0 to 43200 | Each window starts this long before the last committed time; re-read records deduplicate |
| `maxRecordsPerPoll` | 1000 | 1 to 10000 | Records handed to the parser per poll before it yields |
| `complianceStates` | `noncompliant`, `inGracePeriod`, `conflict`, `error` | also `unknown`, `configManager`; never `compliant` | `intune-device-compliance` only |
| `environmentUrl` | | `https://<env>.crm*.dynamics.com` | `dataverse-audit` only (required) |
| `auditActions` | `14, 48, 49, 53–59, 100–111` | 1 to 64 distinct codes (1–999) | `dataverse-audit` only; row CRUD (`1`, `2`, `3`) requires `auditTables` |
| `auditTables` | | 1 to 32 lowercase Dataverse logical table names | `dataverse-audit` only; required when opting into row CRUD |
| `recordTypes` | `256, 30, 45, 79, 187` | subset of Power Platform types only | `power-platform-activity` only; other Unified Audit Log types are refused |
| `publisherIdentifier` | `tenantId` | lowercase GUID | `power-platform-activity` only; sent for Office 365 throttling quota |
| `startSubscription` | `false` | `true` or `false` | `power-platform-activity` only; starts `Audit.General` if missing (never stops it) |

## How collection stays correct

- **Checkpoints survive restart.** The cursor lives in the queue database. It records the
  last completed window, the open window and the next page (and, for `power-platform-activity`,
  the remaining validated content blob URIs and item offset within the active blob so
  restarts resume mid-listing and mid-content-blob). A page or blob is committed only after
  every record in it was durably queued or definitively dropped.
- **No unbounded re-reads.** Windows are at most 24 hours, and never start more than seven
  days back. A collector stopped longer than that resumes at the seven day floor and counts
  a gap in `gaps`.
- **Duplicates collapse.** Event ids are derived from the input and the record, so the
  overlap and any page re-read after a crash become queue duplicates, not new rows.
- **Throttling and outages.** 429 and 5xx responses are retried with capped exponential
  backoff and jitter, honouring `Retry-After`. After the retries the poll fails with
  `mscloud-throttled` or `mscloud-unavailable` and backs off (30 seconds doubling to 30
  minutes) without moving the cursor.
- **Missing Activity Feed subscription.** If `Audit.General` is not enabled and
  `startSubscription` is `false`, `power-platform-activity` reports `subscription-missing`
  immediately without retry storms and backs off cleanly.
- **Backpressure.** A full queue stops the poll and keeps the page (or blob offset). Nothing
  is dropped.
- **Permission problems** show as `mscloud-permission-denied` (403) or
  `mscloud-unauthorised` (401 after one token refresh). Fix the consent; the input retries
  on its own.
- **Known limits (recorded, not hidden).** Office 365 Management Activity API latency is up
  to 90 minutes after an event, and content older than seven days cannot be read; a
  collector stopped for more than seven days has a gap and reports it in `gaps`. Dataverse
  audit history depends on the environment's configured audit retention.

## What reaches Sentinel

| `EventType` | `EventCategory` | `EventAction` | Main columns |
|---|---|---|---|
| `intune_audit` | `administrative-activity` | Intune activity, for example `Wipe ManagedDevice` | `ActorUsername` (pseudonymised), `ActorUserId`, `SourceIpAddress`, `Target` (type, id, pseudonymised name), `CorrelationId`, `Labels.intuneAuditEventId`, `Labels.intuneCategory`, `Labels.intuneComponent`, `Labels.intuneOperationType`, `Labels.intuneModifiedProperties` |
| `intune_device_compliance` | `application-security` | `device.compliance.<state>` | `ActorUsername` (primary user, pseudonymised), `Target.id` (Entra device id), `Labels.intuneDeviceId`, `snapshotDate`, `operatingSystem`, `osVersion`, `ownerType`, `isEncrypted`, `jailBroken` |
| `dataverse_audit` | `administrative-activity` | Dataverse action name, for example `AuditDisabled`, `AddPrivilegesToRole` | `ActorUserId` (pseudonymised), `Target.type` (table), `Target.id` (object id), `CorrelationId` (transaction id), `Labels.dataverseAuditId`, `Labels.dataverseEnvironmentHost`, `Labels.dataverseActionCode`, `Labels.dataverseOperation`, `Labels.callingUserId` (pseudonymised) |
| `power_platform_activity` | `administrative-activity` | Activity operation, for example `DeleteDlpPolicy`, `DeleteEnvironment`, `CreateFlow` | `ActorUsername` (UPN, pseudonymised), `ActorUserId`, `SourceIpAddress`, `Target` (type, id, truncated pseudonymised name), `CorrelationId`, `Labels.powerPlatformActivityId`, `Labels.powerPlatformRecordType`, `Labels.powerPlatformRecordTypeName`, `Labels.powerPlatformWorkload`, `Labels.powerPlatformEnvironmentId` |
| `entra_provisioning` | `identity-management` | Provisioning action (`create`, `update`, `delete`, `disable`, `stalled`, `other`) | `ActorUsername` (service principal/initiator, pseudonymised), `ActorUserId`, `Target` (type, id, pseudonymised display name), `CorrelationId` (cycle id), `Labels.provisioningId`, `Labels.jobId`, `Labels.errorCode`, `Labels.errorCategory`, `Labels.sourceSystem`, `Labels.targetSystem` |

Each pack parser declares the ASIM and OCSF field each source field corresponds to, so
ASIM-style parsers over `BowerSecurity_CL` can be written without guessing. The rows use the
Bower envelope: no third event standard.

Pack detections:

- `microsoft-intune`: device wipe, retire or delete; Intune role or role assignment change; compliance or configuration policy deletion; jailbroken or rooted device.
- `microsoft-power-platform`: Power Platform DLP policy deletion; Power Platform environment deletion; Dataverse auditing disabled or audit log deleted; Dataverse security role privileges modified.
- `microsoft-entra-provisioning`: Entra provisioning failure; Entra provisioning unexpected deprovisioning or disable.

## Turn it off

Remove the input from `BOWER_MICROSOFT_CONFIG` (or unset the variable) and restart the
collector. To stop all access immediately, remove the API permissions, Dataverse security
role or app registration in Entra; the input then reports `mscloud-permission-denied` and
reads nothing. The cursor row (`mscloud:<id>`) stays in the queue database so re-enabling
resumes where it stopped (within the seven day floor).

See [Microsoft cloud sources security](../security/microsoft-cloud-sources.md) for scopes,
tokens, checkpoints and the personal information in each event type, and the
[Microsoft cloud envelope contract](../architecture/microsoft-cloud-envelope-contract.md) for
joining forwarded copies with an external long-term audit archive.
