# Azure Functions collector (vanilla native hosting)

`src/Bower.Functions.Collector` is a serverless Bower collector: a native C# Azure
Function (isolated worker, .NET 11) on the Flex Consumption plan. Producers POST
the same `/v1/events` envelope they send to the HTTP collector, authenticated with
Microsoft Entra access tokens. The function validates, applies the default-deny
policy and the Privacy & Secret Protection Engine, then uploads to a Log Analytics
workspace / Microsoft Sentinel through the existing Azure Monitor Logs Ingestion
output, authenticating with its managed identity.

Use it when you want a central, tenant-owned intake with no VM, container or
queue to operate. Keep the [HTTP collector](logs-ingestion-api.md) where you need
the durable queue, tamper-evident ledger, offline buffering, management
heartbeats or AMA spool output.

> **Turnkey single-stack hosting:** If you want one Bicep deployment that wires together the Function App, Azure API Management, Azure Key Vault, optional Service Bus, and the Sentinel DCE/DCR without Container Apps or the Management Console, use the [Simplified Serverless Hosting](../azure/serverless-hosting.md) stack under `deploy/azure-serverless/`.

## Architecture

```text
producer (managed identity / service principal with Bower.Producer)
  │  POST /v1/events  Authorization: Bearer <Entra v2 token for the Bower Ingest API>
  ▼
Azure Functions (Flex Consumption, Linux, dotnet-isolated 11.0, HTTPS only, TLS ≥ 1.2)
  1. Entra token validation in code (signature via OIDC keys, v2 issuer + tid,
     exact audience, lifetime, app-only Bower.Producer role)          → 401 / 403
  2. Content-Type, 1 MiB bound, UTF-8 + JSON parse                    → 415 / 413 / 400
  3. Producer scope: caller oid (or azp) must own the event identity  → 403
  4. SecurityEventProcessor (unchanged): redact → validate → policy → privacy alert
     into a per-request in-memory buffer                              → 400 / 422
  5. AzureLogsIngestionOutput (unchanged) uploads the buffer with the managed identity
       all records acknowledged                                       → 202
       throttled                                                      → 429 + Retry-After
       transient / timeout / partial                                  → 503 + Retry-After
       permanent (preflight, size, isolated 400)                      → 422
  ▼
DCR (Monitoring Metrics Publisher on this DCR only) → BowerSecurity_CL / Sentinel
```

The function reuses Bower libraries rather than forking them: `PolicyBundle`
(policies, signed packs, privacy profile), `JsonEventRedactor` with the loaded
`PrivacyPolicy` (so custom privacy profiles and detectors behave exactly as in the
collector), `PackDetectionRedactor`, `SecurityEventProcessor`,
`ProducerAuthorization` and `AzureLogsIngestionOutput`. `PolicyBundle` moved to
`Bower.Packs` and `ProducerAuthorization` to `Bower.Core` for this; the HTTP
collector's behaviour is unchanged.

## Hosting behind Azure API Management (send from anywhere & external third parties)

**I'm trying to let internal apps anywhere and external third parties (partners, vendors, SaaS, MSSPs) send high-value security logs into Sentinel without exposing the Function App publicly or handing out Entra credentials to partners.**

Place **Azure API Management (APIM)** in front of `Bower.Functions.Collector` using [`deploy/azure-function/apim.bicep`](../../deploy/azure-function/apim.bicep). That gives every producer one stable HTTPS endpoint while keeping strict tenant isolation between internal workloads and external third parties.

- **APIM Basic v2 vs Standard v2:** Live tenant qualification ([`functions-apim-20261207-092054`](../evidence/functions-apim-20261207-092054/README.md)) verified that **Basic v2** (`apimSku = 'BasicV2'`) supports Pattern A (`validate-azure-ad-token` pass-through) and Pattern B (`enableClientCertificate: true` mTLS, subscription key, `ip-filter`, `rate-limit-by-key`, and `authentication-managed-identity` with per-partner UAMI) over the default `*.azure-api.net` gateway. **Basic v2 does not support outbound VNet integration**: to disable `publicNetworkAccess` on the Function App and route over Private Endpoints, deploy **`apimSku = 'StandardV2'`** with `vnetSubnetResourceId` (and `serviceBusSku = 'Premium'` + `enablePrivateEndpoints = true` on `main.bicep`).
- **APIM v2 client certificate note:** APIM v2 tiers do not support uploading private CA root certificates into APIM's CA store, so `context.Request.Certificate.Verify()` fails for private/self-signed partner certificates. Pin each partner's certificate SHA-1 thumbprint and validity window (`NotBefore` / `NotAfter` against `DateTime.UtcNow`; `DateTime.ToUniversalTime()` is not permitted in APIM policy expressions).

![Bower serverless ingest architecture on Microsoft Azure with Azure API Management, Azure Functions, Microsoft Entra ID, Azure Key Vault, Azure Monitor DCR and Microsoft Sentinel](../images/azure-apim-functions-ingest.svg)

### Pattern A: Internal and multi-cloud apps (Entra token pass-through)

Apps running in Azure, AWS, GCP or on-premises authenticate directly with Microsoft Entra ID (Managed Identity, Workload Identity Federation or service principal) for the `Bower.Producer` role:

1. Create an **Internal** APIM product mapped to `POST /v1/events`.
2. In the APIM inbound policy, enforce `validate-azure-ad-token` (audience `api://<ingest-client-id>`, single tenant), a per-caller rate limit and the 1 MiB body limit, then pass the `Authorization: Bearer …` header straight through to the Function App over Private Link.
3. Map each caller's `oid` (or `azp`) to its exact `application.name` and `environment` in `BOWER_PRODUCER_SCOPES_JSON`. The Function App still validates the Entra token and producer scope in code (defence in depth).

### Pattern B: External third parties (partner-scoped token exchange)

External third parties never receive access to your Entra tenant, never hold client secrets for your Bower Ingest API, and never connect directly to the Function App:

1. **Create one User-Assigned Managed Identity (UAMI) per partner** (for example `uami-bower-partner-acme`), attach it to APIM, and assign it the `Bower.Producer` app role on your Bower Ingest API enterprise application.
2. **Pin that partner's `principalId` (`oid`) in `BOWER_PRODUCER_SCOPES_JSON`** on the Function App so it can only emit events for its own `application.name` and `environment`:

   ```json
   [
     {
       "producer": "<partner-acme-uami-principal-oid>",
       "application": {
         "name": "partner-acme-gateway",
         "environment": "production"
       }
     }
   ]
   ```

   Because each partner has its own UAMI `oid`, Partner A can never spoof Partner B or an internal application — even if their subscription key is compromised. Note that `ProducerAuthorization` checks exact tuples (`application` and `source`); omitting `source` in scopes requires events to omit `source` (place variable client IPs in `labels` unless enumerating fixed gateway tuples).
3. **Create a dedicated APIM product and subscription for that partner** with mutual TLS (client certificate thumbprint pinned and rotated via Azure Key Vault / deployment), IP allow-listing, per-partner rate limits, header stripping, and `authentication-managed-identity` (implemented in [`deploy/azure-function/apim.bicep`](../../deploy/azure-function/apim.bicep)):

   ```xml
   <inbound>
     <base />
     <ip-filter action="allow">
       <address-range from="203.0.113.1" to="203.0.113.30" />
     </ip-filter>
     <choose>
       <when condition="@{
         var cert = context.Request.Certificate;
         var now = DateTime.UtcNow;
         return cert == null
           || now &lt; cert.NotBefore
           || now &gt; cert.NotAfter
           || !string.Equals(cert.Thumbprint, &quot;{{partner-acme-thumbprint}}&quot;, StringComparison.OrdinalIgnoreCase);
       }">
         <return-response>
           <set-status code="403" reason="Invalid client certificate" />
         </return-response>
       </when>
     </choose>
     <rate-limit-by-key calls="120" renewal-period="60" counter-key="@(context.Subscription.Id)" remaining-calls-header-name="X-RateLimit-Remaining" retry-after-header-name="Retry-After" />
     <set-header name="Ocp-Apim-Subscription-Key" exists-action="delete" />
     <set-header name="Authorization" exists-action="delete" />
     <authentication-managed-identity
       resource="api://<bower-ingest-client-id>"
       client-id="<partner-acme-uami-client-id>" />
   </inbound>
   ```

   *(If a partner supports OIDC / OAuth 2.0 client credentials from their own identity provider, replace the mTLS check with `<validate-jwt>` against the partner's OpenID configuration and expected `iss`/`aud`/`sub` before swapping to the partner's UAMI token.)*

### Security and operational guardrails for APIM + Functions

- **Disable public network access on the Function App** once APIM VNet / Private Endpoint routing is in place so callers cannot bypass APIM quotas, WAF rules or partner checks.
- **Keep redaction and default-deny inside Bower Functions.** Every event — internal or third-party — still passes through Bower's Privacy & Secret Protection Engine and approved policy bundle before reaching Azure Monitor.
- **Durable intake by default (`enableDurableQueue = true`).** With Service Bus durable intake enabled (the Bicep default), HTTP `202` confirms durable Service Bus enqueue (and `200` confirms an idempotent duplicate); the Service Bus trigger delivers to Azure Monitor asynchronously. In direct mode (`enableDurableQueue = false`, no `BOWER_SERVICEBUS_NAMESPACE`), there is no local durable queue, so instruct producers to retry with exponential backoff on HTTP `429` and `503` (honouring `Retry-After`) and keep `eventId` stable across retries so KQL (`BowerSecurityEvents`) deduplicates cleanly.
- **Auditable provenance in Sentinel.** Every row carries `collector.sourceAdapter = azure-function:<oid>`, letting SOC analysts distinguish internal workloads from each external partner in `BowerSecurity_CL`.
- **Prove arrival with a canary.** HTTP `202` from APIM/Functions never proves Sentinel indexed the event — in durable mode it proves Service Bus enqueued the event, and in direct mode it proves Azure Monitor Logs Ingestion accepted the batch. Run a read-only verifier canary query in `BowerSecurity_CL`.

## Endpoints and responses

| Route | Auth | Purpose |
|---|---|---|
| `POST /v1/events` | Entra, `Bower.Producer` + producer scope | Same envelope and status classes as the collector. |
| `GET /health` | Anonymous | `{"status":"healthy"}` only. No configuration or delivery detail. |
| `GET /v1/status` | Entra, `Bower.Producer` | Metadata only: mode, policy hash/ids, pack ids, privacy profile id, output, stream, credential kind, `durableQueue` (`true` in durable mode, `false` in direct mode), `ledger:false`, queue metrics (in durable mode), and number of scopes. |

Ingest responses keep the collector fields (`eventId`, `decision`, `queued`,
`duplicate`, `reasons`, `policy`) and add `delivered`:

- **Durable mode (default, `BOWER_SERVICEBUS_NAMESPACE` set):** `202` is returned only after Service Bus confirms enqueue (`queued: true`, `duplicate: false`, `delivered: false`); delivery to Logs Ingestion happens asynchronously in `deliver`. An idempotent retry of an already-enqueued event returns `200` (`queued: false`, `duplicate: true`, `delivered: false`). A conflicting payload under an existing `eventId` or `eventOriginalId` fingerprint returns `409` (`event-identity-conflict`).
- **Direct mode (`enableDurableQueue = false` / `BOWER_SERVICEBUS_NAMESPACE` unset):** there is no queue, so `queued` is always `false` and `delivered: true` on `202` means the Logs Ingestion API accepted every record staged for the request (`202` is never returned before that acknowledgement).

Reasons never contain payload values.

**Send a bare UUID as `eventId`** (v4 or v7) and keep it the same on every retry. A prefixed, suffixed or
shortened id such as `evt-<uuid>` or `order-12345678` can pass an identity-number checksum by chance. Bower then
quarantines the event as `event-id-redacted` and answers `503`, and no retry of that id can succeed. Carry any prefix
in another field. See [UUIDs and dashless GUIDs](../privacy/privacy-secret-engine.md#uuids-and-dashless-guids).

Function-level keys are not used (`AuthorizationLevel.Anonymous`): they are shared
secrets. Every protected route validates the Entra token in code and fails closed.

## Settings

The Bicep template sets these app settings; names match the HTTP collector where
the meaning is the same. Missing or unsafe authentication settings stop the worker.

| Setting | Required | Default | Notes |
|---|---|---|---|
| `BOWER_ENTRA_TENANT_ID` | yes | — | Tenant GUID. `common`/`organizations` are refused. |
| `BOWER_ENTRA_AUDIENCE` | yes | — | Bower Ingest API **client ID** (v2 `aud`). No wildcards. |
| `BOWER_PRODUCER_CLAIM` | no | `oid` | `oid` (service principal object ID) or `azp` (client ID) names the producer in scopes. |
| `BOWER_PRODUCER_SCOPES_JSON` | one of | empty (deny all) | Producer scopes JSON array, same format as the collector file. Not a secret. |
| `BOWER_PRODUCER_SCOPES_FILE` | one of | — | Packaged file path (relative paths resolve next to the worker). Mutually exclusive with `_JSON`. |
| `BOWER_DCE_ENDPOINT` | yes | — | HTTPS Logs Ingestion endpoint. |
| `BOWER_DCR_ID` | yes | — | DCR immutable ID (`dcr-…`); Bicep reads it from `dcrResourceId`. |
| `BOWER_STREAM_NAME` | no | `Custom-BowerSecurity` | Must be a `Custom-` stream. |
| `BOWER_AZURE_CREDENTIAL` | no | `managed-identity` | `azure-cli` only when `AZURE_FUNCTIONS_ENVIRONMENT=Development`. Nothing else. |
| `BOWER_AZURE_CLIENT_ID` | no | empty | User-assigned identity client ID; empty = system-assigned. |
| `BOWER_POLICY_DIRECTORY` | no | `policies/default` (packaged) | Default Bower policies ship in the package. |
| `BOWER_PRIVACY_PROFILE` | no | default profile | Packaged YAML, e.g. `config/privacy.yaml`. |
| `BOWER_PRIVACY_HMAC_KEY_FILE`, `BOWER_PRIVACY_HMAC_KEY_ID` | for `hmac` actions | —, `k1` | See limits: no secret file is deployed by the template. |
| `BOWER_PACKS`, `BOWER_PACK_TRUSTED_KEYS` | no | — | Signed packs and trusted public keys in `config/`; unsigned packs are refused. |
| `BOWER_DELIVERY_TIMEOUT_SECONDS` | no | `30` | 5–120. Upload not acknowledged in time → 503. |
| `BOWER_COLLECTOR_ID` | no | `azure-function:<site>` | Stamped on `collector.id`. |
| `BOWER_DEVELOPMENT_AUTH` | no | `false` | Local only. Refused unless `AZURE_FUNCTIONS_ENVIRONMENT=Development`; never set by Bicep. |
| `AZURE_FUNCTIONS_ENVIRONMENT` | — | `Production` | Pinned to `Production` by Bicep. |
| `AzureWebJobsStorage__accountName` | yes | — | Identity-based host storage; no connection string. |
| `FUNCTIONS_REQUEST_BODY_SIZE_LIMIT` | — | `1048576` | Host-level body bound in addition to the worker's 1 MiB check. |

`collector.sourceAdapter` on every delivered row is `azure-function:<producer>`,
so Sentinel shows which Entra identity sent the event (never the token).

## Entra setup

1. Create the **Bower Ingest API** registration from
   [`deploy/entra/ingest-api-app-manifest.json`](../../deploy/entra/ingest-api-app-manifest.json):
   single tenant, `requestedAccessTokenVersion: 2`, no delegated scopes, one
   application-only role `Bower.Producer` (`12859e27-8403-42a7-b3e4-66cc808de79f`,
   a stable contract ID; never regenerate it). Replace the placeholder identifier
   URI with `api://<ingest-client-id>`. No client secret is needed: the function only
   validates tokens. The management API registration is separate; its tokens are
   refused by audience.
2. Assign `Bower.Producer` to each producer identity (managed identity or service
   principal) on the Bower Ingest API enterprise application, for example:

   ```bash
   az rest --method POST \
     --uri "https://graph.microsoft.com/v1.0/servicePrincipals/<producer-sp-object-id>/appRoleAssignments" \
     --body '{"principalId":"<producer-sp-object-id>","resourceId":"<ingest-api-sp-object-id>","appRoleId":"12859e27-8403-42a7-b3e4-66cc808de79f"}'
   ```

3. Add one producer scope per producer `oid` (the managed identity's
   `principalId`) and exact event identity tuple; see
   [producer scopes](../security/producer-scopes.md). Without a matching scope,
   ingest returns 403 before redaction, policy or delivery.
4. Producers request tokens for `api://<ingest-client-id>/.default` with their own
   managed identity and send them as `Authorization: Bearer …`.

## Managed identity and role assignments

| Identity | Role | Scope | Why |
|---|---|---|---|
| Function system-assigned identity (or the user-assigned identity, if given) | Monitoring Metrics Publisher | the one DCR | Logs Ingestion upload. Nothing broader. |
| Function system-assigned identity | Storage Blob Data Owner | the function's own storage account | Host state, keys and the Flex deployment package container. |
| Function system-assigned identity (only with Application Insights) | Monitoring Metrics Publisher | the Application Insights component | Entra-authenticated telemetry (`DisableLocalAuth: true`). |

Storage has shared key access disabled, blob public access off, HTTPS only and
TLS 1.2 minimum. The site is HTTPS only with minimum TLS 1.2 (also for SCM), and
FTP and SCM basic-auth publishing credentials are disabled (Flex Consumption has
no FTPS at all). No keys, connection strings or client secrets are created or
output. A user-assigned identity is used only for Logs Ingestion; host storage
and the deployment package always use the system-assigned identity.

## Build, plan and deploy

Plan-only by default (see `deploy/AGENTS.md`). Build locally without Core Tools:

```bash
dotnet restore --locked-mode
dotnet build src/Bower.Functions.Collector --configuration Release
dotnet publish src/Bower.Functions.Collector --configuration Release --output artifacts/function
(cd artifacts/function && zip -r ../bower-function.zip .)
az bicep build --file deploy/azure-function/main.bicep --stdout > /dev/null
```

Review the plan first, in the intended tenant and subscription:

```bash
az deployment group what-if \
  --resource-group <rg> \
  --template-file deploy/azure-function/main.bicep \
  --parameters namePrefix=bower \
               dcrResourceId=/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Insights/dataCollectionRules/bower-dcr \
               logsIngestionEndpoint=https://<dce>.australiaeast-1.ingest.monitor.azure.com \
               entraTenantId=<tenant-guid> entraAudience=<ingest-client-id> \
               producerScopesJson="$(cat producer-scopes.json)"
```

Only with explicit apply intent, after reviewing what-if:

```bash
az deployment group create --resource-group <rg> --template-file deploy/azure-function/main.bicep --parameters …
az functionapp deployment source config-zip --resource-group <rg> --name <functionAppName> --src artifacts/bower-function.zip
```

`location` defaults to `australiaeast` (check Flex Consumption availability for
other regions). The DCR may live in another resource group or subscription; the
role assignment is deployed at the DCR itself. Verify after deployment: `/health`
returns 200, an authenticated canary returns 202, and a separate reader identity
finds it in `BowerSecurity_CL` (upload acceptance is not proof of queryability).

Optional parameters: `userAssignedIdentityResourceId`, `producerClaim`,
`privacyProfilePath`, `applicationInsightsWorkspaceResourceId`,
`maximumInstanceCount` (40), `instanceMemoryMB` (2048),
`httpPerInstanceConcurrency` (16), `storageSku` (`Standard_ZRS`).

## Delivery and duplicate semantics

- **Durable mode (default, `enableDurableQueue = true`):** `POST /v1/events` returns `202` (`queued: true`, `delivered: false`) only after Service Bus confirms durable enqueue of every staged record (and `200` with `duplicate: true` on an idempotent duplicate). Delivery to Azure Monitor Logs Ingestion runs asynchronously in the `deliver` trigger, which completes messages only after Logs Ingestion acknowledgement and dead-letters permanent rejections or exhausted retries.
- **Direct mode (`enableDurableQueue = false` / no Service Bus):** there is no local durable queue. A request succeeds (`202`, `queued: false`, `delivered: true`) only after the Logs Ingestion API accepts every record staged for it (the event and, when the Privacy & Secret Protection Engine raised one, its privacy alert). Otherwise the function answers 503 (or 429 when Azure throttles) with `Retry-After`, keeps nothing, and the producer retries: **at-least-once**. Bower forwarders (`Bower.Forwarding`) already treat 429/503 as retry and 202/400/413/422 as final; the SDK surfaces any non-success status to the caller.

A retry after a partial or ambiguous outcome (for example a timeout after Azure
accepted the upload) can duplicate rows. Event IDs are stable and privacy-alert
IDs are derived from the source event, so de-duplicate by `EventId` in KQL:

```kusto
BowerSecurity_CL
| where TimeGenerated > ago(1d)
| summarize arg_min(ingestion_time(), *) by EventId
```

For scheduled analytics rules and workbooks, use the
[replay-safe parser and rules](../production-readiness/02-replay-safe-detections.md),
which collapse by `(CollectorId, EventId)`; the function's `CollectorId` is stable.

Logs Ingestion limits are enforced by the existing output unchanged: 1 MiB per
upload, schema preflight (lengths, types), owned batches and Retry-After handling.
Adaptive request concurrency is per request (`ConcurrencyScope.Delivery`): one
throttled request never lowers the bound of the other requests on the instance.
SDK retries are bounded (2 retries, ≤ 4 s back-off, 20 s network timeout) and the
whole delivery is bounded by `BOWER_DELIVERY_TIMEOUT_SECONDS`, so producers see a
prompt 503 instead of a long hold. Permanent record failures (preflight, oversized
row, isolated HTTP 400) return 422 with the failure code. An ambiguous single
record HTTP 400 returns 503: check the DCR and stream before replaying.

## Durable Azure Service Bus ingest (#137)

By default (`enableDurableQueue = true` in `deploy/azure-function/main.bicep`), the
Azure Functions collector decouples HTTP intake from Logs Ingestion delivery with an
**Azure Service Bus queue** (see the [architecture decision record](../architecture/durable-azure-ingest-decision.md)):

```text
producer (Entra Bower.Producer + producer scope)
  │  POST /v1/events
  ▼
Azure Functions HTTP intake (ingest)
  1. Entra token + producer scope + 1 MiB bound + SecurityEventProcessor (redact → policy)
  2. Tier message-size guard (Standard 240 KiB / Premium 960 KiB)     → 413 permanent
  3. Table Storage identity conflict guard (OAuth, hashes only)       → 409 conflict
  4. Service Bus enqueue (MessageId = retry-stable EventIdentity)     → 503/429 on error
  5. Answer 202 (or 200 on idempotent duplicate) ONLY after enqueue confirms
  ▼
Azure Service Bus queue (duplicate detection + native DLQ, disableLocalAuth=true)
  ▼
Azure Functions Service Bus trigger (deliver, batched, AutoCompleteMessages=false)
  - AzureLogsIngestionOutput (ConcurrencyScope.Output, adaptive concurrency + Retry-After)
  - Acknowledged → Complete
  - Malformed / permanent 4xx → Dead-letter immediately with Bower reason code
  - Retryable 429/5xx/timeout → Bounded backoff + Abandon (dead-letters at maxDeliveryCount)
  ▼
DCR (Monitoring Metrics Publisher on this DCR only) → BowerSecurity_CL / Sentinel
```

### Durable queue settings

| Setting | Default | Notes |
|---|---|---|
| `BOWER_SERVICEBUS_NAMESPACE` | — | Service Bus FQDN (`<name>.servicebus.windows.net`). Enables durable mode; connection strings and SAS keys are refused. |
| `BOWER_SERVICEBUS_CONNECTION__fullyQualifiedNamespace` | yes (Production durable) | Managed-identity connection setting read by the Service Bus trigger extension. Must match `BOWER_SERVICEBUS_NAMESPACE` outside Development, and `BOWER_SERVICEBUS_CONNECTION` (connection string) must not be set. |
| `BOWER_SERVICEBUS_QUEUE_NAME` | yes (Production durable) | Target Service Bus queue name (defaults to `bower-events` in local Development; must be set explicitly in Production so the `%BOWER_SERVICEBUS_QUEUE_NAME%` trigger binding always resolves). |
| `BOWER_SERVICEBUS_TIER` | `standard` | `standard` (240 KiB pre-enqueue ceiling) or `premium` (960 KiB). Oversized events return permanent `413`. |
| `BOWER_SERVICEBUS_MAX_DELIVERY_COUNT` | `10` | Attempts before retryable failures dead-letter with `delivery-attempts-exhausted:<code>`. Long `Retry-After` destination pauses schedule deferred retries instead of burning delivery attempts. Deferred retries stop after 24 rounds (`MaximumDeferredRetries`). The counted attempts then restart, so one event can receive up to 24 deferred deliveries plus `BOWER_SERVICEBUS_MAX_DELIVERY_COUNT` counted attempts. |
| `BOWER_ENQUEUE_TIMEOUT_SECONDS` | `15` | Bounded intake enqueue timeout (5–120). |
| `BOWER_IDENTITY_TABLE_ENDPOINT` | — | HTTPS Table Storage URL for hash-only 409 identity conflict records (required in Production durable mode; OAuth only). |
| `BOWER_IDENTITY_TABLE_NAME` | `BowerEventIdentities` | Table name for identity records (no raw `eventId` or event payloads). |
| `BOWER_IDENTITY_HASH_KEY_FILE` | — | Optional path to a separately managed base64 key file (≥ 32 bytes) used for keyed, privacy-key-rotation-stable identity comparison digests (`sha256-cmp-v1:`) when `hmac` privacy actions are enabled. Configure it **before** enabling durable ingest and keep the exact same key across all Function instances and across privacy HMAC key rotations; changing the comparison key invalidates comparisons for previously stored keyed records (causing `409` on retries of those records). Existing exact-mode (`sha256:`) records written before enabling `BOWER_IDENTITY_HASH_KEY_FILE` keep exact-mode comparison so pending retries are not stranded, but only records written with the key configured survive privacy HMAC key rotation. Without this key, identity conflict hashing uses exact redacted payload hashes (never unkeyed hashes of raw PII). |
| `BOWER_OPERATOR_AUDIENCE` | `BOWER_ENTRA_AUDIENCE` | Entra audience for `/v1/dead-letters` (`Bower.Viewer`+) and `/v1/dead-letters/replay` (`Bower.Operator`+). |

Service Bus and Table Storage always authenticate with the Function App's **system-assigned** managed identity (matching the Bicep role assignments), even when `BOWER_AZURE_CLIENT_ID` selects a user-assigned identity for DCR Logs Ingestion.

### Dead-letter queue visibility and audited replay

- `GET /v1/status` reports `durableQueue: true`, `queueName`, `serviceBusTier`, `queueDepth`, `deadLetterCount`, `scheduledCount`, and bounded `eventIdentityConflicts` diagnostics.
- `GET /v1/dead-letters` (Entra `Bower.Viewer`, `Bower.Operator`, or `Bower.Administrator`; `Bower.Producer` refused with 403) peeks metadata only (`sequenceNumber`, `messageId`, `eventId`, `eventType`, `reason`, `enqueuedAtUtc`, `deliveryCount`, `sizeBytes`) — never payloads.
- `POST /v1/dead-letters/replay` (Entra `Bower.Operator` or `Bower.Administrator`) resubmits matching dead-letter messages with a fresh replay `MessageId` so Service Bus duplicate detection does not drop an intentional replay, and completes each DLQ message only after active-queue send succeeds.
- **Entra operator role setup for `Bower.Management.Api`**:
  - Define `Bower.Viewer`, `Bower.Operator`, and `Bower.Administrator` as **application-assignable** app roles (`"allowedMemberTypes": ["Application"]` or `["User", "Application"]`) on the Entra app registration whose client ID is configured as `operatorAudience` (`BOWER_OPERATOR_AUDIENCE` on the Function App) and `BOWER_AZURE_INGEST_AUDIENCE` on `Bower.Management.Api`. Keep these roles separate from `Bower.Producer` so compromised producer workloads can never inspect or replay dead letters.
  - Assign `Bower.Operator` (or `Bower.Viewer` for read-only visibility) to the `Bower.Management.Api` managed identity service principal on that enterprise application so client-credentials tokens (`api://<BOWER_AZURE_INGEST_AUDIENCE>/.default`) carry the required `roles` claim.
- In `Bower.Management.Api`, configure `BOWER_AZURE_INGEST_URL` and `BOWER_AZURE_INGEST_AUDIENCE` to surface DLQ counts, reason breakdowns, and role-gated replay in the Management Console (`Collectors` view); every replay records a durable pre-dispatch attempt audit row (`durable-ingest.dlq.replay-attempt`, storing the redacted operator justification in the audit record's `justification` field) before contacting the Function App and a post-dispatch outcome (`durable-ingest.dlq.replay` or `durable-ingest.dlq.replay-failed`). If writing the post-dispatch outcome row fails after replay completes, the response still returns the replay counts with `outcomeAuditRecorded: false` so operators and the console see the outcome-audit gap while retaining the pre-dispatch attempt record.

### Region pinning, Private Endpoints, and rough monthly cost bands

- **Region pinning**: `deploy/azure-function/main.bicep` defaults to `australiaeast` and refuses regions outside `australiaeast` / `australiasoutheast` unless `allowNonAustralianRegions = true` is explicitly passed.
- **Private Endpoints & Private DNS Zones**: set `enablePrivateEndpoints = true`, `serviceBusSku = 'Premium'`, `vnetSubnetResourceId`, and `privateEndpointSubnetResourceId`. Public network access is disabled on the Function App, Storage Account, and Service Bus namespace, and Private Endpoints are created for `sites`, `blob`, `table`, and `namespace`. Service Bus Standard does not support Private Endpoints; Bicep fails closed if `enablePrivateEndpoints = true` is combined with `Standard`.
  - **Private DNS resolution is required** when public network access is disabled so the VNet-integrated Function App and callers resolve the private IPs instead of public DNS. Either bind existing VNet-linked Private DNS Zones directly via the optional Bicep parameters (`sitePrivateDnsZoneResourceId` for `privatelink.azurewebsites.net`, `storageBlobPrivateDnsZoneResourceId` for `privatelink.blob.core.windows.net`, `storageTablePrivateDnsZoneResourceId` for `privatelink.table.core.windows.net`, and `serviceBusPrivateDnsZoneResourceId` for `privatelink.servicebus.windows.net`) or manage equivalent Private DNS Zone Groups via Azure Policy / landing-zone automation.
- **Rough monthly cost bands (Australia East, indicative AUD/USD order of magnitude, excluding Log Analytics ingestion)**:
  - **Low (~1–10 EPS, ~2.5–25M events/month)**: Flex Consumption + Service Bus Standard + ZRS Storage ≈ **$15–$50/month**.
  - **Medium (~50–250 EPS, ~130–650M events/month)**: Flex Consumption + Service Bus Standard ≈ **$100–$350/month** (or **+$700–$950/month** if Service Bus Premium 1 MU is chosen for Private Endpoints/VNet isolation).
  - **High (~500–2,000 EPS, ~1.3–5B events/month)**: Flex Consumption (higher concurrency/instances) + Service Bus Premium (2–4 MUs, Private Endpoints) ≈ **$1,600–$3,800/month**.

## Limits compared with the HTTP collector

| Capability | HTTP collector | Azure Functions collector (durable mode) |
|---|---|---|
| Durable queue, async retries, backpressure | yes (SQLite) | **yes (Azure Service Bus)** – 202 only after enqueue |
| Dead-letter queue and audited replay | yes (SQLite + CLI/command) | **yes (Service Bus DLQ + Management API/Console audited replay)** |
| Duplicate collapse (200 on repeat) and event-identity conflict detection (409) | yes (SQLite) | **yes (Service Bus dedupe + Table Storage hash-only conflict guard)** |
| Tamper-evident hash-chained ledger and stateful suppression windows | yes | **no** – use HTTP collector where local ledger or suppression windows are required |
| Management registration and heartbeat | optional | **no** (inspected via `/v1/status` and `/v1/dead-letters`) |
| Background jobs | yes | none |
| AMA spool output | yes | no – Logs Ingestion only |
| Producer auth | per-producer bearer tokens | Entra app role + producer scopes |
| Rate limiting | per-collector token bucket | Flex `maximumInstanceCount` × `httpPerInstanceConcurrency`; Azure throttling surfaces as 429 |
| Pack parser endpoints (`/v1/packs/...`) | yes | no |
| Native AOT | yes | no – the Functions host runs the framework-dependent isolated worker; AOT analysers still run on Bower libraries |

Keyed-hash (`hmac`) privacy actions need an HMAC key file. The template deploys
no secrets, so profiles using `hmac` fail start-up unless you supply the key
through your own reviewed secret delivery (for example a Key Vault-backed file
mount); profiles without `hmac` need nothing extra.

## Logging and privacy

The worker logs only metadata (failure codes and counts). It never logs payloads,
tokens, claims or exception text; Entra and Azure SDK exception messages are
dropped because they can carry secrets. `host.json` sets warning-level logging,
disables Application Insights sampling and dependency tracking, and the template
creates Application Insights only when a workspace is given, with local auth
disabled. Request bodies are never written to storage.

## Local development

Core Tools (`func start`) sets `AZURE_FUNCTIONS_ENVIRONMENT=Development`. Only then
may `BOWER_DEVELOPMENT_AUTH=true` (every caller becomes producer `development`)
and `BOWER_AZURE_CREDENTIAL=azure-cli` be used. Use a scratch DCR and never point a
development bypass at a production workspace. Unit tests
(`tests/Bower.Functions.Collector.Tests`) run fully offline with fake Entra keys and
in-memory Logs Ingestion transports.
