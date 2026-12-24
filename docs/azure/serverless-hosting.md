# Simplified Serverless Hosting (Functions + APIM + Key Vault)

`deploy/azure-serverless/` packages a **minimal, single-stack Azure deployment** for teams that only need Bower's serverless security telemetry intake — **Azure API Management**, **Azure Functions (`Bower.Functions.Collector`)**, **Azure Key Vault**, an optional **Azure Service Bus** durable queue, and the canonical **Microsoft Sentinel** DCE/DCR (`BowerSecurity_CL`) — without hosting the rest of the full platform.

Use this stack when you want the smallest operational footprint in Azure: one Bicep deployment, one `dotnet publish` ZIP upload, no containers, no ACR, no SQLite NFS share, and no Management Console/API to operate.

## Simplified serverless vs full Azure hosting

| Aspect | Simplified Serverless (`deploy/azure-serverless/`) | Full Azure Platform (`deploy/azure/`) |
| --- | --- | --- |
| **Compute** | Azure Functions Flex Consumption (`.NET 11` ZIP deploy) | Azure Container Apps (`bower-web`, `bower-management-api`, `bower-collector`) |
| **Container registry & builds** | **None** (no Docker, no ACR, no `@sha256` image pipeline) | Private ACR + ACR Tasks BuildKit `linux/amd64` builds |
| **Management Console & API** | **Omitted** (inspect status & DLQ via `/v1/status` and `/v1/dead-letters`) | Included (`bower-web` SPA + `bower-management-api`) |
| **Queue & storage** | **Azure Service Bus** (`Standard` by default, `Premium` for private endpoints) + identity-only host Storage + Table Storage conflict guard; or direct-to-DCR (`enableDurableQueue = false`) | Premium Azure Files NFSv3 over Private Endpoint (single-writer SQLite WAL) |
| **Front door / gateway** | **Azure API Management** (`BasicV2` simple default, or `StandardV2` for private VNet) — Pattern A internal Entra + Pattern B external partner mTLS | Optional Application Gateway WAF v2 |
| **Secrets & certificates** | **Azure Key Vault** (RBAC-only, purge protection, `Key Vault Secrets User` for APIM & Functions) | Azure Key Vault (RBAC-only, purge protection, Private Endpoint) |
| **Networking** | **No VNet required by default** (`enablePrivateNetworking = false`); single-flag opt-in (`enablePrivateNetworking = true`) provisions VNet, NSGs, Private DNS, and Private Endpoints | Full segmented VNet (`10.64.0.0/16`), NSGs, Private DNS, Private Endpoints |
| **Sentinel ingestion** | Canonical `deploy/bicep/main.bicep` (`BowerSecurity_CL`, DCE, DCR) or attach to an existing DCR | Canonical `deploy/bicep/main.bicep` (`BowerSecurity_CL`, DCE, DCR) |

## Which version should I deploy?

| Need | Version |
| --- | --- |
| Every request must pass through API Management, with no other way in | **Private** (`enablePrivateNetworking = true`) |
| Lowest cost, and Entra authentication on the Function is enough | **Simple** (default) |

In the simple version the Function App keeps a public address. It still refuses callers without a valid
`Bower.Producer` token and a matching producer scope, but a legitimate producer can call it directly and
skip API Management's rate limits, partner certificate checks and gateway logs. In the private version the
Function refuses all traffic from the internet, including a valid token.

Networks you add with `operatorSourceAddressPrefixes` are the one exception: they reach the Function without passing API
Management. Keep them for operators only. A producer on such a network with a valid token could send events directly,
still subject to its Entra role and producer scope but not to the gateway's rate limits or logs.

## Architecture

```text
Internal / Multi-Cloud Producers               External 3rd-Party Partners
(Entra v2 JWT + Bower.Producer)                (mTLS cert + Sub Key + IP allow-list)
            │                                                  │
            └────────────────────────┬─────────────────────────┘
                                     ▼
                    Azure API Management (BasicV2 / StandardV2)
                    ├─ Pattern A: /v1/events, /v1/status (Entra pass-through)
                    ├─ Pattern B: /partner/v1/events (per-partner UAMI swap)
                    ├─ 1 MiB body bound + per-caller / per-partner rate limits
                    ├─ Excludes operator /v1/dead-letters routes
                    └─ Reads Named Values / TLS certs via Managed Identity ──► Azure Key Vault
                                     │                                         (RBAC + purge protection
                                     ▼                                          + audit diagnostics)
                    Azure Functions Collector (Flex Consumption, .NET 11) ────┘
                    ├─ Entra JWT + Bower.Producer + exact-tuple producer scopes
                    ├─ Privacy & Secret Protection Engine (redact before enqueue)
                    ├─ Default-deny policy engine
                    └─ Durable Service Bus queue + Table conflict guard (default)
                                     │
                                     ▼ (Monitoring Metrics Publisher on this DCR only)
                    Azure Monitor DCE + DCR (Custom-BowerSecurity)
                                     │
                                     ▼
                    Log Analytics / Microsoft Sentinel (BowerSecurity_CL)
```

Under the hood, `deploy/azure-serverless/main.bicep` reuses Bower's canonical templates directly so schemas and security controls never drift:

- [`deploy/bicep/main.bicep`](../../deploy/bicep/main.bicep) — `BowerSecurity_CL` table, DCE, DCR, and optional AMPLS
- [`deploy/azure-function/main.bicep`](../../deploy/azure-function/main.bicep) — Flex Consumption Function App, identity-only Storage, Service Bus durable queue, Application Insights, and DCR RBAC
- [`deploy/azure-function/apim.bicep`](../../deploy/azure-function/apim.bicep) — APIM Pattern A and Pattern B APIs and policies

## What Key Vault handles in this stack

`deploy/azure-serverless/main.bicep` provisions an RBAC-only, soft-delete (90-day), purge-protected **Azure Key Vault** with audit diagnostics streamed to Log Analytics, and assigns least-privilege **`Key Vault Secrets User`** (read-only secret access on that vault only) to:

- **APIM's system-assigned managed identity** — resolves Key Vault-backed APIM Named Values (`apimKeyVaultNamedValues` parameter, for example rotated partner mTLS certificate thumbprints) and optional custom gateway TLS certificates without embedding secret material in Bicep.
- **The Function App's system-assigned managed identity** — supports Key Vault references for optional secret delivery (such as an HMAC privacy key when `hmac` privacy actions are used).

Workloads never receive `Key Vault Secrets Officer` or `Key Vault Administrator`. Operators seed or rotate secrets out-of-band after deployment.

> **Network note for Key Vault in simple mode:** In default simple mode (`enablePrivateNetworking = false`), Key Vault sets `networkAcls.defaultAction = 'Deny'` with `bypass = 'AzureServices'`. Add your workstation CIDR to `keyVaultAllowedIpCidrs` when seeding secrets from `az keyvault secret set` (never use `0.0.0.0/0`, which `preflight.sh` rejects). In private mode (`enablePrivateNetworking = true`), Key Vault automatically sets `publicNetworkAccess = 'Disabled'` and joins the VNet over a Private Endpoint (`privatelink.vaultcore.azure.net`).

## Prerequisites

1. **Entra ID app registration for ingest:** Create the **Bower Ingest API** registration from [`deploy/entra/ingest-api-app-manifest.json`](../../deploy/entra/ingest-api-app-manifest.json) (single tenant, v2 tokens, application role `Bower.Producer`). No Management SPA or Management API app registration is required.
2. **Entra ID access for operators:** The ingest registration has no operator roles, so on its own nobody can list or replay dead letters. Define `Bower.Viewer` and `Bower.Operator` as application-assignable roles on a second registration, set its client ID as `operatorAudience`, and assign the roles to your operators' identities. See [dead-letter operations](../deployment/azure-function.md).
3. **Tools:** Azure CLI (`az` with Bicep), and `.NET 11 SDK` + `zip` if publishing the Function package locally. No Docker or container runtime is required.

## Quick start (plan-first)

### 1. Prepare parameters

Copy the simple baseline parameter file (`parameters.bicepparam` is git-ignored):

```bash
cp deploy/azure-serverless/parameters.example.bicepparam deploy/azure-serverless/parameters.bicepparam
```

Edit `deploy/azure-serverless/parameters.bicepparam` and set:

- `entraTenantId` — your Microsoft Entra tenant GUID
- `entraAudience` — your Bower Ingest API client ID
- `publisherEmail` — APIM notification contact email
- `producerScopesJson` — approved producer scope tuples (defaults to `[]`, which denies all producers until configured)
- Optional: set `existingWorkspaceName` to attach to an existing Log Analytics / Sentinel workspace in the same resource group, or set `existingDcrResourceId` + `existingLogsIngestionEndpoint` to reuse an existing DCR in another resource group or subscription.
- Optional: set `enableDurableQueue = false` to omit Service Bus for direct-to-DCR mode (callers must retry `429`/`503`), or set `enableApim = false` if you only want the Function App + Service Bus + Key Vault + DCR.

### 2. Preview the plan (zero Azure mutations)

```bash
./deploy/azure-serverless/deploy.sh \
  --resource-group rg-bower-serverless \
  --location australiaeast \
  --params deploy/azure-serverless/parameters.bicepparam \
  --subscription <subscription-id>
```

Or with PowerShell 7:

```powershell
./deploy/azure-serverless/Deploy-BowerServerless.ps1 `
  -ResourceGroupName rg-bower-serverless `
  -Location australiaeast `
  -ParamsFile deploy/azure-serverless/parameters.bicepparam
```

### 3. Apply and publish the Function App

After reviewing the `what-if` output, identities, and estimated cost:

```bash
./deploy/azure-serverless/deploy.sh \
  --resource-group rg-bower-serverless \
  --location australiaeast \
  --params deploy/azure-serverless/parameters.bicepparam \
  --subscription <subscription-id> \
  --apply \
  --publish-function
```

`--apply` refuses to run without `--subscription`, because the Azure CLI default may point at another tenant.
The script prints the target subscription and tenant before it does anything.

`--publish-function` runs `dotnet publish src/Bower.Functions.Collector -c Release`, zips the package, uploads it to the Function's publish endpoint with your Entra token, and waits until `/health` answers. For private networking see [below](#publish-to-a-private-function).

### 4. Verify posture and prove Sentinel delivery

```bash
./deploy/azure-serverless/verify.sh --resource-group rg-bower-serverless --subscription <subscription-id>
```

Then send an authenticated canary event to the `internalIngestUrl` output and confirm arrival in `BowerSecurity_CL` using a separate read-only Log Analytics identity. HTTP `202` confirms enqueue (durable mode) or Logs Ingestion acceptance (direct mode), never Sentinel indexing on its own.

**Send a bare UUID as `eventId`** (v4 or v7) and keep it the same on every retry. A prefixed, suffixed or
shortened id such as `evt-<uuid>` or `order-12345678` can pass an identity-number checksum by chance. Bower then
quarantines the event as `event-id-redacted` and answers `503`, and no retry of that id can succeed. Carry any prefix
in another field. See [UUIDs and dashless GUIDs](../privacy/privacy-secret-engine.md#uuids-and-dashless-guids).

## Private networking mode (VNet + Private Endpoints)

When you want to disable `publicNetworkAccess` on the Function App, host Storage, Service Bus, and Key Vault — while still avoiding Container Apps, NFS, and Application Gateway — copy the private baseline instead:

```bash
cp deploy/azure-serverless/parameters.private.example.bicepparam deploy/azure-serverless/parameters.bicepparam
```

Setting `enablePrivateNetworking = true` automatically provisions:

- A lean VNet (`10.65.0.0/16` default) with three purpose-built subnets:
  - `snet-func` (`/24`, delegated to `Microsoft.App/environments` for Flex Consumption outbound VNet integration)
  - `snet-apim` (`/24`, delegated to `Microsoft.Web/serverFarms` for APIM `StandardV2` outbound VNet integration)
  - `snet-pe` (`/24`, default-deny NSG permitting HTTPS `443` from `snet-func`/`snet-apim` and AMQP `5671-5672` from `snet-func`)
- VNet-linked Private DNS Zones (`privatelink.azurewebsites.net`, `privatelink.blob.*`, `privatelink.table.*`, `privatelink.servicebus.windows.net`, `privatelink.vaultcore.azure.net`)
- Private Endpoints for every backend service and `publicNetworkAccess = Disabled`

Both `preflight.sh` and `main.bicep` fail closed if `enablePrivateNetworking = true` is paired with `apimSku = 'BasicV2'` (APIM Basic v2 lacks outbound VNet integration) or `serviceBusSku = 'Standard'` (Service Bus Standard lacks Private Endpoints).

### Publish to a private Function

The private Function's publish endpoint is unreachable from outside the VNet, so an upload from a workstation or a
hosted build agent fails with `403`. Pass a storage account you control instead, on which you hold **Storage Blob Data
Contributor**:

```bash
./deploy/azure-serverless/deploy.sh \
  --resource-group rg-bower-serverless \
  --params deploy/azure-serverless/parameters.bicepparam \
  --subscription <subscription-id> \
  --apply --publish-function --package-storage <storage-account>
```

The script puts the package in a private container, creates a read-only link signed with your Entra identity that expires
in one hour, asks Azure Resource Manager to pull it, and deletes the package afterwards. If the deletion is refused it prints a
warning that names the package to remove. The account must allow
network access from Azure Resource Manager. `Deploy-BowerServerless.ps1` does not support this route; use `deploy.sh`.

### Operate dead letters on a private Function

API Management deliberately does not expose the operator routes, so `GET /v1/dead-letters` and
`POST /v1/dead-letters/replay` need a private path to the Function. **By default nobody has one:** the network security
group admits only the Function and API Management. Arrange access before go-live, because you need it to recover from an
outage:

1. Connect your operators' network (hub, VPN or jump-host network) to the stack's VNet with peering in both directions.
2. Link the private DNS zone `privatelink.azurewebsites.net` to that network, so the Function's name resolves privately.
3. Set `operatorSourceAddressPrefixes` to that network's ranges, for example `['10.66.0.0/24']`, and redeploy. This opens
   HTTPS to the stack's private endpoints; every service behind them still requires an Entra role.
4. Give the operator identity `Bower.Viewer` or `Bower.Operator`. A jump host can use its own managed identity, so no
   secret is stored on it. Assign the role before its first token request: Azure caches managed identity tokens for up
   to a day.

Verify private deployments with:

```bash
./deploy/azure-serverless/verify.sh --resource-group rg-bower-serverless --subscription <subscription-id> --private
```

## Indicative monthly cost bands (Australia East)

Excluding Log Analytics / Sentinel per-GB ingestion charges:

- **Simple durable default (`enableDurableQueue = true`, `serviceBusSku = 'Standard'`, `apimSku = 'BasicV2'`, `enablePrivateNetworking = false`):** Flex Consumption + Service Bus Standard + ZRS Storage + Key Vault + APIM Basic v2 — **~$200–$300/month** (or **~$25–$60/month** if `enableApim = false`).
- **Minimal direct mode (`enableDurableQueue = false`, `apimSku = 'BasicV2'`, `enablePrivateNetworking = false`):** omits Service Bus — **~$180–$260/month**.
- **Private VNet durable mode (`enablePrivateNetworking = true`, `enableDurableQueue = true`, `serviceBusSku = 'Premium'` 1 MU, `apimSku = 'StandardV2'`):** adds APIM Standard v2 + Service Bus Premium + Private Endpoints/DNS — **~$1,650–$2,100/month**.

## Honest limits

- **No Management Console or Management API:** Dead-letter inspection (`GET /v1/dead-letters`) and replay (`POST /v1/dead-letters/replay`) are called directly on the Function App with an Entra operator token (`Bower.Viewer` / `Bower.Operator`), not via the web console. Operator DLQ routes are intentionally omitted from the APIM producer gateway.
- **No tamper-evident local ledger or stateful suppression windows:** Use the full collector stack (`deploy/azure/` or on-premises) where a SQLite WAL ledger, AMA spool output, or pack parser endpoints (`/v1/packs/...`) are required.
- **Live qualification status:** Both versions were deployed with these scripts and tested end to end in `australiaeast` on 24 December 2026 ([`serverless-apim-20261224`](../evidence/serverless-apim-20261224/README.md)). Outage recovery, updates under live traffic, and 400 events a second for 5 minutes were also tested on the private version, with every accepted event matched in Sentinel by its ID. None of this is a soak; see the evidence for everything that was not tested.

## Updating a running stack

Re-run `deploy.sh --apply --publish-function` with the new code or parameters. In the live test, a redeploy with a new
package under steady traffic answered `503` for about 10 seconds. Producers that retried with the same `eventId` lost
nothing, and the longest wait was 13 seconds. Producers must retry `429`, `5xx` and connection failures for at least a
minute; one that gives up at once loses events during an update.

## Capacity

By default API Management allows each internal producer identity 6,000 requests a minute (100 a second) and answers `429`
above that. Raise `internalRateLimitCalls` for a busier producer.

The private version held 400 events a second for 5 minutes in two separate runs, with 2 or 3 `503` replies in 120,000
requests. Short bursts varied: one run took 800 a second without errors, while another returned a few `503` replies and
slow responses at 400. Treat these as observations, not guarantees, test at your own peak rate, and make sure producers
retry. See the [live evidence](../evidence/serverless-apim-20261224/README.md).

## Alerts for undelivered events

HTTP `202` means an event is safely queued, not that it reached Sentinel. If the destination stays unavailable, events
move to the dead-letter queue and stay there until an operator replays them. The stack creates two Azure Monitor alerts:

| Alert | Fires when | Severity |
| --- | --- | --- |
| `<prefix>-queue-dead-letters` | any event is in the dead-letter queue | 1 |
| `<prefix>-queue-backlog` | more than `queueBacklogAlertThreshold` events are waiting (default 5,000) | 2 |

Set `alertActionGroupResourceIds` to the action groups that page your team. **With no action group the alerts appear in
Azure Monitor but notify nobody.**

## Gateway request logs

API Management request logs are written to the workspace's `AzureDiagnostics` table (`ResourceProvider == "MICROSOFT.APIMANAGEMENT"`), not to `ApiManagementGatewayLogs`.

## Safe teardown

```bash
# Dry-run preview (default)
./deploy/azure-serverless/destroy.sh --resource-group rg-bower-serverless --subscription <subscription-id>

# Explicit deletion
BOWER_ALLOW_DESTROY=yes ./deploy/azure-serverless/destroy.sh --resource-group rg-bower-serverless --subscription <subscription-id> --confirm
```
