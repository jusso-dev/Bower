# Bower on Microsoft Azure — Deployment Guide

This guide walks platform and security administrators through deploying, hardening, verifying, and upgrading self-hosted Bower on **Microsoft Azure** using the Bicep templates and operational automation scripts under `deploy/azure/`.

Every deployment is **plan-first** and **idempotent**: running `deploy.sh` or `Deploy-BowerAzure.ps1` previews changes via `az deployment group what-if` without modifying Azure until you explicitly pass `--apply` or `-Apply`.

## Contents

1. [What gets deployed](#1-what-gets-deployed)
2. [Prerequisites & workstation tooling](#2-prerequisites--workstation-tooling)
3. [Azure RBAC roles required](#3-azure-rbac-roles-required)
4. [Building & pinning container images in ACR](#4-building--pinning-container-images-in-acr)
5. [First-time deployment (plan-first)](#5-first-time-deployment-plan-first)
6. [Optional enterprise & sovereign features](#6-optional-enterprise--sovereign-features)
7. [Post-deployment verification (12-point check)](#7-post-deployment-verification-12-point-check)
8. [Upgrades & rollbacks](#8-upgrades--rollbacks)
9. [Complete Bicep parameter & output reference](#9-complete-bicep-parameter--output-reference)
10. [Troubleshooting](#10-troubleshooting)

---

## 1. What gets deployed

![Bower on Microsoft Azure logical architecture](diagrams/export/01-logical-architecture.png)

One Azure resource group holds one isolated Bower environment (`dev`, `staging`, or `prod`). Globally unique resources append a deterministic 6-character suffix from `uniqueString(resourceGroup().id, namePrefix)` so parallel environments never collide.

| Layer | Resources (`deploy/azure/main.bicep`) | Security & Availability Posture |
| --- | --- | --- |
| **Networking** | `vnet-<prefix>` (`10.64.0.0/16`), `snet-appgw` (`/24`), `snet-aca` (`/23`), `snet-pe` (`/24`), `nsg-<prefix>-appgw`, `nsg-<prefix>-pe`, Private DNS Zones | Default-deny NSGs; Private Endpoints enforce `privateEndpointNetworkPolicies: Enabled`; internal CAE has zero public IP |
| **Compute** | `cae-<prefix>` (Workload Profiles), `bower-web` (2–4 replicas), `bower-management-api` (`1..1`), optional `bower-collector` (`1..1`) | Chiseled Native AOT Linux images, non-root UIDs (`1654` / `101`), HTTPS-only ingress (`allowInsecure: false`), Startup/Readiness/Liveness probes |
| **Durable SQLite Storage** | `st<prefix><hash>` (`FileStorage`, `Premium_ZRS`), NFSv3 shares `bower-management-data` & `bower-collector-queue`, `pe-<prefix>-file` | `publicNetworkAccess: Disabled`, `allowSharedKeyAccess: false`, `allowBlobPublicAccess: false`, 14-day share soft delete, POSIX locking for single-writer SQLite WAL |
| **Secrets & TLS** | `kv-<prefix>-<hash>`, `pe-<prefix>-kv`, `privatelink.vaultcore.azure.net` | RBAC-only (`enableRbacAuthorization: true`), 90-day soft delete, purge protection enabled, audit diagnostics to Log Analytics |
| **Identities** | `id-<prefix>-acr-pull`, `id-<prefix>-mgmt`, `id-<prefix>-collector`, optional `id-<prefix>-appgw` | Plane-separated User-Assigned Managed Identities; zero static Azure storage or DCR keys |
| **Edge WAF (Optional)** | `agw-<prefix>`, `waf-<prefix>`, `pip-<prefix>-appgw` | `WAF_v2` Prevention mode, OWASP DRS 2.1 + Bot Manager 1.0, `AppGwSslPolicy20220101S`, Key Vault PFX TLS cert |
| **Sentinel Pipeline** | Canonical `../bicep/main.bicep` module: `BowerSecurity_CL` table, DCE, Direct DCR, optional AMPLS | Exact parity with `SentinelSchema.Default`; collector MI granted `Monitoring Metrics Publisher` on that single DCR only |

See [Reference Architecture](reference-architecture.md) and [Threat Model & Least Privilege](threat-model.md) for all seven official-icon diagrams.

---

## 2. Prerequisites & workstation tooling

### Azure subscription & region

- An active Azure subscription (Pay-As-You-Go, Enterprise Agreement, or CSP) in your Microsoft Entra ID tenant.
- Recommended Australian regions: **`australiaeast`** (Sydney — 3 Availability Zones; required for `enableZoneRedundancy = true`) or **`australiacentral`** (Canberra — Australian Government workloads). `australiasoutheast` (Melbourne) is supported with `enableZoneRedundancy = false`.
- `deploy/azure/main.bicep` and `preflight.sh` reject non-Australian regions by default unless `allowNonAustralianRegion = true` is explicitly approved.
- Required Azure resource providers: `Microsoft.App`, `Microsoft.ContainerRegistry`, `Microsoft.Insights`, `Microsoft.KeyVault`, `Microsoft.ManagedIdentity`, `Microsoft.Network`, `Microsoft.OperationalInsights`, `Microsoft.Storage`.

### Workstation CLI tools

| Tool | Minimum Version | Install (macOS) | Install (Windows) |
| --- | --- | --- | --- |
| Azure CLI (`az`) | `2.65+` | `brew install azure-cli` | `winget install Microsoft.AzureCLI` |
| Bicep CLI (`az bicep`) | `0.34+` | `az bicep install` | `az bicep install` |
| PowerShell 7 (`pwsh`) | `7.4+` | `brew install --cask powershell` | `winget install Microsoft.PowerShell` |
| `openssl` | `3.x` | Built-in / Homebrew | Built-in / Git Bash |

Sign in and confirm the target tenant and subscription:

```bash
az login --tenant <tenant-guid>
az account set --subscription <subscription-guid>
az account show --query "{name:name, id:id, tenantId:tenantId, user:user.name}" -o table
```

---

## 3. Azure RBAC roles required

| Mode | Required Deployment-Time Role | Notes |
| --- | --- | --- |
| **Recommended (Zero-Trust Managed Identities)** | **Contributor** + **Role Based Access Control Administrator** (or **Owner**) on the target resource group (plus ACR resource group if separate) | Required once at deploy time to create the scoped `AcrPull`, `Key Vault Secrets User`, `Monitoring Metrics Publisher`, and `Log Analytics Reader` role assignments. Runtime workloads hold zero control-plane roles. |
| **Initial Key Vault Secret Seeding** | **Key Vault Secrets Officer** (temporary via Entra PIM) on `kv-<prefix>-<hash>` | Used once to seed `bower-collector-ingest-token`, ECDSA signing keys, and the TLS PFX certificate. Revoke after bootstrap. |

Full runtime Managed Identity scoping is documented in [Threat Model & Least Privilege — Section 3](threat-model.md#3-least-privilege-azure-rbac-matrix).

---

## 4. Building & pinning container images in ACR

![Bower on Microsoft Azure build, Bicep IaC and safe upgrade pipeline](diagrams/export/05-deployment-pipeline.png)

Bower's Dockerfiles (`deploy/docker/Dockerfile`, `Dockerfile.management`, `Dockerfile.web`) compile Native AOT Linux executables using BuildKit multi-arch syntax (`FROM --platform=$BUILDPLATFORM`). Build natively on `linux/amd64` inside your private Azure Container Registry using `az acr run` and `deploy/azure/acr-build.yaml` — no local Docker daemon or QEMU emulation is required:

```bash
# 1. Create the resource group (if not already present)
az group create -n rg-bower-prod -l australiaeast --tags application=bower managed-by=bicep

# 2. Provision the private ACR (adminUserEnabled: false)
ACR_NAME=$(az deployment group create \
  -g rg-bower-prod \
  -n bower-prod-acr \
  -f deploy/azure/acr.bicep \
  -p namePrefix=bower-prod location=australiaeast skuName=Standard \
  --query properties.outputs.acrName.value -o tsv)

ACR_ID=$(az acr show -g rg-bower-prod -n "$ACR_NAME" --query id -o tsv)
ACR_SERVER=$(az acr show -g rg-bower-prod -n "$ACR_NAME" --query loginServer -o tsv)

# 3. Build all three linux/amd64 images natively inside ACR using BuildKit
BOWER_VERSION=$(tr -d '[:space:]' < VERSION)
COMMIT_SHA=$(git rev-parse --short=7 HEAD)
TAG="${BOWER_VERSION}-${COMMIT_SHA}"

az acr run \
  --registry "$ACR_NAME" \
  --resource-group rg-bower-prod \
  --file deploy/azure/acr-build.yaml \
  --platform linux/amd64 \
  --set "TAG=${TAG}" \
  --set "BOWER_VERSION=${BOWER_VERSION}" \
  .

# 4. Resolve immutable @sha256 digests (never deploy :latest)
for img in bower-collector bower-management bower-web; do
  DIGEST=$(az acr repository show --name "$ACR_NAME" --image "${img}:${TAG}" --query digest -o tsv)
  echo "${img}: ${ACR_SERVER}/${img}@${DIGEST}"
done
```

---

## 5. First-time deployment (plan-first)

### Step 5.1 — Prepare Entra ID App Registrations

Create the Microsoft Entra ID API and SPA app registrations before running Bicep (see [Microsoft Entra ID Authentication](entra-authentication.md) and `deploy/entra/`). Record:

- `entraTenantId`
- `entraApiAudience` (for example `api://<api-app-id>`)
- `entraSpaClientId`
- `entraApiScope` (for example `api://<api-app-id>/access_as_user`)

### Step 5.2 — Configure `parameters.bicepparam`

Copy the baseline parameter file (`parameters.bicepparam` is git-ignored):

```bash
cp deploy/azure/parameters.example.bicepparam deploy/azure/parameters.bicepparam
```

Populate the three pinned `@sha256` image digests, `acrResourceId`, your Entra ID settings, `customDomain`, and explicit `allowedIngressCidrs`.

> **Two-stage bootstrap when enabling Application Gateway WAF v2 or `bower-collector`:**
> On a brand-new resource group, `kv-<prefix>-<hash>` does not yet contain `bower-collector-ingest-token` or `bower-tls-cert`. Run Stage 1 with `enableCollectorApp = false`, `enableApplicationGateway = false`, `keyVaultPublicNetworkAccess = 'Enabled'`, and `keyVaultAllowedIpCidr = '<your-ip>/32'`. Seed the secrets directly into Key Vault (never into Git or stdout), then run Stage 2 with `keyVaultPublicNetworkAccess = 'Disabled'`, `enableCollectorApp = true`, and `enableApplicationGateway = true`.

### Step 5.3 — Preview (`what-if`) and Apply

**macOS / Linux / WSL:**

```bash
# Plan-only preview (runs preflight.sh + az deployment group what-if; makes zero changes)
./deploy/azure/deploy.sh \
  --resource-group rg-bower-prod \
  --location australiaeast \
  --params deploy/azure/parameters.bicepparam

# Apply after reviewing the plan, identities, and costs
./deploy/azure/deploy.sh \
  --resource-group rg-bower-prod \
  --location australiaeast \
  --params deploy/azure/parameters.bicepparam \
  --apply
```

**Windows / PowerShell 7:**

```powershell
# Plan-only preview
./deploy/azure/Deploy-BowerAzure.ps1 `
  -ResourceGroupName rg-bower-prod `
  -Location australiaeast `
  -ParamsFile deploy/azure/parameters.bicepparam

# Apply after review
./deploy/azure/Deploy-BowerAzure.ps1 `
  -ResourceGroupName rg-bower-prod `
  -Location australiaeast `
  -ParamsFile deploy/azure/parameters.bicepparam `
  -Apply
```

### Step 5.4 — Seed Key Vault Secrets Out-of-Band

Never print secrets to stdout or store them in `.bicepparam`:

```bash
KV_NAME=$(az keyvault list -g rg-bower-prod --query '[0].name' -o tsv)

# Generate a strong 32-byte random collector ingest token directly into Key Vault
az keyvault secret set \
  --vault-name "$KV_NAME" \
  --name bower-collector-ingest-token \
  --value "$(openssl rand -hex 32)" \
  --output none

# Import your corporate/public TLS PFX certificate for Application Gateway WAF v2
az keyvault certificate import \
  --vault-name "$KV_NAME" \
  --name bower-tls-cert \
  --file /secure/path/bower.pfx \
  --output none
```

Immediately restore `keyVaultPublicNetworkAccess = 'Disabled'` and clear `keyVaultAllowedIpCidr = ''` on the Stage 2 apply.

---

## 6. Optional enterprise & sovereign features

### 6.1 — Azure Monitor Private Link Scope (AMPLS)

Set `enablePrivateLinkScope = true` in `parameters.bicepparam`. `deploy/azure/main.bicep` passes `privateLinkScopeName` and `snet-pe` into `../bicep/main.bicep`, binding the DCE and Log Analytics Workspace to a `PrivateOnly` AMPLS with a Private Endpoint inside `snet-pe`. Coordinate with your network owner to link `privatelink.monitor.azure.com`, `privatelink.oms.opinsights.azure.com`, `privatelink.ods.opinsights.azure.com`, and `privatelink.agentsvc.azure-automation.net` Private DNS Zones to the spoke VNet.

### 6.2 — Serverless Durable Intake (Azure Functions + Service Bus + APIM)

When cloud-native workloads or external partners need secretless Entra-authenticated serverless intake with horizontal autoscale and dead-letter replay, deploy the companion `deploy/azure-function/main.bicep` template (see [Azure Functions deployment](../deployment/azure-function.md) and [Durable Azure ingest decision](../architecture/durable-azure-ingest-decision.md)). Use `serviceBusSku = 'Premium'` with `enablePrivateEndpoints = true` for PROTECTED workloads.

### 6.3 — Attaching an Existing Microsoft Sentinel Workspace

Pass `existingWorkspaceName = '<your-sentinel-workspace>'` (in the same resource group) to skip creating a new workspace and wire `BowerSecurity_CL`, DCE, DCR, and diagnostic settings directly into your existing Sentinel workspace.

---

## 7. Post-deployment verification (12-point check)

Run the automated posture verification script after applying:

```bash
./deploy/azure/verify.sh --resource-group rg-bower-prod --name-prefix bower-prod
```

Or in PowerShell 7:

```powershell
./deploy/azure/Test-BowerAzure.ps1 -ResourceGroupName rg-bower-prod -NamePrefix bower-prod
```

The verifier confirms all 12 security and operational invariants:
1. Resource group location matches Australian region expectations.
2. Key Vault enforces RBAC, purge protection, and `publicNetworkAccess = Disabled`.
3. Azure Files Premium NFSv3 disables shared keys, public blob access, and public network access.
4. `nsg-<prefix>-pe` exists on `snet-pe`.
5. Container Apps Environment is internal-only (`internal: true`).
6. `bower-management-api` enforces strictly `1..1` single-writer scale.
7. `bower-management-api` image is pinned by immutable `@sha256` digest.
8. `bower-web` enforces HTTPS-only ingress (`allowInsecure: false`).
9. `bower-collector` (when enabled) enforces strictly `1..1` single-writer scale.
10. Sentinel Data Collection Rule is provisioned.
11. Application Gateway WAF v2 (when enabled) runs in `Prevention` mode.
12. Key Vault audit diagnostics stream to Log Analytics.

Finally, prove real Sentinel delivery by sending a scoped test event and running a Sentinel KQL verification query against `BowerSecurity_CL` (see [Your first verified event](../getting-started/first-event.md) and [Operations Runbook](operations-runbook.md)).

---

## 8. Upgrades & rollbacks

### Zero-loss upgrade procedure

1. Capture an online SQLite `.backup` of `management.db` (see [Operations Runbook](operations-runbook.md)).
2. Build and pin the new `linux/amd64` `@sha256` digests in ACR (`./deploy/azure/deploy.sh --build-images ...`).
3. Update `managementApiImage`, `managementWebImage`, and `collectorImage` in `parameters.bicepparam`.
4. Run `./deploy/azure/deploy.sh` (preview `what-if`), inspect the diff, then run with `--apply`.
5. Re-run `./deploy/azure/verify.sh` and confirm `/health` and `/healthz` probes pass.

Because durable state resides on the private NFSv3 shares, queued events and management approvals survive container revision rollouts without loss.

### Rollback

Re-pin the previous known-good `@sha256` digests in `parameters.bicepparam` and run `./deploy/azure/deploy.sh --apply`. Repeat deployments converge in 1–2 minutes.

---

## 9. Complete Bicep parameter & output reference

### Parameters (`deploy/azure/main.bicep`)

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `location` | `string` | `'australiaeast'` | Target Azure region (Australian regions enforced unless overridden) |
| `allowNonAustralianRegion` | `bool` | `false` | Explicit opt-in required to deploy outside Australia |
| `namePrefix` | `string` | `'bower-prod'` | Short resource prefix (3–16 chars) |
| `environmentName` | `string` | `'prod'` | Environment stamp applied to events and tags |
| `managementApiImage` | `string` | *(required)* | Pinned `@sha256` image for `bower-management-api` |
| `managementWebImage` | `string` | *(required)* | Pinned `@sha256` image for `bower-web` |
| `enableCollectorApp` | `bool` | `true` | Deploy internal durable `bower-collector` Container App |
| `collectorImage` | `string` | `''` | Pinned `@sha256` image for `bower-collector` |
| `acrResourceId` | `string` | `''` | Private ACR resource ID for `id-*-acr-pull` `AcrPull` grant |
| `existingWorkspaceName` | `string` | `''` | Existing Sentinel/Log Analytics workspace name in RG (empty creates new) |
| `logRetentionInDays` | `int` | `365` | Log Analytics retention in days (30–730) |
| `entraTenantId` | `string` | *(required)* | Microsoft Entra ID tenant GUID |
| `entraApiAudience` | `string` | *(required)* | Management API Entra audience URI |
| `entraSpaClientId` | `string` | *(required)* | Management Console Entra SPA client ID |
| `entraApiScope` | `string` | *(required)* | Delegated API scope requested by the console |
| `customDomain` | `string` | `''` | Public HTTPS hostname (for example `bower.agency.gov.au`) |
| `internalIngressOnly` | `bool` | `true` | Keep Container Apps Environment internal-only with no public IP |
| `enableApplicationGateway` | `bool` | `false` | Deploy Application Gateway WAF v2 edge in `snet-appgw` |
| `tlsCertificateKeyVaultUri` | `string` | `''` | Key Vault versionless URI of the AppGW TLS PFX certificate |
| `allowedIngressCidrs` | `array` | `[]` | Explicit office/VPN IPv4 CIDRs allowed on AppGW TCP 443 |
| `allowInternetIngress` | `bool` | `false` | Permit `0.0.0.0/0` on AppGW TCP 443 (keep `false` unless explicitly approved) |
| `enableZoneRedundancy` | `bool` | `true` | Enable 3-AZ redundancy across AppGW, CAE, and `Premium_ZRS` NFSv3 |
| `enablePrivateLinkScope` | `bool` | `false` | Create AMPLS (`PrivateOnly`) + Private Endpoint in `snet-pe` |
| `keyVaultPublicNetworkAccess` | `string` | `'Disabled'` | Keep `'Disabled'` in steady state; `'Enabled'` briefly for initial seeding |
| `keyVaultAllowedIpCidr` | `string` | `''` | Single operator IPv4 CIDR permitted during initial KV seeding |
| `collectorIngestSecretName` | `string` | `'bower-collector-ingest-token'` | Key Vault secret name for collector bearer token |
| `collectorProducerScopesJson` | `string` | `'[]'` | Exact reviewed producer scope tuples JSON (empty denies all) |
| `collectorQueueMaxBytes` | `int` | `10737418240` | Collector SQLite queue cap in bytes (10 GiB default on 100 GiB NFS share) |
| `vnetAddressPrefix` | `string` | `'10.64.0.0/16'` | VNet CIDR block |
| `appGatewaySubnetPrefix` | `string` | `'10.64.0.0/24'` | Application Gateway subnet CIDR |
| `containerAppsSubnetPrefix` | `string` | `'10.64.2.0/23'` | Container Apps delegated subnet CIDR (`/23` minimum) |
| `privateEndpointsSubnetPrefix` | `string` | `'10.64.4.0/24'` | Private Endpoints subnet CIDR |

### Outputs

`resourceGroupLocation`, `vnetId`, `containerAppsEnvironmentName`, `containerAppsDefaultDomain`, `managementWebFqdn`, `managementApiInternalFqdn`, `collectorFqdn`, `applicationGatewayPublicIp`, `keyVaultName`, `keyVaultUri`, `nfsStorageAccountName`, `workspaceName`, `dataCollectionEndpoint`, `dataCollectionRuleImmutableId`, `streamName`, `tableName`, `privateLinkScopeId`, `managementIdentityPrincipalId`, `collectorIdentityPrincipalId`, `acrPullIdentityPrincipalId`. Zero secret values are ever emitted.

---

## 10. Troubleshooting

| Symptom | Likely Cause | Fix |
| --- | --- | --- |
| `preflight.sh` fails with `Non-Australian region rejected` | `location` is outside Australia | Set `location = 'australiaeast'` (or obtain written approval and set `allowNonAustralianRegion = true`) |
| `bower-collector` fails startup with unresolved Key Vault error | `bower-collector-ingest-token` not seeded in Key Vault before enabling `enableCollectorApp = true` | Seed the secret out-of-band (Step 5.4), verify `kvCollectorSecretsUser` role propagation (up to 2 min), and restart the revision |
| `bower-collector` rejects events with HTTP `403` | `collectorProducerScopesJson` is still default-deny `'[]'` | Review producer tuples per [Producer scopes](../security/producer-scopes.md), update `collectorProducerScopesJson`, and re-apply |
| `bower-web` returns HTTP `502` from Application Gateway | Private DNS zone for internal CAE domain not linked or `bower-web` `/healthz` unhealthy | Confirm `acaPrivateDns` module deployed `*` A record to `cae.properties.staticIp` and check `bower-web` console logs in Log Analytics |
| `enableZoneRedundancy = true` fails in `australiasoutheast` | `australiasoutheast` does not support Availability Zones for Container Apps Workload Profiles | Deploy in `australiaeast` or `australiacentral`, or set `enableZoneRedundancy = false` |
| `az acr run` fails to pull base images | Missing ACR network egress or invalid tag | Verify `acr-build.yaml` runs with `--platform linux/amd64` and `VERSION` file exists at repository root |
