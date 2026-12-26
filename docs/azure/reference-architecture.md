# Bower Azure Reference Architecture

Bower runs as a customer-owned, single-subscription zero-trust security telemetry bridge on **Azure Container Apps (Workload Profiles)** deployed via `deploy/azure/main.bicep`, with optional serverless durable intake on **Azure Functions + Azure Service Bus** (`deploy/azure-function/main.bicep`). Every component (Management Console, Management API, durable collector/relay, SQLite WAL storage, Key Vault, private registry, Data Collection Endpoint, Data Collection Rule, and Microsoft Sentinel workspace) stays inside the customer's own Azure subscription and chosen Australian region (`australiaeast`, `australiasoutheast`, or `australiacentral`).

All architecture figures below are generated deterministically from `docs/azure/diagrams/build_drawio.py` into an editable multi-page draw.io workbook (`docs/azure/diagrams/bower-azure.drawio`) using official Microsoft Azure icons.

---

## 1. Logical Architecture

![Bower on Microsoft Azure logical architecture](diagrams/export/01-logical-architecture.png)

### Core Components

| Azure Service | Resource Name Pattern | Purpose | Minimum Production Sizing |
| --- | --- | --- | --- |
| **Azure Container Apps Environment** | `cae-<prefix>` | VNet-integrated Workload Profiles environment (`Consumption`, `internal: true` by default) | 1 environment per deployment (`zoneRedundant: true`) |
| **Container App: Management Web** | `bower-web` | Unprivileged nginx SPA (`Dockerfile.web`, UID `101`, port `8080`), injects Entra settings at startup via `/config.js` and proxies `/api/*` | `0.25 vCPU / 0.5 GiB`, 2–4 replicas HA |
| **Container App: Management API** | `bower-management-api` | Native AOT ASP.NET Core API (`Dockerfile.management`, UID `1654`, port `4320`), Entra JWT RS256, collector enrolment, approval audit log, ECDSA command/profile signing, DLQ replay | `0.5 vCPU / 1 GiB`, **strictly `1..1` replica** (SQLite WAL single writer) |
| **Container App: Durable Collector / Relay** | `bower-collector` | Native AOT collector (`Dockerfile`, UID `1654`, port `4319` / optional mTLS `4443`), redacts before persistence into SQLite WAL, publishes to `Custom-BowerSecurity` via Managed Identity | `1.0 vCPU / 2 GiB`, **strictly `1..1` replica** per collector instance |
| **Azure Files Premium (NFSv3)** | `st<prefix><hash>` (`FileStorage`) | Zone-redundant POSIX block-locking file shares (`bower-management-data`, `bower-collector-queue`) mounted over Private Endpoint for single-writer SQLite WAL durability | `Premium_ZRS`, 100 GiB per share, `publicNetworkAccess: Disabled`, `allowSharedKeyAccess: false` |
| **Azure Key Vault** | `kv-<prefix>-<hash>` | RBAC-only secret and certificate store (collector ingest token, ECDSA signing keys, Application Gateway TLS PFX) | `Standard` (or `Premium` HSM for PROTECTED), 90d soft delete, purge protection, Private Endpoint |
| **Azure Container Registry (Companion)** | `cr<prefix><hash>` | Hosts pinned `linux/amd64` Native AOT images (`@sha256:...`), pulled via `id-<prefix>-acr-pull` Managed Identity (`AcrPull` only) | `Standard` (small prod); `Premium` + Private Link (PROTECTED) |
| **Application Gateway WAF v2 (Optional)** | `agw-<prefix>` + `waf-<prefix>` | Public or corporate-CIDR HTTPS edge terminating TLS 1.2+ (`AppGwSslPolicy20220101S`) with OWASP DRS 2.1 + Bot Manager 1.0 in **Prevention** mode | `WAF_v2`, 2–4 autoscale units across Zones 1–3 |
| **Data Collection Endpoint & Rule** | `<prefix>-<hash>-dce` / `-dcr` | Canonical `deploy/bicep/main.bicep` ingestion pipeline matching `SentinelSchema.Default` verbatim | 1 DCE + 1 Direct DCR per workspace |
| **Log Analytics Workspace & Microsoft Sentinel** | `law-<prefix>-<hash>` | `BowerSecurity_CL` Analytics table (90–365d interactive + archive), Sentinel ASVS analytics rules, and platform diagnostics | `PerGB2018`, 90d minimum (365d+ recommended for ISM) |
| **Optional Serverless Collector** | `deploy/azure-function/main.bicep` | Flex Consumption Azure Functions + Entra `Bower.Producer` + Azure Service Bus duplicate-detection queue + Table Storage conflict ledger | Elastic Consumption + Service Bus Standard (or Premium PE for PROTECTED) |
| **Microsoft Entra ID** | Customer tenant | Operator OIDC JWT RS256 sign-in, 5 Bower App Roles, Conditional Access, phishing-resistant MFA | Existing customer tenant |

All globally unique resource names (Storage Account, Key Vault, ACR, default Log Analytics Workspace) append a deterministic 6-character suffix derived from `uniqueString(resourceGroup().id, namePrefix)` so separate environments and repeat idempotent Bicep runs never collide.

### Why Single-Writer `1..1` + Azure Files Premium NFSv3?

Bower's `Bower.Management.Api` (`management.db`) and `Bower.Collector` (`queue.db`) persist state in SQLite WAL mode with `synchronous=FULL` so acknowledged events are never lost across process crashes or host restarts. SMB/CIFS shares (including App Service shared `/home`) do not provide reliable POSIX advisory locking for SQLite WAL. Mounting **Azure Files Premium NFSv3** (`StorageType: NfsAzureFile`, `Premium_ZRS`) over a Private Endpoint into a strictly single-replica (`minReplicas: 1, maxReplicas: 1`) Container App preserves both POSIX file locking and zone-redundant durability.

For elastic, high-volume cloud-native application producers that need horizontal autoscaling without managing a SQLite queue, deploy the companion **Azure Functions + Azure Service Bus** intake (`deploy/azure-function/main.bicep`, documented in [Durable Azure ingest decision](../architecture/durable-azure-ingest-decision.md)).

---

## 2. Network Topology & Data Flows

![Bower on Microsoft Azure VNet segmentation and data flows](diagrams/export/02-network-data-flows.png)

### VNet & Subnet Layout (Default `10.64.0.0/16`)

| Subnet | Default CIDR | Delegation / NSG | Purpose |
| --- | --- | --- | --- |
| `snet-appgw` | `10.64.0.0/24` | `nsg-<prefix>-appgw` | Hosts Application Gateway WAF v2 (`GatewayManager` 65200–65535, `AzureLoadBalancer`, HTTPS 443 from explicit `allowedIngressCidrs`, default-deny all other inbound) |
| `snet-aca` | `10.64.2.0/23` | Delegated to `Microsoft.App/environments` | Hosts internal Container Apps Workload Profiles environment (`bower-web`, `bower-management-api`, optional `bower-collector`) |
| `snet-pe` | `10.64.4.0/24` | `nsg-<prefix>-pe` (`privateEndpointNetworkPolicies: Enabled`) | Hosts Private Endpoints for Azure Files Premium NFSv3 (`TCP 2049`), Azure Key Vault (`TCP 443`), and optional AMPLS (`TCP 443`) |

### Network Security Invariants

1. **Zero public storage or vault exposure:** Both `st<prefix><hash>` (NFSv3 FileStorage) and `kv-<prefix>-<hash>` set `publicNetworkAccess: 'Disabled'` and `networkAcls.defaultAction: 'Deny'`. No storage shared keys exist (`allowSharedKeyAccess: false`).
2. **Strict Private Endpoint NSG filtering:** `nsg-<prefix>-pe` enables `privateEndpointNetworkPolicies` and permits **only** `TCP 443` and `TCP 2049` from `snet-aca` (`10.64.2.0/23`), explicitly denying all other VNet inbound traffic at priority `4000`.
3. **Internal-only compute plane:** `internalIngressOnly = true` (default) assigns zero public IP addresses to the Container Apps Environment. A dedicated Private DNS Zone (`<cae-defaultDomain>` with wildcard `*` A record) resolves `bower-web`, `bower-management-api`, and `bower-collector` privately inside the VNet.
4. **Trusted proxy header scoping:** `bower-management-api` sets `BOWER_MANAGEMENT_TRUSTED_PROXIES` strictly to `${containerAppsSubnetPrefix},${appGatewaySubnetPrefix}` so rate limiting and audit logs record accurate operator source IPs without trusting spoofed `X-Forwarded-For` headers.
5. **Private Sentinel ingestion (optional AMPLS):** Setting `enablePrivateLinkScope = true` deploys an Azure Monitor Private Link Scope (`PrivateOnly`) linked to the DCE and Log Analytics Workspace with a Private Endpoint in `snet-pe`.

---

## 3. Identity, Authentication & Secret Separation

![Bower on Microsoft Azure identity, RBAC and Managed Identity separation](diagrams/export/03-identity-access.png)

- **Operator authentication:** Interactive users authenticate through Microsoft Entra ID OIDC (PKCE SPA flow in `bower-web`). `Bower.Management.Api` validates RS256 JWT issuer, audience, signing keys, lifetime, and `roles` server-side (`View`, `Operate`, `Approve`, `Administer`). Development authentication is blocked fail-closed outside `Development`.
- **Collector enrolment:** Edge and cloud collectors enrol using a one-time enrolment token (`10/min/IP` rate limit), generate a local ECDSA P-256 keypair, enter `Pending` until an `Approver` approves them, and authenticate all subsequent heartbeats with key-bound assertions (`EnrolledCollector`).
- **Four isolated User-Assigned Managed Identities:**
  - `id-<prefix>-acr-pull`: `AcrPull` on the single private ACR only.
  - `id-<prefix>-mgmt`: `Key Vault Secrets User` on the single Bower vault + `Log Analytics Reader` on the Sentinel workspace (read-only KQL delivery verification; zero DCR write rights).
  - `id-<prefix>-collector`: `Monitoring Metrics Publisher` on the exact `BowerSecurity_CL` DCR + `Key Vault Secrets User` on the Bower vault (zero workspace read or subscription rights).
  - `id-<prefix>-appgw`: `Key Vault Secrets User` on the Bower vault solely to load the TLS PFX certificate.
- **Unresolved Key Vault reference protection:** `CollectorSettings` rejects any ingest token containing `@Microsoft.KeyVault(` or `@Microsoft.AppConfiguration(` fail-closed so misconfigured secret references are never treated as live bearer credentials.

---

## 4. High-Assurance / PROTECTED Target Topology

![Bower on Microsoft Azure PROTECTED target network topology](diagrams/export/04-protected-network.png)

For Australian Government **PROTECTED** or regulated enterprise deployments (ISM High Assurance, APRA CPS 234 / CPS 230, Essential Eight), deploy `deploy/azure/main.bicep` as a workload spoke peered into a landing-zone hub:

| Control | Bicep Parameter / Azure Landing-Zone Service |
| --- | --- |
| Australian sovereignty guard | `location = 'australiaeast'` (or `'australiacentral'`), `allowNonAustralianRegion = false` |
| Zero public Container Apps IP | `internalIngressOnly = true`, `enableZoneRedundancy = true` |
| Edge WAF & TLS termination | Azure Front Door Premium (Private Link origin) or Application Gateway WAF v2 (`OWASP DRS 2.1` + `Bot Manager 1.0` Prevention) |
| Private Sentinel Logs Ingestion | `enablePrivateLinkScope = true` (AMPLS `PrivateOnly` + Private DNS `privatelink.monitor.azure.com`) |
| Controlled outbound egress | UDR `0.0.0.0/0` on `snet-aca` -> Hub Azure Firewall Premium allowing only Entra ID, ACR, and DCE/AMPLS endpoints |
| On-premises hybrid ingestion | ExpressRoute Private Peering from DMZ Bower Relay (mTLS `4443`) into spoke `bower-collector` or AMPLS |
| HSM-backed Key Vault & ACR Private Link | Upgrade `kv-<prefix>-<hash>` to `Premium` HSM and ACR to `Premium` + Private Endpoint with Defender for Containers scanning |
| Operator break-glass access | Azure Bastion + Entra PIM JIT jump host (zero public SSH/RDP) |
| Long-term ISM audit retention | `logRetentionInDays = 365`, Sentinel table archive `totalRetentionInDays = 2555` (7 years), `CanNotDelete` resource locks |

---

## 5. Build, Signed Packs, Bicep IaC & Safe Upgrade Pipeline

![Bower on Microsoft Azure build, Bicep IaC and safe upgrade pipeline](diagrams/export/05-deployment-pipeline.png)

- **Native AOT container builds:** `deploy/azure/acr-build.yaml` builds `bower-collector`, `bower-management`, and `bower-web` natively on `linux/amd64` inside ACR Tasks with `DOCKER_BUILDKIT=1`; no local Docker daemon or Apple Silicon QEMU emulation is required.
- **Immutable digest pinning:** `preflight.sh`, `deploy.sh`, and `Deploy-BowerAzure.ps1` reject `:latest` fail-closed. Every production deployment references immutable `@sha256:<64-hex>` image digests.
- **Canonical DCR schema parity:** `deploy/azure/main.bicep` calls `../bicep/main.bicep` directly so `SentinelSchema.Default`, the Bicep template, and `bower dcr generate` remain identical under CI verification.
- **Plan-first mutations:** `deploy.sh` and `Deploy-BowerAzure.ps1` run `preflight.sh` and `az deployment group what-if` by default and refuse to mutate Azure resources unless `--apply` / `-Apply` is explicitly supplied.

---

## 6. Six-Layer Security Controls & Collect -> Prove Pipeline

![Bower on Microsoft Azure six-layer security controls](diagrams/export/06-security-controls.png)

Every telemetry event traverses five deterministic, non-scriptable stages (`Collect -> Select -> Arrange -> Deliver -> Prove`):

1. **Collect:** Bounded HTTP, syslog, file tail, Windows Event Log, or cloud pull with strict producer-scope allow-lists (`[]` denies all by default).
2. **Select:** Deterministic `Bower.PolicyEngine` with default-deny for unknown events and ECDSA-verified signed packs.
3. **Arrange:** `Bower.Redaction` strips Australian identifiers (TFN, Medicare, ABN), financial data, secrets, and private keys **strictly before persistence**. Redaction failure rejects the event.
4. **Deliver:** At-least-once durable SQLite WAL (`synchronous=FULL`) or Service Bus queue; nothing is deleted before destination acknowledgement.
5. **Prove:** Delivery to Microsoft Sentinel is proven exclusively by querying `BowerSecurity_CL` and issuing an ECDSA-signed evidence bundle (never by trusting HTTP 202/204 acceptance alone).

---

## 7. Sizing Tiers & Estimated Azure Cost Range

Indicative **Australia East** pay-as-you-go monthly estimates in AUD (excluding customer Entra ID P1/P2, Sentinel GB ingestion volume beyond workspace baseline, and landing-zone hub ExpressRoute/Firewall costs):

| Tier | Compute (ACA) | Durable Storage (NFSv3) | Edge & Registry | Observability & Sentinel Base | Estimated Monthly (AUD) |
| --- | --- | --- | --- | --- | --- |
| **Dev / Evaluation** | `bower-web` 1× `0.25/0.5`, `mgmt-api` 1× `0.5/1`, `collector` 1× `0.5/1` (`enableZoneRedundancy=false`) | `Premium_LRS` FileStorage (2× 100 GiB NFS shares) | Internal-only (no AppGW) + ACR Basic + Key Vault Standard | Log Analytics 30d + DCE/DCR | ~$160 – $260 / mo |
| **SME Production** | `bower-web` 2× `0.25/0.5`, `mgmt-api` 1× `0.5/1`, `collector` 1× `1.0/2` (`enableZoneRedundancy=true`) | `Premium_ZRS` FileStorage (2× 100 GiB NFS shares + PE) | AppGW WAF v2 (min 2) + ACR Standard + Key Vault Standard PE | Log Analytics 90–365d + Sentinel `BowerSecurity_CL` | ~$680 – $1,050 / mo |
| **Enterprise / PROTECTED** | `bower-web` 2–4× `0.5/1`, `mgmt-api` 1× `1.0/2`, `collector` 1× `2.0/4` + optional Functions/Service Bus Premium PE | `Premium_ZRS` FileStorage + scheduled backups | Hub Front Door Premium WAF + Azure Firewall + Bastion + ACR Premium PE + Key Vault Premium HSM + AMPLS | Log Analytics 365d + 7yr Archive + Sentinel ASVS rules | ~$2,500 – $4,300 / mo |

---

## 8. Backup, Logging & Shared Responsibility

- **Platform logging:** Container console/system logs, Key Vault audit events, and Application Gateway WAF/Access/Performance logs stream directly to the Log Analytics Workspace (`law-<prefix>-<hash>`).
- **Backup & recovery:** Azure Files Premium enables 14-day share soft delete; pair this with nightly online SQLite `.backup` exports for `management.db` (see [Operations Runbook](operations-runbook.md)) and run quarterly restore drills.
- **Shared responsibility:** Microsoft operates Azure physical infrastructure, Container Apps runtime isolation, Key Vault HSMs, and Sentinel ingestion endpoints. The customer owns Entra ID Conditional Access, reviewed producer scopes, approved collector identities, signed pack trust keys, image digest pinning, and evidence verification.
