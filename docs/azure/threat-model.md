# Bower on Azure — Threat Model & Least-Privilege Analysis

This document presents the STRIDE threat model, trust boundary analysis, least-privilege Azure RBAC matrix, network least-privilege matrix, and IRAP / Essential Eight / PROTECTED hardening checklist for self-hosting Bower on Microsoft Azure via `deploy/azure/main.bicep`.

> **Template scope:** All least-privilege controls below apply to **`deploy/azure/main.bicep`** (together with canonical `deploy/bicep/main.bicep` and companion `deploy/azure/acr.bicep`). For serverless intake, combine with the trust boundaries documented in [Azure Functions collector](../deployment/azure-function.md) and [Durable Azure ingest decision](../architecture/durable-azure-ingest-decision.md). The ephemeral App Service pilot (`deploy/azure-webapp/main.bicep`) must not be substituted for `deploy/azure/main.bicep` in durable production or PROTECTED assessments.

---

## 1. Threat Model Diagram & Trust Boundaries

![Bower on Microsoft Azure STRIDE threat model and trust boundaries](diagrams/export/07-threat-model.png)

Editable draw.io source: `docs/azure/diagrams/bower-azure.drawio` (Page 7: *Threat model and trust boundaries*).

### Trust Boundaries

| Boundary ID | Name | Assets / Components | Crossing Controls |
| --- | --- | --- | --- |
| **TB-1** | External / Untrusted Network | Operator browsers, application producers, on-premises relays, CI runners, public internet | HTTPS TLS 1.2+ only; Application Gateway WAF v2 (OWASP DRS 2.1 Prevention) or Azure Front Door Premium |
| **TB-2** | Edge / WAF & Identity Boundary | `snet-appgw` (`nsg-*-appgw`), Application Gateway WAF v2, Microsoft Entra ID OIDC/JWKS, collector enrolment endpoint | Strict CIDR allow-list (`allowInternetIngress = false` default), `AppGwSslPolicy20220101S`, RS256 JWT validation, enrolment rate limit (`10/min/IP`), `Pending` approval gate |
| **TB-3** | Internal Split-Privilege Compute (`snet-aca`, `10.64.2.0/23`) | `bower-web` (UID `101`), `bower-management-api` (UID `1654`), `bower-collector` (UID `1654`), optional Azure Functions + Service Bus | `internalIngressOnly = true` (zero public IP); chiseled Native AOT images (no shell/package manager); `bower-web` holds zero Key Vault/DCR/Storage roles; Management API cannot write Sentinel; Collector cannot read Sentinel or approve collectors |
| **TB-4** | Durable SQLite Storage Boundary (`snet-pe`, `10.64.4.0/24`) | `st<prefix><hash>` (`Premium_ZRS` FileStorage NFSv3), shares `bower-management-data` and `bower-collector-queue` | `publicNetworkAccess: Disabled`, `allowSharedKeyAccess: false`, `nsg-*-pe` allows TCP `2049` strictly from `snet-aca`, `minReplicas: 1 / maxReplicas: 1` single-writer WAL invariant, only redacted events persisted |
| **TB-5** | Secret & Cryptographic Boundary (`snet-pe`, `10.64.4.0/24`) | `kv-<prefix>-<hash>` (RBAC-only, 90d soft delete, purge protection), Private Endpoint `pe-*-kv` | `publicNetworkAccess: Disabled`, `nsg-*-pe` allows TCP `443` from `snet-aca` only, `CollectorSettings` rejects unresolved `@Microsoft.KeyVault(` literals fail-closed, audit logs stream to Log Analytics |
| **TB-6** | Supply Chain & Signed Pack Boundary | Private ACR (`acr.bicep`) + ECDSA-signed Bower content packs | `adminUserEnabled: false`, immutable `@sha256` digest pinning enforced by `preflight.sh` / `deploy.sh`, `id-*-acr-pull` granted `AcrPull` only, unsigned or untrusted packs refused at startup |
| **TB-7** | Sentinel Ingestion Boundary | `bower-dce`, `bower-dcr` (`Custom-BowerSecurity`), optional AMPLS `PrivateOnly` | Collector MI granted `Monitoring Metrics Publisher` on the exact DCR only; schema locked to `SentinelSchema.Default` |
| **TB-8** | Sentinel Storage & Evidence Boundary | Log Analytics Workspace (`BowerSecurity_CL`), Microsoft Sentinel, signed evidence bundles | 365d Analytics retention (+ 7yr archive for ISM), `id-*-mgmt` holds read-only `Log Analytics Reader` to prove delivery via KQL before signing evidence bundles |

---

## 2. STRIDE Threat Register

Each threat vector `T1`–`T12` maps directly to the numbered red badges in Figure 7 above.

| ID | STRIDE | Threat Scenario | Existing Azure + Bower Controls | Residual Risk & Assumptions | Verification / Test |
| --- | --- | --- | --- | --- | --- |
| **T1** | **S, D** | External attacker probes console, attempts XSS/clickjacking, or floods request bodies to exhaust compute. | Application Gateway WAF v2 (`Prevention`, OWASP DRS 2.1 + Bot Manager 1.0), NSG CIDR allow-list, TLS 1.2+ (`AppGwSslPolicy20220101S`), 1 MiB API request body cap (`ManagementApplication.cs`), strict CSP/HSTS/`X-Frame-Options: DENY`/`nosniff`, per-OID rate limiter (`600/min`). | **Low** when `enableApplicationGateway = true` and `allowInternetIngress = false`. | `verify.sh` checks WAF `Prevention` mode and HTTPS-only ingress; Management API header tests. |
| **T2** | **S, E** | Forged JWTs, weak algorithms (`alg: none` / HS256), or leaked dev auth bypass against Management API. | Entra ID JWT validation restricts `ValidAlgorithms = [RS256]`, validates issuer, audience, signing keys, and lifetime (`ClockSkew = 2 min`); `BOWER_AUTH_MODE=development` throws fail-closed outside `Development`. | **Low** when paired with Entra Conditional Access and phishing-resistant MFA. | `ManagementApplication.cs` auth tests; [Entra authentication](entra-authentication.md). |
| **T3** | **S, D** | Attacker brute-forces collector enrolment tokens or enrols a rogue collector to inject fake heartbeats. | Enrolment endpoint enforces dedicated per-IP rate limit (`10/min`, configurable), every refused token writes an audit row, new collectors land in `Pending` requiring `Approver` sign-off, and subsequent calls use key-bound ECDSA assertions. | **Low** when `BOWER_MANAGEMENT_TRUSTED_PROXIES` matches only `snet-appgw` and `snet-aca`. | `EnrolmentEndpoints` unit & rate-limit tests. |
| **T4** | **E, T** | Viewer/Operator attempts privileged approval or issues unsigned/replayed collector commands. | Server-side policies (`View`, `Operate`, `Approve`, `Administer`) enforced independently of UI; `reload` and `rotate-credential` require `Administrator`; collector commands are ECDSA-signed and bound to collector ID. | **Low** when ECDSA command signing keys are stored in Key Vault and rotated on schedule. | `ManagementApplication.cs` RBAC and command signing tests. |
| **T5** | **I, T** | Sensitive PII (AU TFN, Medicare, ABN, credit cards) or credentials leak into durable SQLite queues or Microsoft Sentinel. | `Bower.Redaction` executes **strictly before persistence**; any redaction failure is treated as a hard security failure and rejects the event rather than queuing raw content. Status endpoints return metadata only. | **Low** (verify custom regex/privacy profiles against representative sample events before production promotion). | `Bower.Redaction` adversarial & crash-recovery test suites. |
| **T6** | **S, T** | Compromised producer spoofs another application's identity or floods unknown event types. | `BOWER_PRODUCER_SCOPES_JSON` defaults to `'[]'` (default-deny all); only reviewed exact producer tuples are admitted; `Bower.PolicyEngine` default-denies unknown event types deterministically. | **Low** (separate ingest tokens or Entra `Bower.Producer` Functions collector per trust domain). | [Producer scopes](../security/producer-scopes.md); collector scope tests. |
| **T7** | **I, T, D** | Lateral VNet attacker mounts NFSv3 shares or concurrent writers corrupt SQLite WAL databases. | `st<prefix><hash>` sets `publicNetworkAccess: Disabled`, `allowSharedKeyAccess: false`, `nsg-*-pe` allows TCP `2049` strictly from `snet-aca`, and both `bower-management-api` and `bower-collector` enforce `minReplicas: 1, maxReplicas: 1`. | **Low** (pair with nightly online SQLite `.backup` and 14-day share soft delete). | `verify.sh` checks `publicNetworkAccess=Disabled`, `allowSharedKeyAccess=false`, and `1..1` replica caps. |
| **T8** | **I, E** | Stolen Key Vault secret or unresolved Key Vault reference literal accepted as a bearer token. | Key Vault enforces RBAC-only, 90-day soft delete, purge protection, Private Endpoint, and audit diagnostics. `CollectorSettings` rejects `@Microsoft.KeyVault(` or `@Microsoft.AppConfiguration(` anywhere in the token fail-closed. | **Low** (keep `keyVaultPublicNetworkAccess = 'Disabled'` in steady state; use Premium HSM for PROTECTED). | `verify.sh` checks Key Vault RBAC/purge/private; `CollectorSettings` unit tests. |
| **T9** | **T, E** | Compromised `:latest` image or unsigned/tampered pack loaded into collector runtime. | `preflight.sh`, `deploy.sh`, and `Deploy-BowerAzure.ps1` reject `:latest` and require `@sha256` digests; ACR disables admin users and grants `AcrPull` only; Bower refuses unsigned packs or packs signed by untrusted keys. | **Low** (enable Defender for Containers image scanning and ACR manifest lock). | `preflight.sh`, `verify.sh`, and `Bower.Packs` signature tests. |
| **T10** | **D, T** | Events lost during Sentinel outage, or conflicting envelope replayed under an existing `EventId`. | At-least-once durable SQLite WAL (`synchronous=FULL`) never deletes before destination acknowledgement; destination circuit holds events without burning retry budgets; conflicting envelopes under an existing `EventId` return HTTP `409 event-identity-conflict`. | **Low** (size `BOWER_QUEUE_MAX_BYTES` with headroom below NFS quota per storage-pressure formula). | Queue durability & event identity conflict tests. |
| **T11** | **R** | Operator or pipeline falsely claims Sentinel delivery after HTTP 202/204 acceptance or erases audit history. | Acceptance is never reported as delivered; signed evidence bundles require live KQL query confirmation in `BowerSecurity_CL`. Simulated evidence always states `simulated`. Platform & Key Vault diagnostics stream out-of-band to Log Analytics. | **Low** when `logRetentionInDays >= 365`, archive is set to 7 years (2555d), and `CanNotDelete` locks protect the workspace. | Evidence bundle verification tests; `verify.sh` check 12. |
| **T12** | **T, D** | Oversized or poison events stall serverless Service Bus ingestion (`deploy/azure-function/`). | Intake enforces 413 pre-send ceiling below Standard 256 KiB tier limit; Table Storage records `MessageId` -> hash for 409 conflicts (no raw bodies); poison events route to Service Bus DLQ with audited `Operate`-gated replay. | **Low** (use Service Bus `Premium` + Private Endpoints in PROTECTED environments). | `Bower.Functions.Collector.Tests`. |

---

## 3. Least-Privilege Azure RBAC Matrix

### Runtime Managed Identities (Created by `deploy/azure/main.bicep`)

| Identity | Type | Attached To | Azure Role | Role Definition ID | Exact Scope | Forbidden Roles |
| --- | --- | --- | --- | --- | --- | --- |
| `id-<prefix>-acr-pull` | User-Assigned MI | `bower-web`, `bower-management-api`, `bower-collector` | **AcrPull** | `7f951dda-4ed3-4680-a7ca-43fe172d538d` | Single private ACR (`acrResourceId`) | Never `AcrPush`, `AcrDelete`, `Contributor`, or `Owner` |
| `id-<prefix>-mgmt` | User-Assigned MI | `bower-management-api` **only** | **Key Vault Secrets User** + **Log Analytics Reader** | `4633458b-17de-408a-b874-0445c86b69e6` + `73c42c96-874c-492b-b04d-ab87d138a893` | Single Key Vault + Sentinel RG/Workspace | Never `Monitoring Metrics Publisher`, `Key Vault Administrator`, or `Contributor` |
| `id-<prefix>-collector` | User-Assigned MI | `bower-collector` **only** | **Monitoring Metrics Publisher** + **Key Vault Secrets User** | `3913510d-42f4-4e42-8a64-420c390055eb` + `4633458b-17de-408a-b874-0445c86b69e6` | Single `bower-dcr` + single Key Vault | Never `Log Analytics Reader`, subscription scope, or `Key Vault Secrets Officer` |
| `id-<prefix>-appgw` | User-Assigned MI | `agw-<prefix>` **only** | **Key Vault Secrets User** | `4633458b-17de-408a-b874-0445c86b69e6` | Single Key Vault (TLS PFX only) | Zero access to Container Apps, ACR, NFS storage, or Sentinel |

### Deployment-Time Operator Roles (Never Held at Runtime)

| Task | Minimum Azure RBAC Role | Scope |
| --- | --- | --- |
| Deploy `deploy/azure/main.bicep` | **Contributor** + **Role Based Access Control Administrator** (constrained via ABAC to the 4 role GUIDs above) or **Owner** | Target resource group (and ACR resource group if separate) |
| Seed initial Key Vault secrets / TLS PFX | **Key Vault Secrets Officer** (JIT via Entra PIM; revoke post-bootstrap) | `kv-<prefix>-<hash>` |
| Build images in ACR (`az acr run`) | **AcrPush** + **Contributor** on ACR Tasks | Private ACR |

---

## 4. Network Least-Privilege Matrix

| Source | Destination | Port / Protocol | Enforcement Control |
| --- | --- | --- | --- |
| Approved Office / VPN CIDRs | `snet-appgw` (`agw-<prefix>`) | TCP `443` (HTTPS TLS 1.2+) | `nsg-*-appgw` (`AllowHttpsApprovedCidrs` priority 120; `DenyAllOtherInbound` priority 4000) + WAF DRS 2.1 Prevention |
| `snet-appgw` (`10.64.0.0/24`) | `snet-aca` (`bower-web`) | TCP `443` (Internal HTTPS) | Private DNS Zone `<cae-defaultDomain>` -> CAE internal static IP |
| `bower-web` | `bower-management-api` | TCP `4320` (Internal HTTP) | Internal Container Apps Environment mesh (`external: false`) |
| VNet / ExpressRoute Producers | `bower-collector` | TCP `4319` (HTTPS) / `4443` (mTLS) | Producer scope allow-list + ingest bearer token (or pinned mTLS client cert SHA-256) |
| `snet-aca` (`10.64.2.0/23`) | `snet-pe` (`pe-*-file`) | TCP `2049` (NFSv3) | `nsg-*-pe` rule `AllowAcaToNfsStorage` (priority 110); `publicNetworkAccess: Disabled` |
| `snet-aca` (`10.64.2.0/23`) | `snet-pe` (`pe-*-kv`, `bower-ampls-pe`) | TCP `443` (HTTPS TLS 1.2+) | `nsg-*-pe` rule `AllowAcaToHttpsPrivateEndpoints` (priority 100) |
| Any other VNet source | `snet-pe` (`10.64.4.0/24`) | Any (`*`) | `nsg-*-pe` rule `DenyAllOtherVnetInbound` (priority 4000) |
| `snet-aca` (`10.64.2.0/23`) | Entra ID, ACR, Azure Monitor DCE | TCP `443` (HTTPS) | Route via Hub Azure Firewall UDR allow-list in PROTECTED topology |

---

## 5. IRAP / Essential Eight / PROTECTED Hardening Checklist

Before submitting a Bower Azure deployment for IRAP assessment or formal ATO sign-off:

1. **Enforce Australian sovereignty:** Deploy in `australiaeast` or `australiacentral` with `allowNonAustralianRegion = false` and Azure Policy `Allowed locations`.
2. **Eliminate public ingress and egress:** Keep `internalIngressOnly = true`, `allowInternetIngress = false`, front with Application Gateway WAF v2 or Azure Front Door Premium (Private Link), and route `0.0.0.0/0` from `snet-aca` through Hub Azure Firewall with an explicit FQDN allow-list.
3. **Enable private Sentinel ingestion:** Set `enablePrivateLinkScope = true` (`PrivateOnly` AMPLS) and link the Azure Monitor Private DNS Zones to the spoke VNet.
4. **Upgrade cryptography and registry to Premium:** Upgrade Key Vault to `Premium` HSM (FIPS 140-3 Level 3) and ACR to `Premium` with Private Link, tag locking, and Microsoft Defender for Containers vulnerability scanning.
5. **Enforce strict Entra Conditional Access:** Require phishing-resistant MFA (FIDO2 / Windows Hello for Business) and compliant devices for `Bower.Approver` and `Bower.Administrator` roles; assign privileged roles via Entra PIM JIT.
6. **Lock audit retention and delete protection:** Set `logRetentionInDays = 365`, configure Sentinel `BowerSecurity_CL` archive retention to 7 years (`2555` days), and apply `CanNotDelete` Azure Resource Locks on the Log Analytics Workspace and Key Vault.
7. **Schedule verification and restore drills:** Run `./deploy/azure/verify.sh`, `bower evidence verify`, and a quarterly SQLite restore drill into an isolated staging resource group (see [Operations Runbook](operations-runbook.md)).
