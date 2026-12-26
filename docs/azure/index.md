# Bower on Microsoft Azure

Complete reference architecture, plan-first Bicep Infrastructure as Code, operational deployment scripts, editable official-Azure-icon architecture diagrams, STRIDE threat model, Microsoft Entra ID authentication guide, and Day-2 operations runbook for self-hosting Bower in a customer-owned Microsoft Azure subscription.

Every component (Management Console, Management API, durable collector/relay, SQLite WAL storage, Key Vault, private container registry, Data Collection Endpoint, Data Collection Rule, and Microsoft Sentinel signal) remains inside your Azure subscription and Australian region (`australiaeast` or `australiacentral`).

## Documentation Index

| Document | Purpose |
| --- | --- |
| [Simplified Serverless Hosting](serverless-hosting.md) | **Easiest Azure path:** single-stack `deploy/azure-serverless/` deployment for just Azure Functions Collector + APIM + Key Vault + optional Service Bus + Sentinel DCR, with no Container Apps, ACR, NFS, Management Console/API, or WAF |
| [Reference Architecture](reference-architecture.md) | Logical, VNet/NSG, identity, PROTECTED/ISM target-state, build pipeline, and 6-layer security control architectures with official Microsoft Azure icon diagrams, Australia East sizing tiers, and monthly AUD estimates |
| [Deployment Guide](deployment-guide.md) | End-to-end administrator guide: Azure prerequisites, RBAC roles, ACR Tasks BuildKit `linux/amd64` Native AOT builds, `@sha256` digest pinning, plan-first Bicep rollout (Bash and PowerShell 7), Key Vault secret seeding, 12-point verification, safe upgrades, full parameter reference, and troubleshooting |
| [Threat Model & Least Privilege](threat-model.md) | STRIDE threat register (`T1`–`T12`), trust boundaries (`TB-1`–`TB-8`), threat model diagram, least-privilege Azure RBAC matrix for all four Managed Identities, network matrix, and IRAP / Essential Eight / PROTECTED hardening checklist |
| [Microsoft Entra ID Authentication](entra-authentication.md) | Entra SPA and API app registrations, Bower application roles (`View`, `Operate`, `Approve`, `Administer`, `Collector`), Conditional Access, phishing-resistant MFA, and key-bound collector enrolment |
| [Operations Runbook](operations-runbook.md) | Day-2 operations: Log Analytics and Sentinel KQL health/audit queries, pinned-image upgrades, signing-key and ingest-token rotation, online SQLite WAL backup and restore drills, `bower doctor` DCR checks, signed evidence bundles, and safe teardown |
| [Azure Architecture Diagrams](diagrams/README.md) | Editable 7-page `.drawio` source (`bower-azure.drawio`), deterministic Python generator (`build_drawio.py`), and exported SVG / 2x PNG figures |

## Infrastructure as Code & Automation

| Path | Purpose |
| --- | --- |
| `deploy/azure/main.bicep` | **Primary hardened Zero-Trust Bicep template:** segmented VNet (`10.64.0.0/16`), default-deny NSGs (`nsg-*-appgw`, `nsg-*-pe`), Private DNS Zones, RBAC Key Vault with purge protection and Private Endpoint, zone-redundant Azure Files Premium NFSv3 over Private Endpoint (single-writer POSIX locking for SQLite WAL), internal Container Apps Environment (`bower-web`, `bower-management-api`, optional `bower-collector`), four User-Assigned Managed Identities, optional Application Gateway WAF v2 (OWASP DRS 2.1 Prevention), optional AMPLS Private Link Scope, and canonical `deploy/bicep/main.bicep` Sentinel `BowerSecurity_CL` + DCE + DCR module |
| `deploy/azure/acr.bicep` | Companion private Azure Container Registry (`adminUserEnabled: false`) |
| `deploy/azure/acr-build.yaml` | ACR Tasks BuildKit definition for building `linux/amd64` Native AOT images (`bower-collector`, `bower-management`, `bower-web`) in Azure without local Docker or QEMU |
| `deploy/azure/parameters.example.bicepparam` | Australian production baseline parameter file (`australiaeast`, zone redundancy enabled, `allowInternetIngress = false`) |
| `deploy/azure/preflight.sh` | Fail-closed pre-deployment check: rejects `:latest`, rejects `0.0.0.0/0` unless opted in, enforces Australian regions by default, compiles Bicep, and checks Azure providers |
| `deploy/azure/deploy.sh` | Plan-first idempotent Bash deployment script (`what-if` by default; explicit `--apply` required) |
| `deploy/azure/Deploy-BowerAzure.ps1` | PowerShell 7.3+ equivalent of `deploy.sh` |
| `deploy/azure/verify.sh` / `Test-BowerAzure.ps1` | 12-point post-deployment posture verification (Key Vault RBAC/purge/private, NFS private/no-shared-key, single-writer `1..1` WAL scale, `@sha256` pinning, WAF Prevention, Sentinel DCR, diagnostics) |
| `deploy/azure/destroy.sh` | Safe resource group teardown with dry-run preview and `BOWER_ALLOW_DESTROY=yes` guard |
| `deploy/azure-serverless/main.bicep` | **Simplified serverless stack:** one-command Bicep stack composing Azure Functions Collector + APIM + Key Vault + optional Service Bus + Sentinel DCE/DCR without Container Apps, ACR, NFS, or Management Console (see [Simplified Serverless Hosting](serverless-hosting.md)) |
| `deploy/azure-function/main.bicep` | Standalone serverless durable intake module (Flex Consumption Azure Functions + Entra `Bower.Producer` + Azure Service Bus + Table Storage identity conflict ledger; see [Azure Functions deployment](../deployment/azure-function.md)) |

## Quick Start (Plan-First)

```bash
# 1. Sign in to your Microsoft Entra tenant and target Azure subscription
az login --tenant <tenant-guid>
az account set --subscription <subscription-guid>

# 2. Copy the baseline parameters and set Entra IDs + pinned @sha256 digests
cp deploy/azure/parameters.example.bicepparam deploy/azure/parameters.bicepparam

# 3. Validate and preview changes with zero Azure mutations (plan-only default)
./deploy/azure/deploy.sh \
  --resource-group rg-bower-prod \
  --location australiaeast \
  --params deploy/azure/parameters.bicepparam

# 4. After reviewing the plan, identities, and costs, apply and verify
./deploy/azure/deploy.sh \
  --resource-group rg-bower-prod \
  --location australiaeast \
  --params deploy/azure/parameters.bicepparam \
  --apply

./deploy/azure/verify.sh --resource-group rg-bower-prod
```

For PowerShell 7 on Windows, macOS, or Linux:

```powershell
./deploy/azure/Deploy-BowerAzure.ps1 `
  -ResourceGroupName rg-bower-prod `
  -Location australiaeast `
  -ParamsFile deploy/azure/parameters.bicepparam
```

See [Bower On-Premises Hosting](../on-prem/index.md) if you are hosting collectors, relays, or the Management Console on RHEL 9 containers, VMware Tanzu, Docker Compose, or bare-metal servers.
