# Bower on Microsoft Azure — Infrastructure as Code

Plan-first Bicep templates and operational automation for self-hosting the full Bower platform (Management Console, Management API, durable Container Apps Collector/Relay, Sentinel `BowerSecurity_CL` table + DCE + DCR, Key Vault, and optional Application Gateway WAF v2) in a customer-owned Azure subscription.

See the complete architecture, STRIDE threat model, real-icon diagrams, and Day-2 runbooks under [`docs/azure/`](../../docs/azure/index.md).

> **Looking for a simpler serverless-only setup?** If you only need Azure Functions collection behind APIM with Key Vault and Sentinel DCR (without Container Apps, ACR, NFS, WAF, or the Management Console/API), use [`deploy/azure-serverless/`](../azure-serverless/README.md).

## Files

| Path | Purpose |
| --- | --- |
| `main.bicep` | Hardened Zero-Trust Azure hosting stack (VNet, NSGs, Private DNS, Key Vault, Premium NFSv3 FileStorage for single-writer SQLite WAL, internal Container Apps Environment, `bower-management-api`, `bower-web`, optional `bower-collector`, optional Application Gateway WAF v2, optional AMPLS, and canonical `../bicep/main.bicep` Sentinel DCE/DCR module) |
| `modules/acr-pull-role.bicep` | Scoped `AcrPull` assignment for private ACR |
| `modules/aca-private-dns.bicep` | Private DNS Zone and wildcard A record for internal Container Apps default domain |
| `acr.bicep` | Companion private Azure Container Registry (`adminUserEnabled: false`) |
| `acr-build.yaml` | ACR Tasks BuildKit definition for `linux/amd64` images (`bower-collector`, `bower-management`, `bower-web`) |
| `parameters.example.bicepparam` | Australian production baseline parameter template (`australiaeast`) |
| `preflight.sh` | Fail-closed pre-deployment validator (rejects `:latest`, wildcard ingress, and non-Australian regions unless opted in) |
| `deploy.sh` / `Deploy-BowerAzure.ps1` | Plan-first (`what-if` by default; explicit `--apply` / `-Apply`) deployment orchestrator |
| `verify.sh` / `Test-BowerAzure.ps1` | Post-deployment security posture and readiness verifier |
| `destroy.sh` | Safe resource group teardown with dry-run preview |

## Quick start (plan-first)

```bash
cp deploy/azure/parameters.example.bicepparam deploy/azure/parameters.bicepparam
# Edit parameters.bicepparam with your Entra tenant/app IDs and pinned @sha256 digests.

./deploy/azure/deploy.sh \
  --resource-group rg-bower-prod \
  --location australiaeast \
  --params deploy/azure/parameters.bicepparam
```
