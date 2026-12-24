# Bower Simplified Serverless Hosting on Azure

One-stack, plan-first Bicep deployment for teams that only want **serverless security telemetry collection** on Microsoft Azure:

- **Azure API Management** (`BasicV2` by default, or `StandardV2` for private networking) — Pattern A (internal Entra JWT pass-through) and Pattern B (external partner mTLS + IP allow-list + rate limit + per-partner UAMI token exchange)
- **Azure Functions Collector** (`Bower.Functions.Collector` on Flex Consumption, `.NET 11`, identity-only)
- **Azure Service Bus** (durable queue with duplicate detection, DLQ, and Table Storage identity conflict guard — enabled by default so logs are not lost during Sentinel/DCR outages; set `enableDurableQueue = false` for minimal direct-to-DCR mode)
- **Azure Key Vault** (RBAC-only, soft delete, purge protection, audit diagnostics, least-privilege `Key Vault Secrets User` for APIM and the Function App)
- **Canonical Sentinel Pipeline** (`BowerSecurity_CL`, DCE, and DCR via `../bicep/main.bicep`, or attach to an existing DCR)

**What this omits compared to [`deploy/azure/`](../azure/README.md):** no Container Apps, no ACR / Docker image builds, no Management Console or Management API, no Premium NFSv3 FileStorage, no Application Gateway WAF v2, and no mandatory VNet/Private DNS setup in default simple mode.

See the full architecture and operations guide in [`docs/azure/serverless-hosting.md`](../../docs/azure/serverless-hosting.md).

## Files

| Path | Purpose |
| --- | --- |
| `main.bicep` | Single-entry Bicep stack composing `../bicep/main.bicep`, `../azure-function/main.bicep`, `../azure-function/apim.bicep`, Key Vault, and optional lean private networking |
| `modules/queue-alerts.bicep` | Azure Monitor alerts for dead-lettered and backed-up events |
| `modules/apim-integration.bicep` | APIM diagnostic settings and optional Key Vault-backed Named Values |
| `parameters.example.bicepparam` | Simple Australian baseline (`australiaeast`, APIM `BasicV2`, Service Bus `Standard`, no VNet) |
| `parameters.private.example.bicepparam` | Private-network baseline (`enablePrivateNetworking = true`, APIM `StandardV2`, Service Bus `Premium`, VNet + Private DNS + Private Endpoints) |
| `preflight.sh` | Fail-closed validator (rejects `0.0.0.0/0`, enforces Australian regions by default, checks private-mode SKUs, compiles Bicep, checks providers) |
| `deploy.sh` / `Deploy-BowerServerless.ps1` | Plan-first (`what-if` by default; explicit `--apply` / `-Apply` with a required subscription, and optional `--publish-function` / `-PublishFunction`) |
| `verify.sh` / `Test-BowerServerless.ps1` | Post-deployment security posture & readiness verifier (metadata-only) |
| `destroy.sh` | Safe dry-run teardown with `BOWER_ALLOW_DESTROY=yes` guard |

## Quick start (plan-first)

```bash
# 1. Create the Bower Ingest API app registration from deploy/entra/ingest-api-app-manifest.json
#    and note your Entra tenant ID and ingest app client ID.

# 2. Copy the simple baseline parameters (or parameters.private.example.bicepparam for private VNet mode)
cp deploy/azure-serverless/parameters.example.bicepparam deploy/azure-serverless/parameters.bicepparam
# Edit parameters.bicepparam with entraTenantId, entraAudience, publisherEmail, and producerScopesJson.

# 3. Preview changes with zero Azure mutations (plan-only default)
./deploy/azure-serverless/deploy.sh \
  --resource-group rg-bower-serverless \
  --location australiaeast \
  --params deploy/azure-serverless/parameters.bicepparam \
  --subscription <subscription-id>

# 4. After reviewing the plan, apply and publish the Function App package (no Docker/ACR required)
#    Private baseline only: also pass --package-storage <storage-account>, on which you hold
#    Storage Blob Data Contributor. See "Publish to a private Function" in the hosting guide.
./deploy/azure-serverless/deploy.sh \
  --resource-group rg-bower-serverless \
  --location australiaeast \
  --params deploy/azure-serverless/parameters.bicepparam \
  --subscription <subscription-id> \
  --apply \
  --publish-function

# 5. Verify deployed security posture
./deploy/azure-serverless/verify.sh --resource-group rg-bower-serverless --subscription <subscription-id>   # add --private for the private baseline
```
