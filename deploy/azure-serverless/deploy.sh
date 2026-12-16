#!/usr/bin/env bash
# Plan-first idempotent deployment script for Bower simplified serverless hosting on Azure
# (Azure Functions Collector + APIM + Key Vault + optional Service Bus + Sentinel DCR).
#
# Runs preflight.sh and `az deployment group what-if` by default with zero Azure mutations.
# Pass `--apply` only after reviewing the plan, identities, and cost impact.
# Pass `--publish-function` with `--apply` to build and deploy `Bower.Functions.Collector`
# directly via Entra-authenticated ZIP deploy (no Docker, no ACR).
#
# Usage:
#   ./deploy/azure-serverless/deploy.sh \
#     --resource-group rg-bower-serverless \
#     --location australiaeast \
#     --params deploy/azure-serverless/parameters.bicepparam \
#     [--apply] [--publish-function]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
rg=""
location="australiaeast"
params=""
apply=0
publish_function=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) rg="$2"; shift 2 ;;
    --location|-l) location="$2"; shift 2 ;;
    --params|-p) params="$2"; shift 2 ;;
    --apply) apply=1; shift ;;
    --publish-function) publish_function=1; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$rg" ]] || { echo "ERROR: --resource-group is required." >&2; exit 2; }
[[ -n "$params" && -f "$params" ]] || { echo "ERROR: --params <file.bicepparam> is required." >&2; exit 2; }

bash "$here/preflight.sh" --params "$params" --resource-group "$rg"

if ! az group show --name "$rg" >/dev/null 2>&1; then
  if [[ "$apply" -eq 0 ]]; then
    echo "Resource group '$rg' does not exist yet; re-run with --apply to create it and deploy."
    exit 0
  fi
  echo "Creating resource group '$rg' in '$location'..."
  az group create --name "$rg" --location "$location" --tags application=bower hosting=azure-serverless managed-by=bicep -o none
fi

deployment_name="bower-serverless-$(date -u +%Y%m%d%H%M%S)"
echo "Running plan-only what-if preview ($deployment_name)..."
az deployment group what-if \
  --resource-group "$rg" \
  --name "$deployment_name" \
  --template-file "$here/main.bicep" \
  --parameters "$params"

if [[ "$apply" -eq 0 ]]; then
  echo ""
  echo "Plan preview complete. No Azure resources were modified."
  echo "Re-run with --apply (and optionally --publish-function) once the plan, identities, and costs are approved."
  exit 0
fi

echo "Applying Bicep deployment '$deployment_name' to '$rg'..."
az deployment group create \
  --resource-group "$rg" \
  --name "$deployment_name" \
  --template-file "$here/main.bicep" \
  --parameters "$params" \
  --query "properties.outputs" \
  -o table

if [[ "$publish_function" -eq 1 ]]; then
  command -v dotnet >/dev/null || { echo "ERROR: .NET SDK (dotnet) is required for --publish-function." >&2; exit 1; }
  command -v zip >/dev/null || { echo "ERROR: zip is required for --publish-function." >&2; exit 1; }

  fn_name="$(az deployment group show -g "$rg" -n "$deployment_name" --query "properties.outputs.functionAppName.value" -o tsv)"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT

  echo "Publishing Bower.Functions.Collector (Release)..."
  dotnet publish "$repo/src/Bower.Functions.Collector/Bower.Functions.Collector.csproj" \
    --configuration Release \
    --output "$tmp_dir/publish"

  (cd "$tmp_dir/publish" && zip -qr "$tmp_dir/bower-function.zip" .)
  echo "Deploying package to Function App '$fn_name' (Entra auth)..."
  az functionapp deployment source config-zip \
    --resource-group "$rg" \
    --name "$fn_name" \
    --src "$tmp_dir/bower-function.zip" \
    -o none
  echo "Function App package deployed to '$fn_name'."
fi

echo ""
echo "Deployment complete. Run ./deploy/azure-serverless/verify.sh --resource-group $rg to verify posture."
