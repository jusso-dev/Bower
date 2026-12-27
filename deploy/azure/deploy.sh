#!/usr/bin/env bash
# Plan-first idempotent deployment script for Bower on Microsoft Azure.
# Runs `preflight.sh` and `az deployment group what-if` by default.
# Pass `--apply` only after reviewing the plan, identities, and cost impact.
#
# Usage:
#   ./deploy/azure/deploy.sh \
#     --resource-group rg-bower-prod \
#     --location australiaeast \
#     --params deploy/azure/parameters.bicepparam \
#     [--subscription <id-or-name>] \
#     [--build-images --acr-name crbowerprod123456] \
#     [--apply]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
rg=""
location="australiaeast"
params=""
subscription=""
acr_name=""
build_images=0
apply=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) [[ $# -ge 2 ]] || { echo "ERROR: --resource-group requires a value." >&2; exit 2; }; rg="$2"; shift 2 ;;
    --location|-l) [[ $# -ge 2 ]] || { echo "ERROR: --location requires a value." >&2; exit 2; }; location="$2"; shift 2 ;;
    --params|-p) [[ $# -ge 2 ]] || { echo "ERROR: --params requires a value." >&2; exit 2; }; params="$2"; shift 2 ;;
    --subscription|-s) [[ $# -ge 2 ]] || { echo "ERROR: --subscription requires a value." >&2; exit 2; }; subscription="$2"; shift 2 ;;
    --acr-name) [[ $# -ge 2 ]] || { echo "ERROR: --acr-name requires a value." >&2; exit 2; }; acr_name="$2"; shift 2 ;;
    --build-images) build_images=1; shift ;;
    --apply) apply=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$rg" ]] || { echo "ERROR: --resource-group is required." >&2; exit 2; }
[[ -n "$params" && -f "$params" ]] || { echo "ERROR: --params <file.bicepparam> is required." >&2; exit 2; }

# Pin every Azure CLI call to one subscription when --subscription is supplied.
if [[ -n "$subscription" ]]; then
  az() { command az "$@" --subscription "$subscription"; }
fi

bash "$here/preflight.sh" --params "$params" --resource-group "$rg" ${subscription:+--subscription "$subscription"}

if [[ "$build_images" -eq 1 ]]; then
  [[ -n "$acr_name" ]] || { echo "ERROR: --acr-name is required with --build-images." >&2; exit 2; }
  bower_version="$(tr -d '[:space:]' < "$repo/VERSION")"
  commit_sha="$(git -C "$repo" rev-parse --short=7 HEAD)"
  tag="${bower_version}-${commit_sha}"
  echo "Building pinned linux/amd64 images in ACR '$acr_name' (tag: $tag)..."
  az acr run \
    --registry "$acr_name" \
    --resource-group "$rg" \
    --file "$here/acr-build.yaml" \
    --platform linux/amd64 \
    --set "TAG=${tag}" \
    --set "BOWER_VERSION=${bower_version}" \
    "$repo"
  acr_server="$(az acr show -g "$rg" -n "$acr_name" --query loginServer -o tsv)"
  for img in bower-collector bower-management bower-web; do
    digest="$(az acr repository show --name "$acr_name" --image "${img}:${tag}" --query digest -o tsv)"
    echo "  Pinned digest: ${acr_server}/${img}@${digest}"
  done
  echo "Update your parameters.bicepparam with the pinned @sha256 digests above before running --apply."
fi

if ! az group show --name "$rg" >/dev/null 2>&1; then
  if [[ "$apply" -eq 0 ]]; then
    echo "Resource group '$rg' does not exist yet; re-run with --apply to create it and run what-if."
    exit 0
  fi
  echo "Creating resource group '$rg' in '$location'..."
  az group create --name "$rg" --location "$location" --tags application=bower managed-by=bicep -o none
fi

deployment_name="bower-azure-$(date -u +%Y%m%d%H%M%S)"
echo "Running plan-only what-if preview ($deployment_name)..."
az deployment group what-if \
  --resource-group "$rg" \
  --name "$deployment_name" \
  --template-file "$here/main.bicep" \
  --parameters "$params"

if [[ "$apply" -eq 0 ]]; then
  echo ""
  echo "Plan preview complete. No Azure resources were modified."
  echo "Re-run with --apply once the plan, identities, and costs are approved."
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

echo ""
echo "Deployment complete. Run ./deploy/azure/verify.sh --resource-group $rg to verify posture."
