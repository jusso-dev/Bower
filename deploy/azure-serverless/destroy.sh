#!/usr/bin/env bash
# Safe resource-group teardown for Bower simplified serverless hosting on Azure.
# Previews deletions by default; requires BOWER_ALLOW_DESTROY=yes and --confirm to delete.
#
# Usage:
#   ./deploy/azure-serverless/destroy.sh --resource-group rg-bower-serverless
#   BOWER_ALLOW_DESTROY=yes ./deploy/azure-serverless/destroy.sh --resource-group rg-bower-serverless --subscription <id-or-name> --confirm
set -euo pipefail

rg=""
subscription=""
confirm=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) [[ $# -ge 2 ]] || { echo "ERROR: --resource-group requires a value." >&2; exit 2; }; rg="$2"; shift 2 ;;
    --subscription|-s) [[ $# -ge 2 ]] || { echo "ERROR: --subscription requires a value." >&2; exit 2; }; subscription="$2"; shift 2 ;;
    --confirm) confirm=1; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$rg" ]] || { echo "ERROR: --resource-group is required." >&2; exit 2; }
if [[ "$confirm" -eq 1 && -z "$subscription" ]]; then
  echo "ERROR: --confirm requires --subscription <id-or-name>. Refusing to delete from the Azure CLI default subscription." >&2
  exit 2
fi

# Pin every Azure CLI call to one subscription so the CLI default is never used by accident.
if [[ -n "$subscription" ]]; then
  az() { command az "$@" --subscription "$subscription"; }
fi

echo "Resources currently in resource group '$rg':"
az resource list --resource-group "$rg" --query '[].{name:name, type:type, location:location}' -o table

if [[ "$confirm" -eq 0 || "${BOWER_ALLOW_DESTROY:-}" != "yes" ]]; then
  echo ""
  echo "Dry-run preview only. No resources were deleted."
  echo "Note: Key Vault enforces 90-day soft delete with purge protection; APIM also soft-deletes for 48 hours."
  echo "To destroy, run: BOWER_ALLOW_DESTROY=yes $0 --resource-group $rg --subscription <id-or-name> --confirm"
  exit 0
fi

echo "Deleting resource group '$rg'..."
az group delete --name "$rg" --yes --no-wait
echo "Deletion initiated asynchronously for '$rg'."
