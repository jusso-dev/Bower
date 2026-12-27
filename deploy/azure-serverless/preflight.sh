#!/usr/bin/env bash
# Fail-closed pre-deployment validator for Bower simplified serverless hosting on Azure
# (Azure Functions Collector + APIM + Key Vault + optional Service Bus + Sentinel DCR).
#
# Checks:
#   1. Rejects 0.0.0.0/0 in Key Vault IP allow-lists
#   2. Enforces Australian region residency unless allowNonAustralianRegions = true
#   3. Validates private networking SKU requirements (StandardV2 APIM + Premium Service Bus)
#   4. Compiles and lints Bicep templates and the .bicepparam file
#   5. Verifies Azure CLI login and required resource providers (skipped with --offline)
#
# Usage:
#   ./deploy/azure-serverless/preflight.sh --params deploy/azure-serverless/parameters.bicepparam [--resource-group rg-bower-serverless] [--subscription <id-or-name>] [--offline]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
params=""
rg=""
subscription=""
skip_azure_checks=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --params|-p) [[ $# -ge 2 ]] || { echo "ERROR: --params requires a value." >&2; exit 2; }; params="$2"; shift 2 ;;
    --resource-group|-g) [[ $# -ge 2 ]] || { echo "ERROR: --resource-group requires a value." >&2; exit 2; }; rg="$2"; shift 2 ;;
    --subscription|-s) [[ $# -ge 2 ]] || { echo "ERROR: --subscription requires a value." >&2; exit 2; }; subscription="$2"; shift 2 ;;
    --offline) skip_azure_checks=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$params" && -f "$params" ]] || { echo "ERROR: Pass --params <path-to-parameters.bicepparam>" >&2; exit 2; }

command -v az >/dev/null || { echo "ERROR: Azure CLI (az) is required." >&2; exit 1; }

# Pin every Azure CLI call to one subscription so the CLI default is never used by accident.
if [[ -n "$subscription" ]]; then
  az() { command az "$@" --subscription "$subscription"; }
fi

strip_bicep_comments() {
  awk '
  BEGIN { in_block = 0 }
  {
    sub(/\r$/, "")
    line = $0
    out = ""
    i = 1
    n = length(line)
    in_str = 0
    while (i <= n) {
      c = substr(line, i, 1)
      nextc = (i < n) ? substr(line, i + 1, 1) : ""
      if (in_block) {
        if (c == "*" && nextc == "/") {
          in_block = 0
          out = out " "
          i += 2
          continue
        }
        i++
        continue
      }
      if (in_str) {
        out = out c
        if (c == "\\" && i < n) {
          out = out nextc
          i += 2
          continue
        }
        if (c == "\047") {
          in_str = 0
        }
        i++
        continue
      }
      if (c == "\047") {
        in_str = 1
        out = out c
        i++
        continue
      }
      if (c == "/" && nextc == "/") {
        break
      }
      if (c == "/" && nextc == "*") {
        in_block = 1
        i += 2
        continue
      }
      out = out c
      i++
    }
    print out
  }
  ' "$1"
}

stripped="$(strip_bicep_comments "$params")"

echo "[1/5] Checking for unapproved 0.0.0.0/0 or ::/0 entries in $params..."
if printf '%s\n' "$stripped" | grep -E "(0\.0\.0\.0/0|::/0)" >/dev/null 2>&1; then
  echo "FAIL: 0.0.0.0/0 or ::/0 is refused in $params. Allow-list explicit operator CIDRs or keep keyVaultAllowedIpCidrs empty." >&2
  exit 1
fi

echo "[2/5] Checking Australian region residency policy..."
if ! printf '%s\n' "$stripped" | grep -Eq "^[[:space:]]*param[[:space:]]+allowNonAustralianRegions[[:space:]]*=[[:space:]]*true([[:space:]]|$)"; then
  loc="$(printf '%s\n' "$stripped" | sed -n "s/^[[:space:]]*param[[:space:]]\{1,\}location[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" | head -1 | tr '[:upper:]' '[:lower:]')"
  case "${loc:-australiaeast}" in
    australiaeast|australiasoutheast) ;;
    *)
      echo "FAIL: Region '${loc}' is outside australiaeast/australiasoutheast. Set allowNonAustralianRegions = true only with written approval." >&2
      exit 1
      ;;
  esac
fi

echo "[3/5] Checking private networking SKU constraints..."
if printf '%s\n' "$stripped" | grep -Eq "^[[:space:]]*param[[:space:]]+enablePrivateNetworking[[:space:]]*=[[:space:]]*true([[:space:]]|$)"; then
  apim_enabled=1
  if printf '%s\n' "$stripped" | grep -Eq "^[[:space:]]*param[[:space:]]+enableApim[[:space:]]*=[[:space:]]*false([[:space:]]|$)"; then
    apim_enabled=0
  fi
  if [[ "$apim_enabled" -eq 1 ]]; then
    apim_sku="$(printf '%s\n' "$stripped" | sed -n "s/^[[:space:]]*param[[:space:]]\{1,\}apimSku[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" | head -1)"
    if [[ "${apim_sku:-BasicV2}" != "StandardV2" ]]; then
      echo "FAIL: enablePrivateNetworking = true with APIM enabled requires apimSku = 'StandardV2' (got '${apim_sku:-BasicV2}')." >&2
      exit 1
    fi
  fi

  durable_enabled=1
  if printf '%s\n' "$stripped" | grep -Eq "^[[:space:]]*param[[:space:]]+enableDurableQueue[[:space:]]*=[[:space:]]*false([[:space:]]|$)"; then
    durable_enabled=0
  fi
  if [[ "$durable_enabled" -eq 1 ]]; then
    sb_sku="$(printf '%s\n' "$stripped" | sed -n "s/^[[:space:]]*param[[:space:]]\{1,\}serviceBusSku[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" | head -1)"
    if [[ "${sb_sku:-Standard}" != "Premium" ]]; then
      echo "FAIL: enablePrivateNetworking = true with enableDurableQueue = true requires serviceBusSku = 'Premium' (got '${sb_sku:-Standard}')." >&2
      exit 1
    fi
  fi
fi

echo "[4/5] Compiling Bicep templates and parameter file..."
command az bicep build --file "$here/main.bicep" --stdout >/dev/null
command az bicep build --file "$here/modules/apim-integration.bicep" --stdout >/dev/null
command az bicep build --file "$here/modules/queue-alerts.bicep" --stdout >/dev/null
command az bicep build-params --file "$params" --stdout >/dev/null

if [[ "$skip_azure_checks" -eq 1 ]]; then
  echo "[5/5] Offline mode: skipping live Azure provider checks."
  echo "PREFLIGHT PASSED (offline)."
  exit 0
fi

echo "[5/5] Checking Azure CLI login and required resource providers..."
az account show --query "{subscription:name, tenantId:tenantId}" -o table >/dev/null
required_providers=(
  Microsoft.ApiManagement
  Microsoft.App
  Microsoft.Insights
  Microsoft.KeyVault
  Microsoft.ManagedIdentity
  Microsoft.Network
  Microsoft.OperationalInsights
  Microsoft.Storage
  Microsoft.Web
)
if ! printf '%s\n' "$stripped" | grep -Eq "^[[:space:]]*param[[:space:]]+enableDurableQueue[[:space:]]*=[[:space:]]*false([[:space:]]|$)"; then
  required_providers+=(Microsoft.ServiceBus)
fi
missing=0
for ns in "${required_providers[@]}"; do
  state="$(az provider show --namespace "$ns" --query registrationState -o tsv 2>/dev/null || echo Unregistered)"
  if [[ "$state" != "Registered" ]]; then
    echo "  WARN: Provider $ns is $state (register with: az provider register --namespace $ns)" >&2
    missing=1
  fi
done
if [[ -n "$rg" ]]; then
  if ! az group show --name "$rg" >/dev/null 2>&1; then
    echo "  NOTE: Resource group '$rg' does not exist yet (will be created on apply)."
  fi
fi
if [[ "$missing" -ne 0 ]]; then
  echo "FAIL: Register the missing Azure resource providers before applying." >&2
  exit 1
fi

echo "PREFLIGHT PASSED."
