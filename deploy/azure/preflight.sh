#!/usr/bin/env bash
# Fail-closed pre-deployment validator for Bower on Microsoft Azure.
# Rejects :latest images, rejects 0.0.0.0/0 unless opted in, enforces Australian regions
# by default, compiles Bicep templates, and checks required Azure resource providers.
#
# Usage:
#   ./deploy/azure/preflight.sh --params deploy/azure/parameters.bicepparam [--resource-group rg-bower-prod] [--subscription <id-or-name>] [--offline]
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
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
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

echo "[1/5] Checking for forbidden floating :latest tags in $params..."
if printf '%s\n' "$stripped" | grep -E ":latest['\"]?" >/dev/null 2>&1; then
  echo "FAIL: Floating ':latest' image tag detected in $params. Pin immutable @sha256 digests." >&2
  exit 1
fi

echo "[2/5] Checking for unapproved 0.0.0.0/0 or ::/0 ingress in $params..."
if printf '%s\n' "$stripped" | grep -E "(0\.0\.0\.0/0|::/0)" >/dev/null 2>&1; then
  if ! printf '%s\n' "$stripped" | grep -Eq "^[[:space:]]*param[[:space:]]+allowInternetIngress[[:space:]]*=[[:space:]]*true([[:space:]]|$)"; then
    echo "FAIL: 0.0.0.0/0 or ::/0 detected without allowInternetIngress = true." >&2
    exit 1
  fi
fi

echo "[3/5] Checking Australian region residency policy..."
if ! printf '%s\n' "$stripped" | grep -Eq "^[[:space:]]*param[[:space:]]+allowNonAustralianRegion[[:space:]]*=[[:space:]]*true([[:space:]]|$)"; then
  loc="$(printf '%s\n' "$stripped" | sed -n "s/^[[:space:]]*param[[:space:]]\{1,\}location[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" | head -1 | tr '[:upper:]' '[:lower:]')"
  case "${loc:-australiaeast}" in
    australiaeast|australiasoutheast|australiacentral|australiacentral2) ;;
    *)
      echo "FAIL: Region '${loc}' is outside Australia. Set allowNonAustralianRegion = true only with written approval." >&2
      exit 1
      ;;
  esac
fi

echo "[4/5] Compiling Bicep templates and parameter file..."
command az bicep build --file "$here/main.bicep" --stdout >/dev/null
command az bicep build --file "$here/acr.bicep" --stdout >/dev/null
command az bicep build-params --file "$params" --stdout >/dev/null

if [[ "$skip_azure_checks" -eq 1 ]]; then
  echo "[5/5] Offline mode: skipping live Azure provider checks."
  echo "PREFLIGHT PASSED (offline)."
  exit 0
fi

echo "[5/5] Checking Azure CLI login and required resource providers..."
az account show --query "{subscription:name, tenantId:tenantId}" -o table >/dev/null
required_providers=(
  Microsoft.App
  Microsoft.ContainerRegistry
  Microsoft.Insights
  Microsoft.KeyVault
  Microsoft.ManagedIdentity
  Microsoft.Network
  Microsoft.OperationalInsights
  Microsoft.Storage
)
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
