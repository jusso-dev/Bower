#!/usr/bin/env bash
# 12-point post-deployment posture & readiness verification for Bower on Azure.
# Outputs metadata only; never echoes secrets or tokens.
#
# Usage:
#   ./deploy/azure/verify.sh --resource-group rg-bower-prod [--name-prefix bower-prod] [--subscription <id-or-name>]
set -euo pipefail

rg=""
prefix="bower-prod"
subscription=""
failures=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g)
      [[ $# -ge 2 ]] || { echo "ERROR: --resource-group requires a value." >&2; exit 2; }
      rg="$2"
      shift 2
      ;;
    --name-prefix)
      [[ $# -ge 2 ]] || { echo "ERROR: --name-prefix requires a value." >&2; exit 2; }
      prefix="$2"
      shift 2
      ;;
    --subscription|-s)
      [[ $# -ge 2 ]] || { echo "ERROR: --subscription requires a value." >&2; exit 2; }
      subscription="$2"
      shift 2
      ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$rg" ]] || { echo "ERROR: --resource-group is required." >&2; exit 2; }

if [[ -n "$subscription" ]]; then
  az() { command az "$@" --subscription "$subscription"; }
fi

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1" >&2; failures=$((failures + 1)); }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

echo "Verifying Bower Azure deployment in resource group '$rg'..."

# 1. Resource group exists in expected region
loc="$(az group show -n "$rg" --query location -o tsv 2>/dev/null || true)"
[[ -n "$loc" ]] && pass "1. Resource group '$rg' present in region '$loc'" || fail "1. Resource group '$rg' not found"

# 2. Key Vault RBAC + purge protection + public access disabled
kv="$(az keyvault list -g "$rg" --query '[0].name' -o tsv 2>/dev/null || true)"
if [[ -n "$kv" ]]; then
  kv_check="$(az keyvault show -g "$rg" -n "$kv" --query '{rbac:properties.enableRbacAuthorization,purge:properties.enablePurgeProtection,pub:properties.publicNetworkAccess}' -o tsv)"
  kv_rbac="$(lower "$(printf '%s' "$kv_check" | cut -f1)")"
  kv_purge="$(lower "$(printf '%s' "$kv_check" | cut -f2)")"
  kv_pub="$(printf '%s' "$kv_check" | cut -f3)"
  if [[ "$kv_rbac" == "true" && "$kv_purge" == "true" && "$kv_pub" == "Disabled" ]]; then
    pass "2. Key Vault '$kv' enforces RBAC, purge protection, and publicNetworkAccess=Disabled"
  else
    fail "2. Key Vault '$kv' posture mismatch (got: $kv_check)"
  fi
else
  fail "2. No Key Vault found in '$rg'"
fi

# 3. NFS FileStorage account private-only and shared keys disabled
st="$(az storage account list -g "$rg" --query '[0].name' -o tsv 2>/dev/null || true)"
if [[ -n "$st" ]]; then
  st_check="$(az storage account show -g "$rg" -n "$st" --query '{sharedKey:allowSharedKeyAccess,pubBlob:allowBlobPublicAccess,pubNet:publicNetworkAccess}' -o tsv)"
  st_shared="$(lower "$(printf '%s' "$st_check" | cut -f1)")"
  st_blob="$(lower "$(printf '%s' "$st_check" | cut -f2)")"
  st_pub="$(printf '%s' "$st_check" | cut -f3)"
  if [[ "$st_shared" == "false" && "$st_blob" == "false" && "$st_pub" == "Disabled" ]]; then
    pass "3. FileStorage '$st' disables shared keys, public blob access, and public network access"
  else
    fail "3. FileStorage '$st' posture mismatch (got: $st_check)"
  fi
else
  fail "3. No Storage Account found in '$rg'"
fi

# 4. Private Endpoints NSG present
if az network nsg show -g "$rg" -n "nsg-${prefix}-pe" >/dev/null 2>&1; then
  pass "4. Private Endpoints NSG 'nsg-${prefix}-pe' exists"
else
  fail "4. Private Endpoints NSG 'nsg-${prefix}-pe' missing"
fi

# 5. Container Apps Environment internal-only
cae_internal="$(lower "$(az containerapp env show -g "$rg" -n "cae-${prefix}" --query 'properties.vnetConfiguration.internal' -o tsv 2>/dev/null || true)")"
[[ "$cae_internal" == "true" ]] && pass "5. Container Apps Environment 'cae-${prefix}' is internal-only" || fail "5. Container Apps Environment internal flag is '${cae_internal:-missing}'"

# 6. Management API strictly single replica (SQLite WAL invariant)
mgmt_scale="$(az containerapp show -g "$rg" -n bower-management-api --query 'properties.template.scale.{min:minReplicas,max:maxReplicas}' -o tsv 2>/dev/null || true)"
[[ "$mgmt_scale" == $'1\t1' ]] && pass "6. bower-management-api enforces single-writer scale (1..1)" || fail "6. bower-management-api scale expected 1..1, got '${mgmt_scale:-missing}'"

# 7. Management API image pinned by @sha256 digest
mgmt_img="$(az containerapp show -g "$rg" -n bower-management-api --query 'properties.template.containers[0].image' -o tsv 2>/dev/null || true)"
[[ "$mgmt_img" == *"@sha256:"* ]] && pass "7. bower-management-api image pinned by immutable digest" || fail "7. bower-management-api image not pinned by @sha256 (${mgmt_img:-missing})"

# 8. Management Web HTTPS-only ingress
web_insecure="$(lower "$(az containerapp show -g "$rg" -n bower-web --query 'properties.configuration.ingress.allowInsecure' -o tsv 2>/dev/null || true)")"
[[ "$web_insecure" == "false" ]] && pass "8. bower-web enforces HTTPS-only ingress (allowInsecure=false)" || fail "8. bower-web allowInsecure expected false, got '${web_insecure:-missing}'"

# 9. Collector single-writer replica check (if deployed)
if az containerapp show -g "$rg" -n bower-collector >/dev/null 2>&1; then
  col_scale="$(az containerapp show -g "$rg" -n bower-collector --query 'properties.template.scale.{min:minReplicas,max:maxReplicas}' -o tsv)"
  [[ "$col_scale" == $'1\t1' ]] && pass "9. bower-collector enforces single-writer scale (1..1)" || fail "9. bower-collector scale expected 1..1, got '$col_scale'"
else
  pass "9. bower-collector not enabled in this stack (skipped)"
fi

# 10. Sentinel Data Collection Rule exists
dcr_count="$(az monitor data-collection rule list -g "$rg" --query 'length(@)' -o tsv 2>/dev/null || echo 0)"
[[ "$dcr_count" -ge 1 ]] && pass "10. Sentinel Data Collection Rule provisioned ($dcr_count found)" || fail "10. No Sentinel Data Collection Rule found in '$rg'"

# 11. Application Gateway WAF_v2 Prevention mode (if enabled)
if az network application-gateway show -g "$rg" -n "agw-${prefix}" >/dev/null 2>&1; then
  waf_mode="$(az network application-gateway waf-policy show -g "$rg" -n "waf-${prefix}" --query 'policySettings.mode' -o tsv 2>/dev/null || true)"
  [[ "$waf_mode" == "Prevention" ]] && pass "11. Application Gateway WAF_v2 policy 'waf-${prefix}' is in Prevention mode" || fail "11. WAF mode expected Prevention, got '${waf_mode:-missing}'"
else
  pass "11. Application Gateway WAF_v2 not enabled in this stack (skipped)"
fi

# 12. Key Vault diagnostic logs enabled
if [[ -n "$kv" ]]; then
  kv_id="$(az keyvault show -g "$rg" -n "$kv" --query id -o tsv)"
  diag_count="$(az monitor diagnostic-settings list --resource "$kv_id" --query 'length(@)' -o tsv 2>/dev/null || echo 0)"
  [[ "$diag_count" -ge 1 ]] && pass "12. Key Vault audit diagnostics stream to Log Analytics" || fail "12. Key Vault diagnostic settings missing"
fi

echo ""
if [[ "$failures" -eq 0 ]]; then
  echo "ALL 12 VERIFICATION CHECKS PASSED."
  exit 0
else
  echo "VERIFICATION FAILED: $failures check(s) failed." >&2
  exit 1
fi
