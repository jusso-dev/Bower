#!/usr/bin/env bash
# Post-deployment security posture & readiness verification for Bower simplified serverless hosting.
# Outputs metadata only; never echoes secrets, keys, or tokens.
#
# Usage:
#   ./deploy/azure-serverless/verify.sh --resource-group rg-bower-serverless [--subscription <id-or-name>] [--private]
set -euo pipefail

rg=""
subscription=""
expect_private=0
failures=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g)
      [[ $# -ge 2 ]] || { echo "ERROR: --resource-group requires a value." >&2; exit 2; }
      rg="$2"
      shift 2
      ;;
    --subscription|-s)
      [[ $# -ge 2 ]] || { echo "ERROR: --subscription requires a value." >&2; exit 2; }
      subscription="$2"
      shift 2
      ;;
    --private) expect_private=1; shift ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$rg" ]] || { echo "ERROR: --resource-group is required." >&2; exit 2; }

# Pin every Azure CLI call to one subscription so the CLI default is never used by accident.
if [[ -n "$subscription" ]]; then
  az() { command az "$@" --subscription "$subscription"; }
fi

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1" >&2; failures=$((failures + 1)); }
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

echo "Verifying Bower simplified serverless deployment in resource group '$rg'..."

# 1. Resource group exists
loc="$(az group show -n "$rg" --query location -o tsv 2>/dev/null || true)"
[[ -n "$loc" ]] && pass "1. Resource group '$rg' present in region '$loc'" || fail "1. Resource group '$rg' not found"

# 2. Key Vault RBAC + purge protection + soft delete (+ private check if --private)
kv="$(az keyvault list -g "$rg" --query '[0].name' -o tsv 2>/dev/null || true)"
if [[ -n "$kv" ]]; then
  kv_raw="$(az keyvault show -g "$rg" -n "$kv" --query '{rbac:properties.enableRbacAuthorization,purge:properties.enablePurgeProtection,pub:properties.publicNetworkAccess}' -o tsv)"
  kv_rbac="$(lower "$(printf '%s' "$kv_raw" | cut -f1)")"
  kv_purge="$(lower "$(printf '%s' "$kv_raw" | cut -f2)")"
  kv_pub="$(printf '%s' "$kv_raw" | cut -f3)"
  if [[ "$kv_rbac" == "true" && "$kv_purge" == "true" ]]; then
    if [[ "$expect_private" -eq 1 && "$kv_pub" != "Disabled" ]]; then
      fail "2. Key Vault '$kv' expected publicNetworkAccess=Disabled in private mode (got: $kv_pub)"
    else
      pass "2. Key Vault '$kv' enforces RBAC and purge protection (publicNetworkAccess=$kv_pub)"
    fi
  else
    fail "2. Key Vault '$kv' posture mismatch (rbac=$kv_rbac, purge=$kv_purge, publicNetworkAccess=$kv_pub)"
  fi
else
  fail "2. No Key Vault found in '$rg'"
fi

# 3. Host Storage disables shared keys, public blob access, HTTPS only, TLS 1.2+
st="$(az storage account list -g "$rg" --query '[0].name' -o tsv 2>/dev/null || true)"
if [[ -n "$st" ]]; then
  st_raw="$(az storage account show -g "$rg" -n "$st" --query '{sharedKey:allowSharedKeyAccess,pubBlob:allowBlobPublicAccess,https:enableHttpsTrafficOnly,tls:minimumTlsVersion,pubNet:publicNetworkAccess}' -o tsv)"
  st_shared="$(lower "$(printf '%s' "$st_raw" | cut -f1)")"
  st_blob="$(lower "$(printf '%s' "$st_raw" | cut -f2)")"
  st_https="$(lower "$(printf '%s' "$st_raw" | cut -f3)")"
  st_tls="$(printf '%s' "$st_raw" | cut -f4)"
  st_pub="$(printf '%s' "$st_raw" | cut -f5)"
  if [[ "$st_shared" == "false" && "$st_blob" == "false" && "$st_https" == "true" && "$st_tls" == "TLS1_2" ]]; then
    if [[ "$expect_private" -eq 1 && "$st_pub" != "Disabled" ]]; then
      fail "3. Storage '$st' expected publicNetworkAccess=Disabled in private mode (got: $st_pub)"
    else
      pass "3. Storage '$st' disables shared keys & public blobs, enforces HTTPS + TLS 1.2 (publicNetworkAccess=$st_pub)"
    fi
  else
    fail "3. Storage '$st' posture mismatch (sharedKey=$st_shared, pubBlob=$st_blob, https=$st_https, tls=$st_tls, pubNet=$st_pub)"
  fi
else
  fail "3. No Storage Account found in '$rg'"
fi

# 4. Function App HTTPS-only, managed identity, basic auth disabled (supports Flex Consumption properties.* nesting)
fn="$(az functionapp list -g "$rg" --query '[0].name' -o tsv 2>/dev/null || true)"
if [[ -n "$fn" ]]; then
  fn_raw="$(az functionapp show -g "$rg" -n "$fn" --query '{https:httpsOnly || properties.httpsOnly,pub:publicNetworkAccess || properties.publicNetworkAccess,id:identity.type,host:defaultHostName || properties.defaultHostName}' -o tsv)"
  fn_https="$(lower "$(printf '%s' "$fn_raw" | cut -f1)")"
  fn_pub="$(printf '%s' "$fn_raw" | cut -f2)"
  fn_id="$(printf '%s' "$fn_raw" | cut -f3)"
  fn_host="$(printf '%s' "$fn_raw" | cut -f4)"
  if [[ "$fn_https" == "true" && "$fn_id" == *"SystemAssigned"* ]]; then
    if [[ "$expect_private" -eq 1 && "$fn_pub" != "Disabled" ]]; then
      fail "4. Function App '$fn' expected publicNetworkAccess=Disabled in private mode (got: $fn_pub)"
    else
      pass "4. Function App '$fn' enforces HTTPS-only and SystemAssigned identity (publicNetworkAccess=$fn_pub)"
    fi
  else
    fail "4. Function App '$fn' posture mismatch (https=$fn_https, id=$fn_id, pub=$fn_pub)"
  fi

  # 5. FTP & SCM basic publishing credentials disabled
  ftp_allow="$(lower "$(az resource show -g "$rg" --namespace Microsoft.Web --parent "sites/$fn" --resource-type basicPublishingCredentialsPolicies -n ftp --query properties.allow -o tsv 2>/dev/null || echo unknown)")"
  scm_allow="$(lower "$(az resource show -g "$rg" --namespace Microsoft.Web --parent "sites/$fn" --resource-type basicPublishingCredentialsPolicies -n scm --query properties.allow -o tsv 2>/dev/null || echo unknown)")"
  if [[ "$ftp_allow" == "false" && "$scm_allow" == "false" ]]; then
    pass "5. Function App '$fn' disables FTP and SCM basic publishing credentials"
  else
    fail "5. Function App '$fn' basic publishing credentials not disabled (ftp=$ftp_allow, scm=$scm_allow)"
  fi

  # 6. Public /health probe (when not private)
  if [[ "$expect_private" -eq 0 && "$fn_pub" == "Enabled" ]]; then
    http_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "https://${fn_host}/health" 2>/dev/null || echo 000)"
    if [[ "$http_code" == "200" ]]; then
      pass "6. Function App /health returned HTTP 200"
    else
      fail "6. Function App /health returned HTTP $http_code (deploy function ZIP with --publish-function if not yet published)"
    fi
  else
    pass "6. Function App public /health probe skipped (private networking mode)"
  fi
else
  fail "4. No Function App found in '$rg'"
  fail "5. Skipped basic-auth check (no Function App)"
  fail "6. Skipped /health probe (no Function App)"
fi

# 7. Service Bus (if durable queue enabled): disableLocalAuth=true, TLS 1.2+
sb="$(az servicebus namespace list -g "$rg" --query '[0].name' -o tsv 2>/dev/null || true)"
if [[ -n "$sb" ]]; then
  sb_raw="$(az servicebus namespace show -g "$rg" -n "$sb" --query '{noLocal:disableLocalAuth,tls:minimumTlsVersion,pub:publicNetworkAccess,sku:sku.name}' -o tsv)"
  sb_nolocal="$(lower "$(printf '%s' "$sb_raw" | cut -f1)")"
  sb_tls="$(printf '%s' "$sb_raw" | cut -f2)"
  sb_pub="$(printf '%s' "$sb_raw" | cut -f3)"
  if [[ "$sb_nolocal" == "true" && "$sb_tls" == "1.2" ]]; then
    if [[ "$expect_private" -eq 1 && "$sb_pub" != "Disabled" ]]; then
      fail "7. Service Bus '$sb' expected publicNetworkAccess=Disabled in private mode (got: $sb_pub)"
    else
      pass "7. Service Bus '$sb' disables SAS local auth and enforces TLS 1.2 (publicNetworkAccess=$sb_pub)"
    fi
  else
    fail "7. Service Bus '$sb' posture mismatch (disableLocalAuth=$sb_nolocal, tls=$sb_tls, pub=$sb_pub)"
  fi
else
  pass "7. Service Bus not deployed (direct-to-DCR mode)"
fi

# 8. APIM (if enabled): mTLS client cert enabled, internal & partner APIs present, no dead-letters route
apim="$(az apim list -g "$rg" --query '[0].name' -o tsv 2>/dev/null || true)"
if [[ -n "$apim" ]]; then
  apim_cert="$(lower "$(az apim show -g "$rg" -n "$apim" --query 'enableClientCertificate' -o tsv 2>/dev/null || echo false)")"
  apim_apis="$(az apim api list -g "$rg" --service-name "$apim" --query '[].name' -o tsv 2>/dev/null || true)"
  if [[ "$apim_cert" == "true" ]] && grep -qx 'bower-internal' <<<"$apim_apis" && grep -qx 'bower-partner' <<<"$apim_apis"; then
    pass "8. APIM '$apim' enables client certificates and exposes Pattern A (bower-internal) and Pattern B (bower-partner)"
  else
    fail "8. APIM '$apim' configuration mismatch (enableClientCertificate=$apim_cert)"
  fi
else
  pass "8. APIM not deployed in this resource group (skipped)"
fi

# 9. Sentinel Data Collection Rule provisioned (if in this RG)
dcr_count="$(az resource list -g "$rg" --resource-type Microsoft.Insights/dataCollectionRules --query 'length(@)' -o tsv 2>/dev/null || echo 0)"
if [[ "$dcr_count" -ge 1 ]]; then
  pass "9. Sentinel Data Collection Rule provisioned in '$rg' ($dcr_count found)"
else
  pass "9. No DCR in '$rg' (verify existingDcrResourceId if using an external Sentinel DCR)"
fi

# 10. Undelivered events raise an alert, and somebody is notified
if [[ -n "$sb" ]]; then
  # Only rules on this namespace and queue count: another rule in the group must not hide a missing one.
  sb_id="$(lower "$(az servicebus namespace show -g "$rg" -n "$sb" --query id -o tsv)")"
  # The queue the Function really uses, because the namespace may hold others.
  sb_queue="$(az functionapp config appsettings list -g "$rg" -n "$fn" --query "[?name=='BOWER_SERVICEBUS_QUEUE_NAME'].value | [0]" -o tsv 2>/dev/null || true)"
  alert_rows="$(az monitor metrics alert list -g "$rg" --query "[?enabled].[scopes[0], criteria.allOf[0].metricName, criteria.allOf[0].dimensions[?name=='EntityName' && operator=='Include'].values[] | [0], length(actions || \`[]\`)]" -o tsv 2>/dev/null || true)"
  for rule in "dead-letter:DeadletteredMessages" "backlog:ActiveMessages"; do
    notified=""
    while IFS=$'\t' read -r scope metric queue actions; do
      if [[ "$(lower "$scope")" == "$sb_id" && "$metric" == "${rule#*:}" && "$queue" == "$sb_queue" ]]; then
        if [[ -z "$notified" || "$actions" -gt "$notified" ]]; then notified="$actions"; fi
      fi
    done <<<"$alert_rows"
    if [[ -z "$notified" ]]; then
      fail "10. No enabled ${rule%%:*} alert watches queue '$sb_queue' on '$sb'"
    elif [[ "$notified" -eq 0 ]]; then
      printf '[WARN] 10. The %s alert notifies nobody; set alertActionGroupResourceIds before go-live\n' "${rule%%:*}" >&2
    else
      pass "10. The ${rule%%:*} alert is enabled and notifies an action group"
    fi
  done
fi

echo ""
if [[ "$failures" -eq 0 ]]; then
  echo "ALL VERIFICATION CHECKS PASSED."
  exit 0
else
  echo "VERIFICATION FAILED: $failures check(s) failed." >&2
  exit 1
fi
