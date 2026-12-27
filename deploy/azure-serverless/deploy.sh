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
#     [--subscription <id-or-name>] [--apply] [--publish-function] [--package-storage <account>]
#
# --apply requires --subscription: the Azure CLI default may point at another tenant.
# --package-storage is required to publish with private networking: the Function's own publish
# endpoint is unreachable from outside the VNet, so Azure Resource Manager pulls the package from
# a private container in this storage account through a one-hour, read-only, Entra-signed link.
# You need Storage Blob Data Contributor on that account. The uploaded package is deleted afterwards.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
rg=""
location="australiaeast"
params=""
subscription=""
apply=0
publish_function=0
package_storage=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --resource-group|-g) [[ $# -ge 2 ]] || { echo "ERROR: --resource-group requires a value." >&2; exit 2; }; rg="$2"; shift 2 ;;
    --location|-l) [[ $# -ge 2 ]] || { echo "ERROR: --location requires a value." >&2; exit 2; }; location="$2"; shift 2 ;;
    --params|-p) [[ $# -ge 2 ]] || { echo "ERROR: --params requires a value." >&2; exit 2; }; params="$2"; shift 2 ;;
    --subscription|-s) [[ $# -ge 2 ]] || { echo "ERROR: --subscription requires a value." >&2; exit 2; }; subscription="$2"; shift 2 ;;
    --apply) apply=1; shift ;;
    --publish-function) publish_function=1; shift ;;
    --package-storage) [[ $# -ge 2 ]] || { echo "ERROR: --package-storage requires a value." >&2; exit 2; }; package_storage="$2"; shift 2 ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$rg" ]] || { echo "ERROR: --resource-group is required." >&2; exit 2; }
[[ -n "$params" && -f "$params" ]] || { echo "ERROR: --params <file.bicepparam> is required." >&2; exit 2; }
if [[ "$apply" -eq 1 && -z "$subscription" ]]; then
  echo "ERROR: --apply requires --subscription <id-or-name>. Refusing to deploy to the Azure CLI default subscription." >&2
  exit 2
fi

# Pin every Azure CLI call to one subscription so the CLI default is never used by accident.
if [[ -n "$subscription" ]]; then
  az() { command az "$@" --subscription "$subscription"; }
fi

stripped_params="$(awk '
BEGIN { in_block = 0 }
{
  sub(/\r$/, "")
  line = $0; out = ""; i = 1; n = length(line); in_str = 0
  while (i <= n) {
    c = substr(line, i, 1); nextc = (i < n) ? substr(line, i + 1, 1) : ""
    if (in_block) { if (c == "*" && nextc == "/") { in_block = 0; out = out " "; i += 2; continue } i++; continue }
    if (in_str) { out = out c; if (c == "\\" && i < n) { out = out nextc; i += 2; continue } if (c == "\047") { in_str = 0 } i++; continue }
    if (c == "\047") { in_str = 1; out = out c; i++; continue }
    if (c == "/" && nextc == "/") { break }
    if (c == "/" && nextc == "*") { in_block = 1; i += 2; continue }
    out = out c; i++
  }
  print out
}' "$params")"
private_network=0
if printf '%s\n' "$stripped_params" | grep -Eq "^[[:space:]]*param[[:space:]]+enablePrivateNetworking[[:space:]]*=[[:space:]]*true([[:space:]]|$)"; then private_network=1; fi
if [[ "$apply" -eq 1 && "$publish_function" -eq 1 && "$private_network" -eq 1 && -z "$package_storage" ]]; then
  echo "ERROR: --publish-function with enablePrivateNetworking = true requires --package-storage <account>." >&2
  exit 2
fi

echo "Target subscription:"
az account show --query '{subscription:name, id:id, tenant:tenantDefaultDomain}' -o table

bash "$here/preflight.sh" --params "$params" --resource-group "$rg" ${subscription:+--subscription "$subscription"}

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
  command -v curl >/dev/null || { echo "ERROR: curl is required for --publish-function." >&2; exit 1; }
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
  if [[ "$private_network" -eq 1 ]]; then
    # Unique to this run: two publishes started in the same second must never share or delete one package.
    blob="bower-function-$deployment_name-$$-$RANDOM$RANDOM$RANDOM.zip"
    az storage container create --account-name "$package_storage" -n bower-packages --auth-mode login -o none --only-show-errors
    # Always remove the package, including when the deployment fails, and say so if that is refused.
    remove_package() {
      az storage blob delete --account-name "$package_storage" -c bower-packages -n "$blob" --auth-mode login -o none --only-show-errors ||
        echo "WARNING: the package '$blob' is still in container 'bower-packages' of '$package_storage'. Delete it by hand." >&2
      rm -rf "$tmp_dir"
    }
    trap remove_package EXIT
    # Printed first, so the package can still be found and removed if this process is killed.
    echo "Staging package '$blob' in container 'bower-packages' of '$package_storage'."
    az storage blob upload --account-name "$package_storage" -c bower-packages -n "$blob" -f "$tmp_dir/bower-function.zip" \
      --auth-mode login --no-progress -o none --only-show-errors
    expiry="$(date -u -v+1H +%Y-%m-%dT%H:%MZ 2>/dev/null || date -u -d '+1 hour' +%Y-%m-%dT%H:%MZ)"
    # The signed link is a credential: it goes into an owner-only file and is never printed.
    (umask 077; printf '{"properties":{"packageUri":"%s","remoteBuild":false}}' "$(az storage blob generate-sas \
      --account-name "$package_storage" -c bower-packages -n "$blob" --permissions r --expiry "$expiry" \
      --https-only --as-user --auth-mode login --full-uri -o tsv --only-show-errors)" > "$tmp_dir/onedeploy.json")
    site="https://management.azure.com$(az functionapp show -g "$rg" -n "$fn_name" --query id -o tsv)"
    # Resource Manager can append an HTML error page to a successful reply. The CLI then prints the reply as received;
    # otherwise it prints indented JSON. Drop whitespace so both forms are read, and read the state separately.
    az rest --method put --url "$site/extensions/onedeploy?api-version=2024-04-01" \
      --body @"$tmp_dir/onedeploy.json" >"$tmp_dir/publish.json" 2>"$tmp_dir/publish.err" || {
        sed -E 's/sig=[^"& ]+/sig=<hidden>/g' "$tmp_dir/publish.err" >&2; exit 1; }
    deployment_id="$(tr -d '[:space:]' < "$tmp_dir/publish.json" | grep -oE '"properties":\{("[^"]*":("[^"]*"|[^,"{}]*),)*"id":"[^"]+"' | head -1 | sed 's/.*"id":"//; s/"$//' || true)"
    [[ -n "$deployment_id" ]] || { echo "ERROR: Azure did not return a deployment id for the package." >&2; exit 1; }
    deployment_state=""
    for _ in $(seq 1 60); do
      deployment_state="$(az rest --method get --url "$site/deployments/$deployment_id?api-version=2024-04-01" 2>/dev/null \
        | sed -n 's/.*"status":[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -1 || true)"
      [[ "$deployment_state" == "4" || "$deployment_state" == "3" ]] && break
      sleep 5
    done
    if [[ "$deployment_state" != "4" ]]; then
      echo "ERROR: package deployment did not succeed (status '${deployment_state:-unknown}')." >&2
      exit 1
    fi
  else
    # `az functionapp deployment source config-zip` ignores --subscription when it requests its
    # token, so it fails with an unexplained 403 when the CLI default is another tenant. Request
    # the token for the pinned subscription and call the same publish endpoint directly.
    scm="https://${fn_name}.scm.azurewebsites.net"
    auth_header() { printf 'Authorization: Bearer %s' "$(az account get-access-token --query accessToken -o tsv)"; }
    publish_code="$(curl -sS -X POST -H @<(auth_header) -H 'Content-Type: application/zip' \
      --data-binary @"$tmp_dir/bower-function.zip" --max-time 300 -o "$tmp_dir/publish.json" -w '%{http_code}' \
      "$scm/api/publish?RemoteBuild=false&Deployer=bower" || true)"
    if [[ "$publish_code" != "202" && "$publish_code" != "200" ]]; then
      echo "ERROR: package upload returned HTTP ${publish_code:-000}." >&2
      exit 1
    fi
    deployment_id="$(tr -d '"[:space:]' < "$tmp_dir/publish.json")"
    deployment_state=""
    for _ in $(seq 1 60); do
      deployment_state="$(curl -sS -H @<(auth_header) --max-time 30 "$scm/api/deployments/$deployment_id" \
        | sed -n 's/.*"status":[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -1 || true)"
      [[ "$deployment_state" == "4" || "$deployment_state" == "3" ]] && break
      sleep 5
    done
    if [[ "$deployment_state" != "4" ]]; then
      echo "ERROR: package deployment did not succeed (Kudu status '${deployment_state:-unknown}')." >&2
      exit 1
    fi
  fi
  # Instances still answer 404 for a few seconds after a publish; wait for a real healthy reply.
  if [[ "$(az functionapp show -g "$rg" -n "$fn_name" --query 'publicNetworkAccess || properties.publicNetworkAccess' -o tsv)" == "Enabled" ]]; then
    healthy=0
    for _ in $(seq 1 24); do
      if [[ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 "https://${fn_name}.azurewebsites.net/health" || true)" == "200" ]]; then
        healthy=$((healthy + 1)); [[ "$healthy" -ge 3 ]] && break
      else
        healthy=0
      fi
      sleep 5
    done
    [[ "$healthy" -ge 3 ]] || { echo "ERROR: /health did not become healthy after the publish." >&2; exit 1; }
  fi
  echo "Function App package deployed to '$fn_name'."
fi

echo ""
verify_hint="./deploy/azure-serverless/verify.sh --resource-group $(printf %q "$rg") --subscription $(printf %q "$subscription")"
if [[ "$private_network" -eq 1 ]]; then verify_hint+=" --private"; fi
echo "Deployment complete. Verify the posture of this deployment with:"
echo "  $verify_hint"
