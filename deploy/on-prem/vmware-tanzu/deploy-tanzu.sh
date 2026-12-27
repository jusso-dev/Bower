#!/usr/bin/env bash
# Plan-first deployment script for Bower on VMware Tanzu (TKG / vSphere with Tanzu).
# Renders the Kustomize overlay, rejects floating :latest tags, and runs `kubectl diff`
# unless `--apply` is explicitly supplied.
#
# Usage:
#   ./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh --context <tkg-context> [--overlay overlays/tanzu-prod] [--apply]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
context=""
overlay="overlays/tanzu-prod"
apply=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --context)
      [[ $# -ge 2 ]] || { echo "ERROR: --context requires a value." >&2; exit 2; }
      context="$2"
      shift 2
      ;;
    --overlay)
      [[ $# -ge 2 ]] || { echo "ERROR: --overlay requires a value." >&2; exit 2; }
      overlay="$2"
      shift 2
      ;;
    --apply) apply=1; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -n "$context" && ( "$context" == -* || "$context" =~ [[:space:]] ) ]]; then
  echo "ERROR: --context must be a valid kubeconfig context name." >&2
  exit 2
fi

if [[ -z "$overlay" || "$overlay" == -* || "$overlay" == /* || "$overlay" == *".."* || ! -d "$here/$overlay" ]]; then
  echo "ERROR: --overlay must name an existing relative overlay directory under deploy/on-prem/vmware-tanzu." >&2
  exit 2
fi

command -v kubectl >/dev/null || { echo "ERROR: kubectl is required." >&2; exit 1; }

rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT

echo "[1/3] Rendering Kustomize overlay '$overlay'..."
kubectl kustomize "$here/$overlay" > "$rendered"

echo "[2/3] Checking rendered manifests for forbidden :latest tags..."
if grep -E 'image:[[:space:]]*[^#]*:latest(["'\''[:space:]]|$)' "$rendered" >/dev/null 2>&1; then
  echo "FAIL: Floating ':latest' image tag detected. Pin immutable Harbor @sha256 digests." >&2
  exit 1
fi

if [[ -z "$context" ]]; then
  if [[ "$apply" -eq 1 ]]; then
    echo "ERROR: --apply requires --context <tkg-workload-context>." >&2
    exit 2
  fi
  echo "[3/3] No --context supplied: offline Kustomize render and digest check PASSED."
  echo "Pass --context <tkg-workload-context> to diff or --apply against a Tanzu cluster."
  exit 0
fi

echo "[3/3] Previewing diff against Tanzu context '$context'..."
diff_rc=0
kubectl --context "$context" diff -f "$rendered" || diff_rc=$?
if [[ "$diff_rc" -gt 1 ]]; then
  echo "ERROR: kubectl diff failed (exit $diff_rc); refusing to continue." >&2
  exit "$diff_rc"
fi

if [[ "$apply" -eq 0 ]]; then
  echo ""
  echo "Plan preview complete. No cluster resources were modified. Re-run with --apply once approved."
  exit 0
fi

echo "Applying Bower manifests to Tanzu context '$context'..."
kubectl --context "$context" apply -f "$rendered"
echo "Apply complete. Run ./deploy/on-prem/vmware-tanzu/verify-tanzu.sh --context $context to verify."
