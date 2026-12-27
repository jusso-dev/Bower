#!/usr/bin/env bash
# Post-deployment verification for Bower on VMware Tanzu (TKG / vSphere with Tanzu).
set -euo pipefail

context=""
namespace="bower-system"
failures=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --context)
      [[ $# -ge 2 ]] || { echo "ERROR: --context requires a value." >&2; exit 2; }
      context="$2"
      shift 2
      ;;
    --namespace|-n)
      [[ $# -ge 2 ]] || { echo "ERROR: --namespace requires a value." >&2; exit 2; }
      namespace="$2"
      shift 2
      ;;
    -h|--help) sed -n '2,3p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$context" ]] || { echo "ERROR: --context <tkg-context> is required." >&2; exit 2; }
if [[ "$context" == -* || "$context" =~ [[:space:]] ]]; then
  echo "ERROR: --context must be a valid kubeconfig context name." >&2
  exit 2
fi
if [[ ! "$namespace" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
  echo "ERROR: --namespace must be a valid Kubernetes DNS label." >&2
  exit 2
fi

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1" >&2; failures=$((failures + 1)); }

psa="$(kubectl --context "$context" get ns "$namespace" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' 2>/dev/null || true)"
[[ "$psa" == "restricted" ]] && pass "Namespace '$namespace' enforces Pod Security restricted" || fail "Namespace PSA expected restricted, got '${psa:-none}'"

for pvc in bower-collector-data bower-management-data; do
  phase="$(kubectl --context "$context" -n "$namespace" get pvc "$pvc" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  [[ "$phase" == "Bound" ]] && pass "PVC '$pvc' is Bound" || fail "PVC '$pvc' phase is '${phase:-missing}'"
done

for dep in bower-collector bower-management-api bower-web; do
  ready="$(kubectl --context "$context" -n "$namespace" get deploy "$dep" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo 0)"
  [[ "${ready:-0}" -ge 1 ]] && pass "Deployment '$dep' has $ready ready replica(s)" || fail "Deployment '$dep' has no ready replicas"
done

np_count="$(kubectl --context "$context" -n "$namespace" get networkpolicy --no-headers 2>/dev/null | wc -l | tr -d ' ')"
[[ "$np_count" -ge 4 ]] && pass "Default-deny and allow NetworkPolicies present ($np_count)" || fail "Expected >=4 NetworkPolicies, found $np_count"

proxy_status="$(kubectl --context "$context" -n "$namespace" get httpproxy bower-console -o jsonpath='{.status.currentStatus}' 2>/dev/null || true)"
[[ "$proxy_status" == "valid" ]] && pass "Contour HTTPProxy 'bower-console' is valid" || fail "Contour HTTPProxy status is '${proxy_status:-missing}'"

if [[ "$failures" -eq 0 ]]; then
  echo "ALL TANZU VERIFICATION CHECKS PASSED."
  exit 0
else
  echo "TANZU VERIFICATION FAILED ($failures failures)." >&2
  exit 1
fi
