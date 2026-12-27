#!/usr/bin/env bash
# Post-deployment verification for Bower on RHEL 9 rootless Podman Quadlets.
# Outputs metadata only; never reads or prints secret values.
set -euo pipefail

svc_user="${1:-bower}"
ca_cert="${BOWER_CA_CERT:-/etc/bower/tls/ca.crt}"
failures=0

if [[ ! "$svc_user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "ERROR: Service user must be a valid Linux account name (lowercase letters, digits, '_' or '-')." >&2
  exit 2
fi

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1" >&2; failures=$((failures + 1)); }

if command -v getenforce >/dev/null 2>&1; then
  mode="$(getenforce)"
  [[ "$mode" == "Enforcing" ]] && pass "SELinux is Enforcing" || fail "SELinux mode is '$mode' (expected Enforcing)"
else
  fail "getenforce not found (not an SELinux-enabled RHEL host)"
fi

uid="$(id -u "$svc_user" 2>/dev/null || true)"
[[ -n "$uid" ]] && pass "Rootless service user '$svc_user' exists (UID $uid)" || { fail "Service user '$svc_user' missing"; exit 1; }

for unit in bower-collector.service bower-management-api.service bower-management-web.service; do
  state="$(sudo -u "$svc_user" XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user is-active "$unit" 2>/dev/null || echo inactive)"
  [[ "$state" == "active" ]] && pass "systemd unit '$unit' is active" || fail "systemd unit '$unit' state is '$state'"
done

if curl -fsS --max-time 10 http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
  pass "bower-web /healthz responds HTTP 200 on loopback"
else
  fail "bower-web /healthz unreachable on 127.0.0.1:8080"
fi

if [[ -f "$ca_cert" ]]; then
  if curl -fsS --max-time 10 --cacert "$ca_cert" https://127.0.0.1:4319/health/live >/dev/null 2>&1; then
    pass "bower-collector /health/live responds HTTP 200 (TLS verified via $ca_cert)"
  else
    fail "bower-collector /health/live unreachable or TLS verification failed on 127.0.0.1:4319 (CA: $ca_cert)"
  fi
elif curl -fsS --max-time 10 https://127.0.0.1:4319/health/live >/dev/null 2>&1; then
  pass "bower-collector /health/live responds HTTP 200 (TLS verified via system trust store)"
else
  fail "bower-collector /health/live unreachable or TLS verification failed on 127.0.0.1:4319 (set BOWER_CA_CERT if using a private CA)"
fi

[[ -f /var/lib/bower/collector/queue.db ]] && pass "Durable collector SQLite queue exists on local disk" || fail "Collector queue.db not found under /var/lib/bower/collector"
[[ -f /var/lib/bower/management/management.db ]] && pass "Durable management SQLite DB exists on local disk" || fail "Management management.db not found under /var/lib/bower/management"

if [[ "$failures" -eq 0 ]]; then
  echo "ALL RHEL VERIFICATION CHECKS PASSED."
  exit 0
else
  echo "RHEL VERIFICATION FAILED ($failures failures)." >&2
  exit 1
fi
