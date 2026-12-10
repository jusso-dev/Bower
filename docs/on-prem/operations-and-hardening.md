# Bower On-Premises — Security Hardening, STRIDE & Day-2 Operations

This runbook consolidates security hardening baselines, STRIDE threat controls, certificate and key rotation, offline signed pack updates, SQLite WAL backup/restore drills, and Day-2 monitoring for all on-premises Bower deployments (RHEL 9 Podman Quadlets, VMware Tanzu TKG, Docker Compose, and native Linux/Windows hosts).

---

## 1. On-Premises STRIDE Threat Summary

| ID | STRIDE | On-Premises Threat Scenario | Control (RHEL Podman / VMware Tanzu / Relay) |
| --- | --- | --- | --- |
| **OP-1** | **E, T** | Container escape or root daemon compromise on a shared Linux host. | RHEL rootless Podman (`bower` user namespace), SELinux Enforcing (`:Z`), Tanzu Pod Security `restricted`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, chiseled Native AOT images (no shell). |
| **OP-2** | **S, I** | Unauthorised LAN host sends forged events or probes the DMZ relay. | Collector enforces TLS `4319` + bearer token + default-deny producer scopes (`[]`); DMZ relay enforces mTLS `4443` with explicit SHA-256 client certificate pinning (`BOWER_RELAY_DOWNSTREAMS_FILE`). |
| **OP-3** | **I, T** | Raw PII/secrets leave the restricted zone or land unredacted on disk. | `Bower.Redaction` executes at the edge collector **before** writing SQLite WAL; redaction failures reject the event. Relays never handle raw source payloads. |
| **OP-4** | **I, E** | Compromised DMZ relay inspects or alters edge collector management traffic. | Management tunnel (`Upgrade: bower-management-tunnel/1`) carries end-to-end TLS directly to `BOWER_MANAGEMENT_ENDPOINT`; the relay sees ciphertext only and cannot modify heartbeats or ECDSA-signed commands. |
| **OP-5** | **D, T** | Concurrent writers or network filesystem locks corrupt SQLite WAL databases. | Strictly single writer (`replicas: 1`, `strategy: Recreate` on Tanzu; single Quadlet service on RHEL) on block-backed XFS/ext4 or vSAN RWO storage; `BOWER_QUEUE_MAX_BYTES` sized with 2.5× headroom. |
| **OP-6** | **T, E** | Tampered container image or unsigned content pack imported into an offline site. | Internal Harbor/Quay mirrors pin `@sha256` digests; Bower refuses unsigned packs or offline bundles unless verified by configured ECDSA trust keys. |

---

## 2. Rotating Relay mTLS Certificates Without Downtime

Bower relays permit multiple SHA-256 certificate pins per `collectorId` in `BOWER_RELAY_DOWNSTREAMS_FILE`, enabling zero-downtime rotation:

1. **Generate the next client certificate** on the downstream collector (ECDSA P-256, `extendedKeyUsage=clientAuth`, mode `0600` on private key):
   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 397 \
     -subj "/CN=edge-01" -keyout /etc/bower/tls/relay-client-next.key \
     -out /etc/bower/tls/relay-client-next.crt -addext extendedKeyUsage=clientAuth
   openssl x509 -in /etc/bower/tls/relay-client-next.crt -noout -fingerprint -sha256
   ```
2. **Add the new pin alongside the old pin** on the DMZ relay in `relay-downstreams.json` and restart the relay (`systemctl --user restart bower-collector` or `kubectl -n bower-system rollout restart deploy/bower-collector`).
3. **Switch the downstream collector** to `relay-client-next.crt` / `relay-client-next.key` and verify batches deliver (`accepted`).
4. **Remove the retired pin** from `relay-downstreams.json` and restart the relay to revoke the old certificate.

---

## 3. Rotating Collector Ingest Tokens & Management Signing Keys

- **RHEL 9 Podman:**
  ```bash
  # Create versioned Podman secret and point bower-collector.container Secret= to it
  openssl rand -hex 32 | sudo -u bower podman secret create bower_ingest_token_v2 -
  # Update Secret= in bower-collector.container, daemon-reload, restart, then remove old secret
  ```
- **VMware Tanzu (TKG):** Rotate the backing secret in Vault / External Secrets Manager; trigger a controlled restart of `bower-collector` (`kubectl -n bower-system rollout restart deploy/bower-collector`).
- **Enrolled collector credentials:** Trigger `rotate-credential` from the Bower Management Console (`Bower.Administrator` role).

---

## 4. Offline & Air-Gapped Signed Pack Updates

For restricted enclaves without internet access:

1. Export verified signed packs and trust keys on a connected staging workstation using `bower pack verify`.
2. Transfer the signed pack archive across your approved cross-domain media transfer gate.
3. Verify the archive checksum and ECDSA signature against your pinned public trust key before placing it into the collector pack directory or importing into the Management API pack gallery.
4. For completely disconnected sites using offline site bundles, configure `OfflineSiteTrustKeys` on `Bower.Management.Api` (without trusted public keys, offline bundle imports fail closed with HTTP `503`).

See [Signed packs](../deployment/packs.md) and [Air-gapped bundles](../deployment/air-gapped.md).

---

## 5. Outbound Corporate Proxy & Firewall Allow-List

On-premises hosts communicating directly with Microsoft Azure need outbound **TCP 443** ONLY to:

| Destination | Required By | Notes |
| --- | --- | --- |
| `https://<dce-name>.<region>.ingest.monitor.azure.com` | `bower-collector` / DMZ Relay | Sentinel Logs Ingestion API (or private IP when using ExpressRoute + AMPLS) |
| `https://login.microsoftonline.com/<tenant-id>/*` | `bower-management-api`, `bower-web`, Azure-auth collectors | Entra ID OIDC JWKS, operator sign-in, and Managed Identity / SP token exchange |
| `https://api.loganalytics.io` | `bower-management-api`, `bower evidence` | Sentinel KQL delivery proof queries (optional if verification runs from Azure) |
| Internal registry (`harbor.internal.example` / Quay) | RHEL Podman / Tanzu TKG nodes | Pinned `@sha256` container image pulls |

> **Important:** Do **not** perform TLS man-in-the-middle inspection on mTLS relay hops (`4443`) or management tunnels — Bower explicitly ignores `HTTPS_PROXY` for relay hops and validates end-to-end TLS certificates.

---

## 6. Automated SQLite WAL Backup & Quarterly Restore Drill

### RHEL 9 systemd Backup Timer Example

Schedule a nightly online backup of `management.db` (never copy live `.db` files without `.backup` or quiescing the service):

```bash
#!/usr/bin/env bash
set -euo pipefail
ts="$(date -u +%Y%m%dT%H%M%SZ)"
dest="/var/backups/bower/management-${ts}.db"
mkdir -p /var/backups/bower
sqlite3 /var/lib/bower/management/management.db ".backup '${dest}'"
sqlite3 "${dest}" "PRAGMA integrity_check;" | grep -qx "ok"
chmod 0600 "${dest}"
find /var/backups/bower -name 'management-*.db' -mtime +30 -delete
```

### Quarterly Restore Drill Checklist

1. Restore the latest backup into an isolated test RHEL VM or Tanzu staging namespace.
2. Start `bower-management-api` and `bower-web` against the restored database.
3. Verify `/health` returns `healthy`, run `PRAGMA integrity_check;`, and confirm collector records, approval audit rows, and privacy profiles match production counts.
4. Record RPO, RTO, and operator sign-off in your operational readiness log.

---

## 7. Day-2 Health & Monitoring Runbook

| Signal | RHEL 9 Command | VMware Tanzu Command | Escalation Threshold |
| --- | --- | --- | --- |
| Service liveness | `sudo -u bower XDG_RUNTIME_DIR=/run/user/$(id -u bower) systemctl --user status bower-collector bower-management-api bower-management-web` | `kubectl -n bower-system get pods -o wide` | Any unit inactive or pod CrashLoopBackOff >2 min |
| Collector health | `curl -kfsS https://127.0.0.1:4319/health` | `kubectl -n bower-system exec deploy/bower-collector -- ...` or readiness probe events | Readiness probe failing >3 consecutive checks |
| Queue disk pressure | `df -h /var/lib/bower` | `kubectl -n bower-system get pvc` + Prometheus kubelet volume metrics | Volume >70% full (investigate destination circuit / Sentinel reachability) |
| Sentinel delivery proof | Run `BowerSecurity_CL` KQL query ([Azure Runbook](../azure/operations-runbook.md#1-log-analytics--sentinel-kql-queries)) | Same KQL query + `bower evidence verify` | Zero expected events for >15 min (source silence alert) |
