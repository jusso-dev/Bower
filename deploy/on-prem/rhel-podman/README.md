# Bower on RHEL 9 Containers (Rootless Podman Quadlets + SELinux)

Hardened systemd Quadlet units and plan-first installer for hosting Bower (Collector/Relay, Management API, and Management Web Console) on Red Hat Enterprise Linux 9 using rootless Podman, SELinux MCS isolation (`:Z`), Podman secrets, and local XFS/ext4 durable storage for SQLite WAL.

See the full guide at [`docs/on-prem/rhel-containers.md`](../../../docs/on-prem/rhel-containers.md).

## Quick start

```bash
# 1. Preview planned host changes (plan-only by default)
./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh

# 2. Apply as root after reviewing
sudo ./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh --apply

# 3. Verify posture after starting units
sudo ./deploy/on-prem/rhel-podman/verify-rhel.sh bower
```
