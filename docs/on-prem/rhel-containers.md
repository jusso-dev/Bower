# Bower on RHEL 9 Containers (Rootless Podman Quadlets & SELinux)

This guide covers deploying, hardening, verifying, and operating Bower on **Red Hat Enterprise Linux 9** (and RHEL 8.9+ / Rocky Linux 9 / AlmaLinux 9) using **rootless Podman**, **systemd Quadlets**, **SELinux Enforcing**, **Podman secrets**, and **`firewalld`**.

All manifests and scripts live under `deploy/on-prem/rhel-podman/`.

![Bower on RHEL 9 rootless Podman Quadlets architecture](diagrams/export/02-rhel-podman-quadlets.png)

---

## 1. Why Rootless Podman Quadlets on RHEL?

- **Zero root container daemon:** Unlike traditional Docker Engine, rootless Podman runs every Bower container inside an unprivileged user namespace owned by a dedicated `bower` system user.
- **Native `systemd` lifecycle:** Quadlet files (`*.container`, `*.network`) in `~/.config/containers/systemd/` automatically generate native systemd units on `daemon-reload` with `Restart=always`, cgroup v2 `MemoryMax`/`CPUQuota`, and journald logging.
- **SELinux MCS confinement:** Mounting data volumes with `:Z` (private MCS label `container_file_t`) ensures `bower-collector`, `bower-management-api`, and `bower-web` cannot read sibling container volumes or host files even if a process were compromised.
- **Podman secret store:** Ingest bearer tokens and ECDSA signing keys stay encrypted in Podman's secret store and mount into tmpfs at `/var/run/secrets/*` with mode `0440` — never stored in plaintext unit files or process arguments.

---

## 2. Host Prerequisites & Partitioning

### Operating System & Packages

```bash
# Confirm RHEL 9, SELinux Enforcing, and install required packages
cat /etc/redhat-release
getenforce   # Must return: Enforcing

sudo dnf install -y podman skopeo container-selinux policycoreutils-python-utils firewalld sqlite
podman --version   # Podman 4.6+ required for Quadlet .network & Secret= support
```

### Dedicated Durable Storage Logical Volume

Never place SQLite WAL queues on `/tmp`, root `/` without quota headroom, or SMB/CIFS network mounts. Allocate a dedicated XFS or ext4 Logical Volume mounted at `/var/lib/bower` (minimum **30 GiB** for a combined collector + management host: `20 GiB` collector headroom for a `5 GiB` queue cap + `10 GiB` management DB & backups):

```bash
# Example LVM creation (adjust VG/disk to match your RHEL build standard)
sudo lvcreate -L 30G -n lv_bower rhel
sudo mkfs.xfs /dev/rhel/lv_bower
sudo mkdir -p /var/lib/bower
echo '/dev/rhel/lv_bower /var/lib/bower xfs defaults,nodev,nosuid 0 0' | sudo tee -a /etc/fstab
sudo mount -a
```

---

## 3. Mirroring & Pinning Images to Your Internal Registry

Production RHEL hosts should pull only immutable `@sha256` digests from your internal Red Hat Quay, Harbor, or Satellite registry. Use `skopeo` to mirror images cleanly (including across air-gapped transfer media):

```bash
# Connected mirror from Azure Container Registry / upstream to internal Quay/Harbor
for img in bower-collector bower-management bower-web; do
  skopeo copy --all \
    "docker://crbowerprod.azurecr.io/${img}:1.0.1-abc1234" \
    "docker://registry.internal.example/bower/${img}:1.0.1-abc1234"
  # Record the immutable linux/amd64 digest
  skopeo inspect --override-arch amd64 --override-os linux \
    "docker://registry.internal.example/bower/${img}:1.0.1-abc1234" \
    --format '{{.Name}}@{{.Digest}}'
done

# Air-gapped transfer via OCI archive
skopeo copy "docker://crbowerprod.azurecr.io/bower-collector:1.0.1-abc1234" \
  "oci-archive:bower-collector-1.0.1.tar"
# On the disconnected RHEL / registry bastion:
skopeo copy "oci-archive:bower-collector-1.0.1.tar" \
  "docker://registry.internal.example/bower/bower-collector:1.0.1-abc1234"
```

---

## 4. Plan-First Installation of Quadlet Units

### Step 4.1 — Preview Host Changes (Dry-Run)

```bash
./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh
```

The installer rejects any `:latest` tag in `*.container`, then prints the exact service user, directory paths, SELinux `fcontext`, Quadlet files, and `firewalld` ports it will configure.

### Step 4.2 — Apply Host Layout & SELinux Contexts

```bash
sudo ./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh --apply
```

This creates:
- Unprivileged user `bower` (`--shell /sbin/nologin`) with `loginctl enable-linger bower` so rootless containers start automatically at boot without an interactive login.
- `/var/lib/bower/collector` and `/var/lib/bower/management` labelled `container_file_t` via `semanage fcontext` + `restorecon -Rv`.
- `/etc/bower/` (`0750`, group `bower`) with default-deny `/etc/bower/producer-scopes.json` (`[]`) and environment templates (`bower-collector.env`, `bower-management.env`, `bower-web.env`).
- Quadlet units in `/home/bower/.config/containers/systemd/`:
  - `bower-net.network`
  - `bower-collector.container`
  - `bower-management-api.container`
  - `bower-management-web.container`
- `firewalld` rule permitting TCP `4319` (add `4443/tcp` only when running in DMZ relay mode).

### Step 4.3 — Provision Podman Secrets & Corporate PKI Certificates

```bash
# 1. Authenticate rootless user `bower` to your internal registry
sudo -u bower podman login registry.internal.example

# 2. Generate and store the collector ingest bearer token in Podman secrets (never echoed)
openssl rand -hex 32 | sudo -u bower podman secret create bower_ingest_token -

# 3. Place corporate PKI TLS cert/key for collector HTTPS 4319 (readable only by root:bower)
sudo install -m 0640 -o root -g bower /secure/path/collector.crt /etc/bower/tls/collector.crt
sudo install -m 0640 -o root -g bower /secure/path/collector.key /etc/bower/tls/collector.key
sudo restorecon -Rv /etc/bower/tls

# 4. Update pinned @sha256 digests in /home/bower/.config/containers/systemd/*.container
#    and edit /etc/bower/bower-collector.env, bower-management.env, bower-web.env
```

### Step 4.4 — Start Services Under `systemd --user`

```bash
BOWER_UID=$(id -u bower)
sudo -u bower XDG_RUNTIME_DIR="/run/user/${BOWER_UID}" systemctl --user daemon-reload
sudo -u bower XDG_RUNTIME_DIR="/run/user/${BOWER_UID}" systemctl --user start \
  bower-collector.service bower-management-api.service bower-management-web.service
```

---

## 5. Corporate PKI TLS Proxy for the Management Console

`bower-management-web.container` intentionally binds only to `127.0.0.1:8080`. Front it with host RHEL `nginx` (or HAProxy / F5) terminating TLS 1.2+ with your corporate PKI certificate and forwarding `X-Forwarded-For` and `X-Forwarded-Proto`:

```nginx
server {
    listen 443 ssl http2;
    server_name bower.internal.example.gov.au;

    ssl_certificate     /etc/pki/tls/certs/bower-console.crt;
    ssl_certificate_key /etc/pki/tls/private/bower-console.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         PROFILE=SYSTEM;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

Ensure SELinux permits nginx to connect to loopback `8080` (`sudo setsebool -P httpd_can_network_connect 1`) and open `443/tcp` in `firewalld` restricted to your operator subnet via a rich rule.

---

## 6. Post-Deployment Verification

Run the automated RHEL verification script:

```bash
sudo ./deploy/on-prem/rhel-podman/verify-rhel.sh bower
```

It confirms:
- SELinux is `Enforcing`.
- Rootless user `bower` exists and owns the running systemd units.
- `bower-collector.service`, `bower-management-api.service`, and `bower-management-web.service` are `active`.
- `http://127.0.0.1:8080/healthz` and `https://127.0.0.1:4319/health/live` respond HTTP `200`.
- Durable SQLite databases (`queue.db` and `management.db`) exist on local disk under `/var/lib/bower`.

---

## 7. Upgrades, Backups & Troubleshooting

### Safe Pinned-Digest Upgrade

1. Run an online SQLite backup (`sqlite3 /var/lib/bower/management/management.db ".backup '/var/backups/bower/management-$(date -u +%Y%m%d).db'"`).
2. Pull the new `@sha256` images as `bower` (`sudo -u bower podman pull registry.internal.example/bower/bower-collector@sha256:...`).
3. Update `Image=` in `/home/bower/.config/containers/systemd/*.container`.
4. Reload and restart (`systemctl --user daemon-reload && systemctl --user restart bower-collector bower-management-api bower-management-web`).

### Troubleshooting RHEL / SELinux Issues

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Permission denied` opening `/var/lib/bower/queue.db` | Missing `:Z` volume label or host directory UID ownership mismatch inside rootless user namespace | Run `sudo -u bower podman unshare chown -R 1654:1654 /var/lib/bower/collector /var/lib/bower/management` and verify `:Z` is present on `Volume=` |
| `systemctl --user` fails with `Failed to connect to bus` | `XDG_RUNTIME_DIR` not set or `loginctl enable-linger bower` not active | Run `sudo loginctl enable-linger bower` and pass `XDG_RUNTIME_DIR=/run/user/$(id -u bower)` |
| Container stops after operator SSH logout | Lingering disabled for user `bower` | Run `sudo loginctl enable-linger bower` and verify `loginctl show-user bower -p Linger` returns `Linger=yes` |
| SELinux AVC denials in `audit.log` | Bind-mounted file under `/etc/bower` lacks `container_file_t` | Run `sudo ausearch -m avc -ts recent` and apply `:ro,Z` or `semanage fcontext -a -t container_file_t` + `restorecon` |
| Outbound Sentinel delivery blocked by corporate proxy | Missing proxy env vars or corporate TLS inspection breaking pinning | Set `HTTPS_PROXY` and `NO_PROXY=127.0.0.1,localhost,bower-management-api` in `bower-collector.env` (note: proxy never applies to mTLS relay hops) |
