#!/usr/bin/env bash
# Plan-first installer for Bower rootless Podman Quadlets on Red Hat Enterprise Linux 9.
# Dry-run by default; pass --apply as root to create the service account, directories,
# SELinux file contexts, Quadlet unit files, and firewalld rules.
#
# Usage:
#   ./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh [--service-user bower] [--apply]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
svc_user="bower"
apply=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --service-user)
      [[ $# -ge 2 ]] || { echo "ERROR: --service-user requires a value." >&2; exit 2; }
      svc_user="$2"
      shift 2
      ;;
    --apply) apply=1; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ ! "$svc_user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "ERROR: --service-user must be a valid Linux account name (lowercase letters, digits, '_' or '-')." >&2
  exit 2
fi

echo "Checking Quadlet unit files for forbidden :latest tags..."
if grep -v '^[[:space:]]*#' "$here"/*.container | grep -E ':latest' >/dev/null 2>&1; then
  echo "FAIL: Replace :latest with pinned @sha256 digests in *.container before installing." >&2
  exit 1
fi

quadlet_dir="/home/${svc_user}/.config/containers/systemd"
cat <<PLAN
Planned RHEL 9 rootless Podman Quadlet installation:
  Service user:      ${svc_user} (loginctl enable-linger)
  Data directories:  /var/lib/bower/collector, /var/lib/bower/management (owned by ${svc_user}, SELinux container_file_t)
  Config directory:  /etc/bower (mode 0750, default-deny producer-scopes.json '[]')
  Quadlet directory: ${quadlet_dir}
  Units:             bower-net.network, bower-collector.container, bower-management-api.container, bower-management-web.container
  Firewalld ports:   4319/tcp (collector HTTPS intake; add 4443/tcp only for relay mode)
PLAN

if [[ "$apply" -eq 0 ]]; then
  echo ""
  echo "Dry-run complete. No host changes were made. Re-run as root with --apply to install."
  exit 0
fi

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: --apply must be run as root." >&2; exit 1; }

if ! id "$svc_user" >/dev/null 2>&1; then
  useradd --create-home --shell /sbin/nologin --comment "Bower rootless container service" "$svc_user"
fi

loginctl enable-linger "$svc_user"

install -d -m 0750 -o "$svc_user" -g "$svc_user" /var/lib/bower /var/lib/bower/collector /var/lib/bower/management
install -d -m 0750 -o root -g "$svc_user" /etc/bower /etc/bower/tls
install -d -m 0700 -o "$svc_user" -g "$svc_user" "$quadlet_dir"

if [[ ! -f /etc/bower/producer-scopes.json ]]; then
  printf '[]\n' > /etc/bower/producer-scopes.json
  chown "root:${svc_user}" /etc/bower/producer-scopes.json
  chmod 0640 /etc/bower/producer-scopes.json
fi

for env_example in bower-collector.env.example bower-management.env.example bower-web.env.example; do
  target="/etc/bower/${env_example%.example}"
  if [[ ! -f "$target" ]]; then
    install -m 0640 -o root -g "$svc_user" "$here/$env_example" "$target"
  fi
done

for unit in bower-net.network bower-collector.container bower-management-api.container bower-management-web.container; do
  install -m 0644 -o "$svc_user" -g "$svc_user" "$here/$unit" "$quadlet_dir/$unit"
done

if command -v semanage >/dev/null 2>&1 && command -v restorecon >/dev/null 2>&1; then
  semanage fcontext -a -t container_file_t '/var/lib/bower(/.*)?' 2>/dev/null || \
    semanage fcontext -m -t container_file_t '/var/lib/bower(/.*)?'
  restorecon -Rv /var/lib/bower
fi

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=4319/tcp
  firewall-cmd --reload
fi

echo ""
echo "Installed Quadlet units for '${svc_user}'."
echo "Next steps:"
echo "  1. Create Podman secret as '${svc_user}': printf '<token>' | sudo -u ${svc_user} podman secret create bower_ingest_token -"
echo "  2. Update pinned @sha256 images in ${quadlet_dir}/*.container and edit /etc/bower/*.env"
echo "  3. Start units: sudo -u ${svc_user} XDG_RUNTIME_DIR=/run/user/\$(id -u ${svc_user}) systemctl --user daemon-reload"
echo "     sudo -u ${svc_user} XDG_RUNTIME_DIR=/run/user/\$(id -u ${svc_user}) systemctl --user start bower-collector bower-management-api bower-management-web"
