# Bower On-Premises Hosting

Complete reference architecture, hardened container and Kubernetes deployment manifests, editable architecture diagrams, and Day-2 operations guides for self-hosting Bower inside customer data centres, segmented DMZs, and sovereign on-premises environments.

Bower's Native AOT Linux containers (`bower-collector`, `bower-management`, `bower-web`) run with zero external database servers, zero root daemon requirements, read-only root filesystems, and durable local SQLite WAL queues — delivering to Microsoft Sentinel over direct HTTPS, corporate egress proxy, ExpressRoute + AMPLS Private Link, or through a single-hop pinned mTLS DMZ relay.

## Choose Your On-Premises Target

| Platform | Manifests / Packages | Best For | Durable Storage Pattern |
| --- | --- | --- | --- |
| **Red Hat Enterprise Linux 8/9 Containers (Rootless Podman Quadlets)** | `deploy/on-prem/rhel-podman/` | Regulated RHEL data centres requiring zero root Docker daemon, SELinux Enforcing (`:Z`), FIPS crypto policy, and native `systemd` management | Local XFS/ext4 Logical Volume (`/var/lib/bower`) with `container_file_t` label |
| **VMware Tanzu (vSphere with Tanzu / TKG)** | `deploy/on-prem/vmware-tanzu/` | Enterprise vSphere 8+ Kubernetes clusters running vSAN, NSX-T/Antrea NetworkPolicies, VMware Harbor, Contour `HTTPProxy`, and `cert-manager` | vSAN CSI `ReadWriteOnce` block PVCs (`vsan-default-storage-policy`) with `strategy: Recreate` |
| **Hardened Docker Compose (Linux VMs)** | `deploy/on-prem/docker-compose/` | Single-host or two-host Ubuntu LTS, Debian, Rocky Linux, or RHEL VMs wanting the full stack with read-only rootfs and dropped capabilities | Local disk-backed Docker named volumes |
| **Linux & Windows Native Packages + Ansible** | `deploy/installers/` · `deploy/ansible/` · `deploy/systemd/` | Bare-metal or VM fleets running `deb`, `rpm`, or Windows MSI services without containers | Local host filesystem (`/var/lib/bower` or `%ProgramData%\Bower`) |
| **Segmented / Air-Gapped Relay Topology** | [Relay networks](../deployment/relay.md) · [Air-gapped bundles](../deployment/air-gapped.md) | OT/ICS, restricted enclaves, or branch sites with zero direct route to Microsoft Azure | Downstream WAL -> DMZ Relay mTLS (`4443`) WAL -> Sentinel |

## Documentation Index

| Document | Purpose |
| --- | --- |
| [On-Premises & Hybrid Reference Architecture](reference-architecture.md) | End-to-end segmented zone, DMZ relay, management tunnel, SQLite WAL headroom sizing formula, outbound Azure Sentinel / ExpressRoute / AMPLS patterns, and sizing tiers |
| [RHEL 9 Containers (Rootless Podman Quadlets)](rhel-containers.md) | Step-by-step RHEL 8/9 host hardening, XFS/ext4 partitioning, SELinux `semanage fcontext` & `:Z` MCS labels, Podman secrets, systemd Quadlet units, `skopeo` registry mirroring, corporate PKI TLS, verification, upgrades, and troubleshooting |
| [VMware Tanzu (vSphere with Tanzu / TKG)](vmware-tanzu.md) | Enterprise VMware Tanzu Kustomize deployment: Supervisor/TKG prerequisites, Pod Security Admission `restricted`, vSAN StorageClass PVCs, Harbor private registry & `@sha256` pinning, Contour `HTTPProxy`, `cert-manager`, NSX-T NetworkPolicies, Velero backups, upgrades, and troubleshooting |
| [On-Premises Hardening, STRIDE & Day-2 Operations](operations-and-hardening.md) | On-premises STRIDE controls, mTLS relay certificate pin rotation, offline signed pack updates, SQLite WAL backup & restore drills, corporate proxy rules, and monitoring runbook |
| [On-Premises Architecture Diagrams](diagrams/README.md) | Editable 3-page `.drawio` source (`bower-on-prem.drawio`), deterministic Python generator (`build_drawio.py`), and exported SVG / 2x PNG figures |

## Quick Start

### RHEL 9 Rootless Podman Quadlets (Plan-First)

```bash
# Preview host changes (dry-run by default)
./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh

# Apply as root after review, then verify
sudo ./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh --apply
sudo ./deploy/on-prem/rhel-podman/verify-rhel.sh bower
```

### VMware Tanzu TKG (Plan-First)

```bash
# Render Kustomize overlay & enforce @sha256 digest pinning
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh

# Preview diff against your Tanzu workload cluster, then apply & verify
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh --context tkg-prod-admin@tkg-prod
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh --context tkg-prod-admin@tkg-prod --apply
./deploy/on-prem/vmware-tanzu/verify-tanzu.sh --context tkg-prod-admin@tkg-prod
```

See [Bower on Microsoft Azure](../azure/index.md) for the customer-owned Azure hosting stack.
