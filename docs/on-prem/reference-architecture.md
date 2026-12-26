# Bower On-Premises & Hybrid Reference Architecture

Bower is designed to sit inside on-premises data centres, segmented DMZs, and sovereign networks while delivering verified, redacted security signal into **Microsoft Sentinel** (and optional secondary Amazon S3 or Splunk HEC sinks). Because redaction and deterministic policy selection run at the on-premises edge **before** local SQLite WAL persistence, sensitive Australian identifiers (TFN, Medicare, ABN), financial data, and secrets never leave the customer network.

All architecture figures below are generated deterministically from `docs/on-prem/diagrams/build_drawio.py` into an editable multi-page draw.io workbook (`docs/on-prem/diagrams/bower-on-prem.drawio`).

---

## 1. On-Premises & Hybrid Relay Architecture

![Bower on-premises and hybrid relay architecture](diagrams/export/01-on-prem-hybrid-architecture.png)

### Architectural Zones

| Zone | Deployed Bower Components | Network Posture |
| --- | --- | --- |
| **Restricted / Segmented Zone** | Edge `bower-collector` instances (RHEL Podman Quadlets, VMware Tanzu pods, RPM/DEB/MSI services) | **Zero direct route to Azure or the public internet.** Outbound TCP `4443` (pinned mTLS) to DMZ Relay only; zero inbound connections required into edge collectors. |
| **On-Premises DMZ & Operations Plane** | DMZ Relay `bower-collector`, `bower-management-api`, `bower-web` (behind corporate TLS proxy), Harbor/Quay private registry, corporate egress proxy | Accepts downstream mTLS batches (`POST /v1/relay/batches`) only from pinned SHA-256 client certificates; forwards redacted batches outbound over HTTPS `443` or ExpressRoute Private Peering. |
| **Microsoft Azure Destination** | Data Collection Endpoint (`bower-dce`), Direct Data Collection Rule (`bower-dcr`), `BowerSecurity_CL` in Microsoft Sentinel, Entra ID | Receives `Custom-BowerSecurity` batches over TLS 1.2+ (or `PrivateOnly` AMPLS over ExpressRoute). Zero inbound connections initiated from Azure to on-premises. |

### Single-Hop Relay & End-to-End Encrypted Management Tunnel

1. **Redaction happens once at the edge:** Downstream collectors run `Bower.PolicyEngine` and `Bower.Redaction` before persisting to their local WAL. The DMZ relay validates envelope structure and stores each batch byte-for-byte without re-parsing raw source logs.
2. **At-least-once hand-off:** A downstream collector never deletes queued events until the relay commits them to its own SQLite WAL (`synchronous=FULL`) and answers `accepted` or `duplicate`.
3. **End-to-end encrypted management tunnel:** With `BOWER_RELAY_MANAGEMENT_TUNNEL=true` on the relay and `BOWER_MANAGEMENT_VIA_RELAY=true` on downstreams, enrolment, heartbeats, and signed commands tunnel inside TLS directly to `BOWER_MANAGEMENT_ENDPOINT`. The relay inspects only ciphertext and enforces a single-hop rule (relays never chain to another relay).

---

## 2. Supported On-Premises Hosting Platforms

### 2.1 Red Hat Enterprise Linux 9 Containers (Rootless Podman Quadlets)

![Bower on RHEL 9 rootless Podman Quadlets architecture](diagrams/export/02-rhel-podman-quadlets.png)

Ideal for regulated RHEL environments that prohibit root Docker daemons. Rootless Podman runs under a dedicated unprivileged `bower` account with `systemd --user` Quadlets, SELinux `Enforcing` MCS isolation (`:Z`), Podman secrets, `firewalld`, and dedicated XFS/ext4 Logical Volumes. See the complete guide in [RHEL 9 Containers](rhel-containers.md).

### 2.2 VMware Tanzu (vSphere with Tanzu / TKG)

![Bower on VMware Tanzu TKG enterprise Kubernetes architecture](diagrams/export/03-vmware-tanzu-tkg.png)

Ideal for enterprise vSphere 8+ data centres standardised on Tanzu Kubernetes Grid. Combines Pod Security Admission `restricted`, single-writer `ReadWriteOnce` vSAN PVCs (`strategy: Recreate`), VMware Harbor private registry with `@sha256` pinning, Contour `HTTPProxy` TLS termination, `cert-manager` corporate PKI certificates, and default-deny NSX-T/Antrea NetworkPolicies. See the complete guide in [VMware Tanzu (TKG)](vmware-tanzu.md).

### 2.3 Hardened Docker Compose & Native Host Packages

For smaller Linux VMs (`deploy/on-prem/docker-compose/compose.full-stack.yaml`) or bare-metal/Windows fleets (`deploy/installers/`, `deploy/ansible/`, `deploy/systemd/`), Bower provides identical Native AOT binaries with read-only rootfs, dropped capabilities, and local disk SQLite WAL queues.

---

## 3. Outbound Azure Authentication Patterns from On-Premises

Choose the lowest-friction, lowest-secret authentication path supported by your on-premises platform:

| Pattern | Setting | Best For | Secret Posture |
| --- | --- | --- | --- |
| **Azure Arc-Enabled Server (`managed-identity`)** | `BOWER_AZURE_CREDENTIAL=managed-identity` | On-premises RHEL/Linux/Windows VMs onboarded to Azure Arc | **Zero static secrets:** uses Arc Managed Identity scoped to `Monitoring Metrics Publisher` on the single DCR |
| **Azure Arc-Enabled Kubernetes Workload Identity** | `BOWER_AZURE_CREDENTIAL=workload-identity` | VMware Tanzu (TKG) clusters federated with Entra OIDC issuer | **Zero static secrets:** short-lived projected ServiceAccount JWT exchanged for DCR token |
| **Certificate-Backed Entra Service Principal** | `BOWER_AZURE_CREDENTIAL=environment` (`AZURE_CLIENT_CERTIFICATE_PATH`) | Pure on-premises hosts without Azure Arc | Corporate PKI X.509 certificate mounted read-only (`0400`) via Podman secret or Vault CSI; **never use client passwords** |
| **Local AMA Syslog Handoff (Linux Arc)** | `BOWER_OUTPUT=ama-syslog` | Azure Arc Linux hosts already running Azure Monitor Agent | Hands off to local `/dev/log` (review [AMA syslog trade-offs](../deployment/ama-syslog-output.md)) |

---

## 4. Storage, Single-Writer Durability & Sizing Formula

Both `Bower.Collector` (`queue.db`) and `Bower.Management.Api` (`management.db`) use SQLite in WAL mode with `synchronous=FULL`. Follow three strict rules on-premises:

1. **Block-backed POSIX filesystem only:** Always store `/var/lib/bower` and `/var/lib/bower-management` on local XFS/ext4 or block-backed CSI storage (vSAN, FC/iSCSI SAN, Ceph RBD). **Never place SQLite WAL files on SMB/CIFS or multi-writer NFSv3 mounts.**
2. **Single writer per database:** Never scale `bower-collector` or `bower-management-api` above `replicas: 1` against the same PVC/volume, and always use `strategy: Recreate` in Kubernetes/Tanzu so the old pod terminates before the new pod opens the WAL.
3. **Headroom formula (`docs/production-readiness/03-storage-pressure.md`):** Settling a full backlog can temporarily grow the database to `1.75 × (BOWER_QUEUE_MAX_BYTES + 4 MiB)`, plus free-space warning watermark (`max(1 GiB, 10%)`) and ext4/XFS metadata (~7%). Size every collector volume at least **2.5×** `BOWER_QUEUE_MAX_BYTES` (for example, `5 GiB` queue cap on a `16–20 GiB` PVC/LV).

### Indicative On-Premises Sizing Tiers

| Tier | Workload Profile | Collector / Relay Compute & Disk | Management API + Console | High Availability |
| --- | --- | --- | --- | --- |
| **Branch / SME** | Up to 50 producers, <500 events/sec | 1× `1 vCPU / 1 GiB RAM`, 20 GiB XFS/vSAN LV (`5 GiB` cap) | Single RHEL 9 host or Compose VM (`2 vCPU / 2 GiB RAM`) | Daily online SQLite `.backup` + off-host copy |
| **Enterprise Data Centre** | 50–500 producers, 500–5,000 events/sec | 2+ independent Collector/Relay instances (sharded by zone/source), each `2 vCPU / 2 GiB RAM`, 40 GiB vSAN PVC (`15 GiB` cap) | Tanzu TKG: `bower-web` 2 replicas + `bower-management-api` 1 replica on vSAN FTT=1 | Dual DMZ relays (active/active by downstream partition) + Velero PVC snapshots |
| **Segmented / Sovereign Enclave** | Restricted OT/PROTECTED zones + ExpressRoute AMPLS | Edge collectors per enclave (`BOWER_OUTPUT=relay`) -> dedicated DMZ relay pair (`4443` mTLS) | Dedicated management cluster in operations zone + air-gapped signed bundle import for offline enclaves | ExpressRoute redundant circuits + quarterly isolated restore drill |
