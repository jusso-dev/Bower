# Bower On-Premises & Hybrid — Architecture Diagrams

Editable multi-page draw.io workbook, deterministic Python generator, and exported SVG / 2x PNG diagrams for on-premises and hybrid Bower hosting.

## Figures

| Page | Exported Files | Description |
| --- | --- | --- |
| 1 | `export/01-on-prem-hybrid-architecture.{svg,png}` | Segmented zones, edge collectors, DMZ mTLS relay (`4443`) + management tunnel, on-prem console/API, ExpressRoute/AMPLS to Microsoft Sentinel, and optional S3/Splunk HEC extra sinks |
| 2 | `export/02-rhel-podman-quadlets.{svg,png}` | Red Hat Enterprise Linux 9 rootless Podman Quadlets, SELinux Enforcing (`:Z`), Podman secrets, local XFS/ext4 SQLite WAL, and `firewalld` |
| 3 | `export/03-vmware-tanzu-tkg.{svg,png}` | VMware Tanzu (vSphere 8 / TKG) workload cluster with vSAN RWO PVCs, Harbor private registry, Contour `HTTPProxy`, `cert-manager`, NSX-T NetworkPolicies, and Pod Security `restricted` |

## Regenerate

```bash
./docs/on-prem/diagrams/export.sh
```
