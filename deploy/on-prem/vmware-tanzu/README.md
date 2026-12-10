# Bower on VMware Tanzu (vSphere with Tanzu / TKG)

Production Kustomize base and `tanzu-prod` overlay for running the full Bower stack (Collector/Relay, Management API, and Management Web Console) on VMware Tanzu Kubernetes Grid (TKG) or vSphere with Tanzu backed by vSAN, NSX-T/Antrea NetworkPolicies, VMware Harbor, Contour `HTTPProxy`, and `cert-manager`.

See the full guide at [`docs/on-prem/vmware-tanzu.md`](../../../docs/on-prem/vmware-tanzu.md).

## Quick start (plan-first)

```bash
# 1. Offline Kustomize render & digest validation
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh

# 2. Preview diff against a Tanzu workload cluster
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh --context tkg-prod-admin@tkg-prod

# 3. Apply after review, then verify
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh --context tkg-prod-admin@tkg-prod --apply
./deploy/on-prem/vmware-tanzu/verify-tanzu.sh --context tkg-prod-admin@tkg-prod
```
