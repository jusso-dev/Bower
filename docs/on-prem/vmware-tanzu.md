# Bower on VMware Tanzu (vSphere with Tanzu / TKG)

This guide covers deploying, hardening, verifying, and operating the full Bower stack (`bower-collector`, `bower-management-api`, and `bower-web`) on **VMware Tanzu Kubernetes Grid (TKG)** or **vSphere 8 with Tanzu** using the production Kustomize base and `tanzu-prod` overlay under `deploy/on-prem/vmware-tanzu/`.

![Bower on VMware Tanzu TKG enterprise Kubernetes architecture](diagrams/export/03-vmware-tanzu-tkg.png)

---

## 1. Platform Architecture & Tanzu Integration

| Tanzu Capability | Bower Configuration (`deploy/on-prem/vmware-tanzu/`) | Security & Durability Guarantee |
| --- | --- | --- |
| **Pod Security Admission** | `base/namespace.yaml` enforces `pod-security.kubernetes.io/enforce: restricted` | Non-root UIDs (`1654` / `101`), `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false` |
| **vSphere CSI + vSAN** | `overlays/tanzu-prod/vsan-storage-patch.yaml` (`vsan-default-storage-policy`) | Block-backed `ReadWriteOnce` PVCs (`20 GiB` collector, `10 GiB` management) with `strategy: Recreate` and `replicas: 1` for single-writer SQLite WAL safety |
| **Contour Envoy Ingress** | `overlays/tanzu-prod/contour-httpproxy.yaml` (`projectcontour.io/v1` `HTTPProxy`) | Terminates corporate PKI TLS 1.2+, injects HSTS / `nosniff` / `X-Frame-Options: DENY`, routes to HA `bower-web` (`2` replicas) |
| **cert-manager** | `overlays/tanzu-prod/cert-manager-certificates.yaml` | Automated ECDSA P-256 certificate issuance and renewal from corporate CA `ClusterIssuer` (`corp-pki-issuer`) for console and collector TLS |
| **NSX-T / Antrea NetworkPolicy** | `base/network-policies.yaml` | `default-deny-all` baseline plus explicit allow policies: only `bower.io/producer: "true"` pods reach collector `4319`, only `tanzu-system-ingress` Contour pods reach `bower-web` `8080`, only `bower-web` and `bower-collector` reach `bower-management-api` `4320` |
| **VMware Harbor Registry** | `overlays/tanzu-prod/harbor-pull-patch.yaml` | Private pull via `harbor-bower-pull`, immutable `@sha256` digest pinning enforced by `deploy-tanzu.sh`, Trivy vulnerability scanning & Cosign/Notary verification |

---

## 2. Prerequisites

Confirm the target TKG workload cluster has the following Tanzu standard packages installed and healthy:

```bash
kubectl --context "$TKG_CONTEXT" get storageclass vsan-default-storage-policy
kubectl --context "$TKG_CONTEXT" get crd httpproxies.projectcontour.io certificates.cert-manager.io
kubectl --context "$TKG_CONTEXT" -n tanzu-system-ingress get pods
kubectl --context "$TKG_CONTEXT" -n cert-manager get pods
```

You also need:
- A VMware Harbor project (`harbor.internal.example/bower`) with vulnerability scanning enabled and a robot pull account (`harbor-bower-pull`).
- A corporate CA `ClusterIssuer` named `corp-pki-issuer` in `cert-manager` (or adjust `issuerRef` in `cert-manager-certificates.yaml`).
- Outbound HTTPS `443` access through your NSX-T Tier-0 gateway or corporate egress proxy to `*.ingest.monitor.azure.com` (or ExpressRoute AMPLS) and `login.microsoftonline.com`.

---

## 3. Mirroring Images to VMware Harbor & Pinning Digests

Push reviewed `linux/amd64` Bower images into Harbor and resolve their immutable `@sha256` digests:

```bash
for img in bower-collector bower-management bower-web; do
  skopeo copy \
    "docker://crbowerprod.azurecr.io/${img}:1.0.1-abc1234" \
    "docker://harbor.internal.example/bower/${img}:1.0.1-abc1234"
  skopeo inspect --override-arch amd64 --override-os linux \
    "docker://harbor.internal.example/bower/${img}:1.0.1-abc1234" \
    --format '{{.Name}}@{{.Digest}}'
done
```

Update the three `image:` fields in `deploy/on-prem/vmware-tanzu/base/` (or add a Kustomize `images:` digest transformer in your site overlay) with the exact `@sha256:...` digests. Never deploy `:latest` — `deploy-tanzu.sh` aborts if any rendered manifest references `:latest`.

---

## 4. Provisioning Secrets & Configuration Out-of-Band

Never store secrets inside Git or `base/secrets.example.yaml`. Provision `bower-ingest-secret` and `harbor-bower-pull` in namespace `bower-system` via **External Secrets Operator**, **HashiCorp Vault CSI**, or **Sealed Secrets**:

```bash
# 1. Create namespace first (enforces Pod Security restricted)
kubectl --context "$TKG_CONTEXT" apply -f deploy/on-prem/vmware-tanzu/base/namespace.yaml

# 2. Provision Harbor robot pull secret
kubectl --context "$TKG_CONTEXT" -n bower-system create secret docker-registry harbor-bower-pull \
  --docker-server=harbor.internal.example \
  --docker-username='robot$bower-pull' \
  --docker-password="$HARBOR_ROBOT_TOKEN"

# 3. Provision collector ingest bearer token (generated directly; never echoed)
kubectl --context "$TKG_CONTEXT" -n bower-system create secret generic bower-ingest-secret \
  --from-literal="ingest-token=$(openssl rand -hex 32)"
```

Edit `base/configmaps.yaml` (or create a site overlay) with:
- Your `BOWER_DCE_ENDPOINT` and `BOWER_DCR_ID` (from `deploy/bicep/main.bicep` or `deploy/azure/main.bicep`).
- Your Microsoft Entra ID settings (`Bower__Entra__TenantId`, `Bower__Entra__Audience`, `Bower__Console__ClientId`, `Bower__Console__ApiScope`, `Bower__Console__RedirectUri`).
- Exact reviewed producer identity tuples in `bower-producer-scopes` (`scopes.json` defaults to `[]` — deny all).
- `BOWER_MANAGEMENT_TRUSTED_PROXIES` matching your Tanzu Pod/Service CIDR and Contour Envoy subnet.

---

## 5. Plan-First Deployment & Verification

### Step 5.1 — Offline Kustomize Render & Digest Gate

```bash
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh
```

### Step 5.2 — Live Cluster Diff & Apply

```bash
# Preview exact Kubernetes resource diff (plan-only default)
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh --context "$TKG_CONTEXT"

# Apply after review
./deploy/on-prem/vmware-tanzu/deploy-tanzu.sh --context "$TKG_CONTEXT" --apply
```

### Step 5.3 — Automated Tanzu Verification

```bash
./deploy/on-prem/vmware-tanzu/verify-tanzu.sh --context "$TKG_CONTEXT"
```

The verifier confirms:
1. Namespace `bower-system` enforces `pod-security.kubernetes.io/enforce: restricted`.
2. Both vSAN PVCs (`bower-collector-data`, `bower-management-data`) are `Bound`.
3. `bower-collector`, `bower-management-api`, and `bower-web` report ready replicas.
4. All four default-deny and allow `NetworkPolicy` objects are active.
5. Contour `HTTPProxy` `bower-console` reports `currentStatus: valid`.

---

## 6. Connecting Workload Producers Inside Tanzu

Because `allow-bower-collector` denies all ingress by default, label only authorised producer pods in their application namespaces:

```yaml
metadata:
  labels:
    bower.io/producer: "true"
```

Configure those applications to send semantic security events to `https://bower-collector.bower-system.svc.cluster.local:4319/v1/events` with their reviewed producer scope and trust the corporate CA bundle that signed `bower-collector-tls`.

---

## 7. GitOps, Velero Backups & Upgrades

### Tanzu Mission Control / Flux / Argo CD

Point Flux or Argo CD at `deploy/on-prem/vmware-tanzu/overlays/tanzu-prod` (or your environment overlay). Keep `prune: false` on PVCs so accidental Git reverts never delete durable SQLite WAL volumes.

### Velero PVC Backups (vSphere CSI Snapshots)

Schedule nightly Velero backups of namespace `bower-system` with CSI snapshots (`--snapshot-volumes=true`). For application-consistent SQLite backups, add a Velero pre-backup annotation or run a CronJob that executes `sqlite3 /var/lib/bower-management/management.db ".backup ..."` before snapshotting.

### Safe Upgrades

1. Pin the new Harbor `@sha256` digests in your Kustomize overlay.
2. Run `deploy-tanzu.sh --context "$TKG_CONTEXT"` to preview the diff, then `--apply`.
3. `bower-web` performs a zero-downtime rolling update across its 2 replicas. `bower-collector` and `bower-management-api` execute `strategy: Recreate` (brief ~5-second restart) to guarantee single-writer WAL safety on the vSAN RWO PVC.

---

## 8. Troubleshooting Tanzu Deployments

| Symptom | Cause | Fix |
| --- | --- | --- |
| PVC stays `Pending` | StorageClass `vsan-default-storage-policy` has a different name in your vSphere cluster | Check `kubectl get sc` and update `vsan-storage-patch.yaml` |
| Pod blocked by PodSecurity admission | Custom patch added a privileged flag or root UID | Ensure `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, and `seccompProfile: RuntimeDefault` |
| `HTTPProxy` status is `invalid` | Missing `bower-console-tls` secret or invalid `corp-pki-issuer` | Check `kubectl -n bower-system describe certificate bower-console-tls` and `kubectl -n bower-system describe httpproxy bower-console` |
| Producer pod times out reaching `bower-collector:4319` | Producer pod lacks `bower.io/producer: "true"` label | Label the producer pod and verify Antrea/NSX-T NetworkPolicy enforcement |
| Collector pod hits `Multi-Attach error` during rollout | Deployment strategy changed from `Recreate` to `RollingUpdate` | Restore `strategy: { type: Recreate }` and `replicas: 1` for RWO SQLite PVCs |
