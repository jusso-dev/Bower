# Bower on Azure — Architecture Diagrams

This directory contains the deterministic generator, editable multi-page draw.io workbook, and exported SVG / 2x PNG architecture figures for Bower on Microsoft Azure.

## Figures

| Page | Exported Files | Description |
| --- | --- | --- |
| 1 | `export/01-logical-architecture.{svg,png}` | Logical architecture across operators, Entra ID, Application Gateway WAF v2, internal Container Apps, optional Azure Functions + Service Bus, Private Endpoints, and Microsoft Sentinel |
| 2 | `export/02-network-data-flows.{svg,png}` | VNet (`10.64.0.0/16`) subnet segmentation, default-deny NSGs, Private DNS Zones, Private Endpoints, and 10 numbered data flows |
| 3 | `export/03-identity-access.{svg,png}` | Entra ID OIDC/JWT RBAC, key-bound collector enrolment, and the four separated User-Assigned Managed Identities |
| 4 | `export/04-protected-network.{svg,png}` | High-assurance Australian Government PROTECTED (ISM / IRAP) hub-and-spoke target state |
| 5 | `export/05-deployment-pipeline.{svg,png}` | Native AOT ACR BuildKit pipeline, `@sha256` digest pinning, ECDSA signed packs, plan-first Bicep rollout, and Sentinel proof |
| 6 | `export/06-security-controls.{svg,png}` | Six-layer defence in depth and `Collect -> Select -> Arrange -> Deliver -> Prove` invariants |
| 7 | `export/07-threat-model.{svg,png}` | STRIDE threat model, trust boundaries (`TB-1`–`TB-8`), and threat register vectors (`T1`–`T12`) |

## Icon & Colour Standards

- **Icons:** Official Microsoft Azure 2 SVG icons (`img/lib/azure2/...`) bundled with draw.io, paired with exact Microsoft service names.
- **Brand palette:** Deep operational navy (`#0f172a`), slate (`#475569`), action blue (`#1d4ed8`), and warm Kelpie amber (`#b45309`).

## Regenerate

```bash
# Regenerate bower-azure.drawio and export all 7 pages as SVG and 2x PNG
./docs/azure/diagrams/export.sh
```

Open `bower-azure.drawio` directly in [diagrams.net](https://app.diagrams.net/) or draw.io desktop to customise layouts for customer design packs.
