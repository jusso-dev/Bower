#!/usr/bin/env python3
"""Generates docs/azure/diagrams/bower-azure.drawio: the Bower on Microsoft Azure
reference architecture, network topology, identity, PROTECTED target state, build
pipeline, security controls, and STRIDE threat model diagrams (7 pages).

Python 3 standard library only. Output is deterministic (sequential ids, no
timestamps), so the .drawio file diffs cleanly and opens for editing in
diagrams.net or draw.io desktop. Export to SVG and PNG (2x) with export.sh.

Palette: Kelpie operational brand system (deep operational navy #0f172a,
slate #475569, action blue #1d4ed8, warm amber #b45309, cool slate #f8fafc).
Icons: official Microsoft Azure icons from draw.io's built-in Azure 2 library
(img/lib/azure2/...). Product names sit next to every icon per Microsoft terms.

Usage: python3 docs/azure/diagrams/build_drawio.py
"""
import os
from html import escape
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "bower-azure.drawio")

# Kelpie operational palette (deep navy / action blue / warm amber / slate)
INK, MUTED, BRAND, PAPER, RULE = "#0f172a", "#475569", "#b45309", "#f8fafc", "#cbd5e1"
SYNC, ASYNC, DATA, TELE, OK, SEC = "#1d4ed8", "#0369a1", "#0f766e", "#64748b", "#15803d", "#7c3aed"
DANGER = "#b91c1c"
FONT = "Helvetica"

# Zone fills (trust boundaries and Azure planes)
Z_ENTRA = ("#ffffff", "#94a3b8")
Z_AZ = ("#eef5fc", "#60a5fa")
Z_VNET = ("#f4f9ff", "#3b82f6")
Z_SUBNET = ("#ffffff", "#93c5fd")
Z_SEC = ("#f6f1fb", "#a78bfa")
Z_OPT = ("#ecf7f6", "#5eead4")
Z_NET = ("#f8fafc", "#94a3b8")
Z_WARN = ("#fef2f2", "#f87171")
Z_AMBER = ("#fffbeb", "#f59e0b")

AZ = "img/lib/azure2/"
ICON = {
    "users": AZ + "identity/Users.svg",
    "entra": AZ + "identity/Azure_Active_Directory.svg",
    "appreg": AZ + "identity/App_Registrations.svg",
    "mi": AZ + "identity/Managed_Identities.svg",
    "ca": AZ + "security/Conditional_Access.svg",
    "mfa": AZ + "security/Multifactor_Authentication.svg",
    "aca_env": AZ + "other/Container_App_Environments.svg",
    "worker": AZ + "other/Worker_Container_App.svg",
    "acr": AZ + "containers/Container_Registries.svg",
    "aks": AZ + "containers/Kubernetes_Services.svg",
    "func": AZ + "compute/Function_Apps.svg",
    "vm": AZ + "compute/Virtual_Machine.svg",
    "servicebus": AZ + "integration/Service_Bus.svg",
    "apim": AZ + "integration/API_Management_Services.svg",
    "fileshare": AZ + "storage/Azure_Fileshare.svg",
    "storage": AZ + "storage/Storage_Accounts.svg",
    "table": AZ + "general/Table.svg",
    "keyvault": AZ + "security/Key_Vaults.svg",
    "keys": AZ + "security/Keys.svg",
    "defender": AZ + "security/Azure_Defender.svg",
    "sentinel": AZ + "security/Azure_Sentinel.svg",
    "loganalytics": AZ + "analytics/Log_Analytics_Workspaces.svg",
    "monitor": AZ + "management_governance/Monitor.svg",
    "pipeline": AZ + "other/Azure_Monitor_Pipeline.svg",
    "arc": AZ + "management_governance/Azure_Arc.svg",
    "backup": AZ + "management_governance/Recovery_Services_Vaults.svg",
    "policy": AZ + "management_governance/Policy.svg",
    "vnet": AZ + "networking/Virtual_Networks.svg",
    "subnet": AZ + "networking/Subnet.svg",
    "pe": AZ + "networking/Private_Endpoint.svg",
    "dns": AZ + "networking/DNS_Zones.svg",
    "waf": AZ + "networking/Web_Application_Firewall_Policies_WAF.svg",
    "appgw": AZ + "networking/Application_Gateways.svg",
    "frontdoor": AZ + "networking/Front_Doors.svg",
    "firewall": AZ + "networking/Firewalls.svg",
    "bastion": AZ + "networking/Bastions.svg",
    "expressroute": AZ + "networking/ExpressRoute_Circuits.svg",
    "onprem": AZ + "networking/On_Premises_Data_Gateways.svg",
    "browser": AZ + "general/Browser.svg",
    "devops": AZ + "devops/Azure_DevOps.svg",
}


def icon_style(key):
    return f"image;aspect=fixed;html=1;image={ICON[key]};"


def esc(s):
    return escape(s, quote=False)


class Page:
    def __init__(self, pid, name, w, h):
        self.pid, self.name, self.w, self.h = pid, name, w, h
        self.cells, self.n = [], 0

    def _id(self):
        self.n += 1
        return f"{self.pid}-{self.n:03d}"

    def vertex(self, x, y, w, h, value, style, parent="1"):
        cid = self._id()
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(value)} style={quoteattr(style)} vertex="1" parent="{parent}">'
            f'<mxGeometry x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" as="geometry"/></mxCell>'
        )
        return cid

    def edge(self, src, tgt, value="", style="", points=(), pos=0.0, off=(0, 0), parent="1"):
        cid = self._id()
        pts = "".join(f'<mxPoint x="{x:g}" y="{y:g}"/>' for x, y in points)
        arr = f'<Array as="points">{pts}</Array>' if points else ""
        offset = f'<mxPoint x="{off[0]:g}" y="{off[1]:g}" as="offset"/>' if off != (0, 0) else ""
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(value)} style={quoteattr(style)} edge="1" parent="{parent}" '
            f'source="{src}" target="{tgt}"><mxGeometry x="{pos:g}" relative="1" as="geometry">{arr}{offset}'
            f"</mxGeometry></mxCell>"
        )
        return cid

    def xml(self):
        return (
            f'<diagram id="{self.pid}" name={quoteattr(self.name)}>'
            f'<mxGraphModel dx="0" dy="0" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
            f'fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}" background="#ffffff" '
            f'math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
            + "".join(self.cells)
            + "</root></mxGraphModel></diagram>"
        )

    def header(self, text, sub):
        # Kelpie brand accent strip at top of diagram
        self.vertex(20, 10, 620, 5, "", f"rounded=1;fillColor={INK};strokeColor=none;")
        self.vertex(640, 10, 560, 5, "", f"rounded=1;fillColor={SYNC};strokeColor=none;")
        self.vertex(1200, 10, self.w - 1220, 5, "", f"rounded=1;fillColor={BRAND};strokeColor=none;")
        self.vertex(
            20, 20, self.w - 40, 28, f"<b>{esc(text)}</b>",
            f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=20;fontColor={INK};",
        )
        self.vertex(
            20, 48, self.w - 40, 20, esc(sub),
            f"text;html=1;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=12.5;fontColor={MUTED};",
        )

    def zone(self, x, y, w, h, title, sub="", colours=Z_NET, dashed=False, title_colour=INK, fs=13.5, icon=None):
        fill, stroke = colours
        pad_left = 44 if icon else 12
        value = f"<b>{esc(title)}</b>" + (
            f'<br><font style="font-size:{fs - 2.2:g}px" color="{MUTED}">{esc(sub)}</font>' if sub else ""
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=14;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.5;align=left;verticalAlign=top;spacingLeft={pad_left};spacingTop=6;fontFamily={FONT};"
            f"fontSize={fs};fontColor={title_colour};" + ("dashed=1;dashPattern=8 4;" if dashed else "")
        )
        cid = self.vertex(x, y, w, h, value, style)
        if icon:
            self.vertex(x + 10, y + 8, 28, 28, "", icon_style(icon))
        return cid

    def card(
        self, x, y, w, h, icon, title, lines=(), fill="#ffffff", stroke="#cbd5e1",
        dashed=False, isz=34, fs=11.5, title_colour=INK
    ):
        value = f'<font color="{title_colour}"><b>{esc(title)}</b></font>' + "".join(
            f'<br><font color="{MUTED}" style="font-size:{fs - 1.5:g}px">{esc(line)}</font>' for line in lines
        )
        style = (
            f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.2;align=left;verticalAlign=middle;spacingLeft={(isz + 16) if icon else 10};spacingRight=8;"
            f"fontFamily={FONT};fontSize={fs};fontColor={INK};" + ("dashed=1;dashPattern=6 4;" if dashed else "")
        )
        cid = self.vertex(x, y, w, h, value, style)
        if icon:
            self.vertex(x + 10, y + (h - isz) / 2, isz, isz, "", icon_style(icon))
        return cid

    def box(self, x, y, w, h, value, fill="#ffffff", stroke="#cbd5e1", fs=11, dashed=False):
        return self.vertex(
            x, y, w, h, value,
            f"rounded=1;absoluteArcSize=1;arcSize=10;html=1;whiteSpace=wrap;fillColor={fill};"
            f"strokeColor={stroke};strokeWidth=1.2;align=left;verticalAlign=top;spacing=8;fontFamily={FONT};"
            f"fontSize={fs};fontColor={INK};" + ("dashed=1;dashPattern=6 4;" if dashed else ""),
        )

    def badge(self, x, y, label, colour=BRAND, d=22, fs=10):
        return self.vertex(
            x, y, d, d, f"<b>{esc(label)}</b>",
            f"ellipse;html=1;fillColor={colour};strokeColor=#ffffff;strokeWidth=1.5;fontColor=#ffffff;"
            f"fontFamily={FONT};fontSize={fs};align=center;verticalAlign=middle;",
        )

    def flow(
        self, src, tgt, label="", colour=SYNC, kind="solid", exit=None, entry=None,
        points=(), pos=0.0, off=(0, 0), width=1.8, fs=10, straight=False, both=False
    ):
        style = (
            f"html=1;rounded=1;strokeColor={colour};strokeWidth={width};endArrow=block;endFill=1;endSize=7;"
            f"fontFamily={FONT};fontSize={fs};fontColor={INK};labelBackgroundColor=#ffffff;align=center;"
            f"verticalAlign=middle;"
        )
        if both:
            style += "startArrow=block;startFill=1;startSize=7;"
        if not straight:
            style += "edgeStyle=orthogonalEdgeStyle;"
        if kind == "dashed":
            style += "dashed=1;dashPattern=8 5;"
        elif kind == "dotted":
            style += "dashed=1;dashPattern=2 4;"
        if exit:
            style += f"exitX={exit[0]:g};exitY={exit[1]:g};exitDx=0;exitDy=0;exitPerimeter=0;"
        if entry:
            style += f"entryX={entry[0]:g};entryY={entry[1]:g};entryDx=0;entryDy=0;entryPerimeter=0;"
        return self.edge(src, tgt, label, style, points=points, pos=pos, off=off)

    def legend_flows(self, y, h, items):
        self.box(20, y, self.w - 40, h, "<b>Numbered flows</b>", fill="#ffffff", stroke=RULE, fs=11.5)
        half = (len(items) + 1) // 2
        col_w = (self.w - 80) // 2
        row_step = max(26, int((h - 36) / max(half, 1)))
        for idx, (num, colour, text) in enumerate(items):
            col = 0 if idx < half else 1
            row = idx if idx < half else idx - half
            bx = 34 + col * (col_w + 16)
            by = y + 30 + row * row_step
            badge_y = by + max(0, (row_step - 22) // 2)
            self.badge(bx, badge_y, str(num), colour=colour, d=22, fs=10)
            self.vertex(
                bx + 30, by, col_w - 36, row_step, esc(text),
                f"text;html=1;whiteSpace=wrap;align=left;verticalAlign=middle;fontFamily={FONT};fontSize=11;fontColor={INK};",
            )


# ==============================================================================
# Page 1: Logical Architecture
# ==============================================================================
def page_logical():
    p = Page("logical", "1 Logical architecture", 1420, 920)
    p.header(
        "Bower on Microsoft Azure: logical architecture",
        "Customer-owned zero-trust Azure hosting (deploy/azure/main.bicep). Redaction runs before persistence; all signal stays in the customer subscription.",
    )

    # Left: Operators, Identity & Producers
    p.zone(20, 82, 268, 816, "Operators, Identity & Sources", "Entra ID, producers, on-prem relays", colours=Z_ENTRA)
    users = p.card(34, 140, 240, 72, "users", "Security Operators & Approvers", ("View, Operate, Approve, Administer", "Approved office/VPN CIDRs only"))
    entra = p.card(34, 226, 240, 74, "entra", "Microsoft Entra ID", ("JWT RS256 OIDC + Conditional Access", "Phishing-resistant MFA & App Roles"))
    apps = p.card(34, 314, 240, 74, "browser", "App Producers & Cloud Sources", ("Bower .NET SDK / HTTP /v1/events", "AWS SQS, GCP Pub/Sub, M365 pull"))
    onprem = p.card(34, 402, 240, 74, "onprem", "On-Prem Relays & Arc Servers", ("RHEL Podman / VMware Tanzu / VMs", "mTLS relay (4443) or local-msi"))
    devops = p.card(34, 490, 240, 72, "devops", "Platform Deployer / CI", ("preflight.sh -> what-if -> deploy.sh", "ACR BuildKit + pinned @sha256"))
    p.box(
        34, 578, 240, 304,
        "<b>Bower security invariants</b><br>"
        f'<font style="font-size:10.5px" color="{MUTED}">'
        "- Collect -> Select -> Arrange -> Deliver -> Prove<br>"
        "- Default-deny policy &amp; producer scopes<br>"
        "- Privacy &amp; secret redaction BEFORE persistence<br>"
        "- Signed packs verified by ECDSA trust keys<br>"
        "- Single-writer SQLite WAL durability<br>"
        "- Zero static Azure credentials (4 MIs)<br>"
        "- Sentinel delivery proven by KQL query<br>"
        "- Australian regions enforced by default"
        "</font>",
        fill=PAPER,
    )

    # Centre-Right: Customer Azure Subscription
    p.zone(312, 82, 1088, 816, "Customer Azure Subscription (australiaeast, Zone-Redundant)", "Single resource group: rg-bower-prod | VNet 10.64.0.0/16", colours=Z_AZ)

    # Edge WAF
    p.zone(330, 140, 218, 224, "Public Edge", "snet-appgw 10.64.0.0/24", colours=Z_SUBNET, icon="waf")
    appgw = p.card(342, 200, 194, 86, "appgw", "Application Gateway", ("WAF_v2 Prevention Mode", "DRS 2.1 + Bot Manager 1.0", "NSG CIDR allowlist"))
    p.box(342, 296, 194, 56, f'<b>TLS &amp; Identity</b><br><font style="font-size:10px" color="{MUTED}">AppGwSslPolicy20220101S<br>MI: id-bower-appgw -> KV PFX</font>')

    # Optional Serverless Durable Ingest Path
    p.zone(330, 382, 218, 266, "Optional Serverless Intake", "deploy/azure-function/", colours=Z_OPT, dashed=True, icon="func")
    apim = p.card(342, 440, 194, 62, "apim", "API Management", ("Optional partner mTLS edge", "Per-partner scopes"))
    func = p.card(342, 512, 194, 62, "func", "Azure Functions Collector", ("Flex Consumption | Entra", "Redact -> Service Bus"))
    sbus = p.card(342, 584, 194, 52, "servicebus", "Azure Service Bus", ("Duplicate detect + DLQ",))

    # Internal Container Apps Environment
    p.zone(568, 140, 424, 508, "Internal Container Apps Environment", "snet-aca 10.64.2.0/23 | internal: true (no public IP)", colours=Z_VNET, icon="aca_env")
    web = p.card(584, 202, 392, 74, "worker", "bower-web (Unprivileged Nginx SPA)", ("2-4 replicas HA | Port 8080 (/healthz)", "Runtime /config.js Entra config | Proxies /api/"))
    mgmt = p.card(584, 294, 392, 86, "worker", "bower-management-api (Native AOT)", ("Strictly 1..1 replica (SQLite WAL) | Port 4320", "MI: id-bower-mgmt | Entra JWT + Collector Enrolment", "Approval audit, packs, DLQ replay, evidence checks"))
    col = p.card(584, 398, 392, 90, "worker", "bower-collector (Native AOT Durable)", ("Strictly 1..1 replica (SQLite WAL) | Port 4319 / 4443", "MI: id-bower-collector | Redact -> Policy -> Queue", "Outputs: Azure Logs Ingestion API (Custom-BowerSecurity)"))
    p.box(
        584, 504, 392, 128,
        "<b>Why single-writer 1..1 + NFSv3?</b><br>"
        f'<font style="font-size:10.5px" color="{MUTED}">'
        "SQLite WAL with synchronous=FULL requires POSIX locks and a single writer. "
        "Azure Files Premium NFSv3 over Private Endpoint delivers zone-redundant "
        "POSIX durability without SMB or ephemeral App Service /home loss."
        "</font>",
        fill=Z_AMBER[0], stroke=Z_AMBER[1],
    )

    # Right Column: Private Data, Secrets, Registry & Sentinel
    p.zone(1012, 140, 368, 508, "Private Storage, Secrets & Registry", "snet-pe 10.64.4.0/24 | Private Endpoints + DNS", colours=Z_SEC, icon="pe")
    nfs = p.card(1028, 202, 336, 86, "fileshare", "Azure Files Premium (NFSv3)", ("Premium_ZRS | publicNetworkAccess: Disabled", "allowSharedKeyAccess: false | Private Endpoint", "Shares: bower-management-data, bower-collector-queue"))
    kv = p.card(1028, 304, 336, 86, "keyvault", "Azure Key Vault (RBAC-only)", ("90d soft delete + purge protection | Private Endpoint", "Signing keys, ingest token, AppGW TLS PFX", "Zero secret values in Bicep outputs"))
    acr = p.card(1028, 406, 336, 80, "acr", "Azure Container Registry (Private)", ("adminUserEnabled: false | Pinned @sha256 digests", "Pulled via MI: id-bower-acr-pull (AcrPull only)"))
    tbl = p.card(1028, 502, 336, 68, "table", "Azure Table Storage (Optional)", ("Functions durable ingest identity-conflict ledger", "Hashes only — zero raw event bodies"))
    bkp = p.card(1028, 582, 336, 54, "backup", "SQLite .backup & Soft Delete", ("14d share soft delete + scheduled backups",))

    # Bottom Band: Sentinel & Observability Plane
    p.zone(330, 668, 1050, 214, "Microsoft Sentinel & Azure Monitor Ingestion Plane", "deploy/bicep/main.bicep | Optional AMPLS Private Link Scope", colours=Z_OPT, icon="sentinel")
    dce = p.card(348, 730, 316, 80, "pipeline", "Data Collection Endpoint & Rule", ("bower-dce + bower-dcr (SentinelSchema.Default)", "Stream: Custom-BowerSecurity -> KQL transform", "Grant: Monitoring Metrics Publisher (DCR only)"))
    law = p.card(694, 730, 326, 80, "loganalytics", "Log Analytics Workspace", ("BowerSecurity_CL Analytics table (90d/365d)", "Platform diagnostics: ACA, WAF, Key Vault, ACR"))
    sent = p.card(1050, 730, 312, 80, "sentinel", "Microsoft Sentinel", ("Analytics rules, ASVS detections, workbooks", "KQL query-verified signed evidence bundles"))
    p.box(348, 822, 1014, 46, f'<b>Proof contract:</b> <font color="{MUTED}">A collector 202 or Logs Ingestion API HTTP 204 proves acceptance only — never Sentinel delivery. Operators and Management API verify queryability in <b>BowerSecurity_CL</b> via Log Analytics Reader before issuing signed evidence bundles.</font>', fill="#ffffff")

    # Flows
    p.flow(users, appgw, "HTTPS 443", SYNC, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(users, entra, "SSO / MFA", SEC, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(appgw, web, "Internal TLS", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(web, mgmt, "/api/* HTTP", SYNC, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(mgmt, nfs, "NFSv3 2049", DATA, exit=(1, 0.35), entry=(0, 0.45))
    p.flow(col, nfs, "NFSv3 2049", DATA, exit=(1, 0.25), entry=(0, 0.8), points=[(998, 420), (998, 270)])
    p.flow(mgmt, kv, "KV Refs (MI)", SEC, exit=(1, 0.7), entry=(0, 0.35))
    p.flow(col, kv, "Ingest Token", SEC, exit=(1, 0.55), entry=(0, 0.7))
    p.flow(devops, acr, "ACR BuildKit", BRAND, kind="dashed", exit=(1, 0.5), entry=(0, 0.5), points=[(296, 526), (296, 656), (1002, 656), (1002, 446)], pos=0.65)
    p.flow(apps, col, "HTTPS 4319", ASYNC, exit=(1, 0.4), entry=(0, 0.25), points=[(302, 344), (302, 366), (558, 366), (558, 420)], pos=0.1)
    p.flow(onprem, col, "mTLS 4443 / Enrol", ASYNC, exit=(1, 0.5), entry=(0, 0.7), points=[(302, 439), (302, 386), (552, 386), (552, 461)], pos=0.15)
    p.flow(apps, apim, "Partner TLS", ASYNC, kind="dashed", exit=(1, 0.8), entry=(0, 0.5), off=(0, -10))
    p.flow(apim, func, "Entra JWT", ASYNC, kind="dashed", exit=(0.5, 1), entry=(0.5, 0))
    p.flow(func, sbus, "Enqueue", ASYNC, kind="dashed", exit=(0.5, 1), entry=(0.5, 0))
    p.flow(col, dce, "Logs Ingestion (MI)", OK, exit=(0, 0.85), entry=(0.5, 0), points=[(558, 474), (558, 660), (506, 660)], pos=0.55)
    p.flow(sbus, dce, "Deliver (MI)", OK, kind="dashed", exit=(0.5, 1), entry=(0.25, 0), points=[(439, 656), (427, 656)], pos=-0.4)
    p.flow(dce, law, "Transform KQL", OK, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(law, sent, "Analytics", OK, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(mgmt, law, "KQL Proof (Reader)", TELE, kind="dashed", exit=(1, 0.92), entry=(0.5, 0), points=[(998, 373), (998, 660), (857, 660)], pos=0.45)
    return p


# ==============================================================================
# Page 2: Network Topology & Data Flows
# ==============================================================================
def page_network():
    p = Page("network", "2 Network and data flows", 1420, 960)
    p.header(
        "Bower on Azure: VNet segmentation, NSGs, Private Endpoints and data flows",
        "Default VNet 10.64.0.0/16 with default-deny NSGs, Private DNS Zones, zero public storage/vault exposure, and optional AMPLS.",
    )

    p.zone(20, 82, 236, 652, "External & Hybrid", "Unprivileged outside plane", colours=Z_ENTRA)
    u = p.card(34, 146, 208, 72, "users", "Operators & Browsers", ("Approved office/VPN CIDRs", "HTTPS TLS 1.2+ only"))
    pr = p.card(34, 240, 208, 72, "onprem", "On-Prem / App Producers", ("ExpressRoute / VPN / VNet", "mTLS 4443 or HTTPS 4319"))
    en = p.card(34, 334, 208, 72, "entra", "Microsoft Entra ID", ("login.microsoftonline.com", "JWKS & OIDC sign-in"))
    sn = p.card(34, 428, 208, 78, "sentinel", "Azure Monitor / Sentinel", ("*.ingest.monitor.azure.com", "Optional AMPLS PrivateOnly"))
    p.box(34, 526, 208, 192, "<b>DNS resolution</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "Private DNS Zones linked to vnet-bower-prod:<br>"
          "- privatelink.vaultcore.azure.net<br>"
          "- privatelink.file.core.windows.net<br>"
          "- &lt;cae&gt;.australiaeast.azurecontainerapps.io<br>"
          "- privatelink.monitor.azure.com (AMPLS)"
          "</font>", fill=PAPER)

    p.zone(282, 82, 1118, 652, "vnet-bower-prod (10.64.0.0/16 — australiaeast)", "Three segmented subnets with strict NSG enforcement", colours=Z_AZ, icon="vnet")

    # Subnet 1: AppGW
    p.zone(302, 144, 270, 568, "snet-appgw", "10.64.0.0/24 | nsg-bower-prod-appgw", colours=Z_SUBNET, icon="subnet")
    gw = p.card(316, 210, 242, 86, "appgw", "Application Gateway WAF_v2", ("Static Standard PIP (Zones 1-3)", "OWASP DRS 2.1 Prevention", "AppGwSslPolicy20220101S"))
    p.box(316, 316, 242, 176, "<b>nsg-bower-prod-appgw rules</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "100 Allow GatewayManager 65200-65535<br>"
          "110 Allow AzureLoadBalancer *<br>"
          "120 Allow TCP 443 from allowedIngressCidrs<br>"
          "4000 DenyAllOtherInbound (*)<br><br>"
          "Rejects 0.0.0.0/0 unless allowInternetIngress=true."
          "</font>", fill=PAPER)
    p.box(316, 510, 242, 182, "<b>Forwarded Headers</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "AppGW terminates TLS and sets X-Forwarded-For / X-Forwarded-Proto.<br><br>"
          "bower-management-api trusts ONLY snet-appgw and snet-aca via BOWER_MANAGEMENT_TRUSTED_PROXIES."
          "</font>", fill=Z_AMBER[0], stroke=Z_AMBER[1])

    # Subnet 2: ACA
    p.zone(596, 144, 366, 568, "snet-aca (Delegated)", "10.64.2.0/23 | Microsoft.App/environments", colours=Z_VNET, icon="aca_env")
    w = p.card(612, 210, 334, 74, "worker", "bower-web (Port 8080)", ("Internal ILB FQDN | allowInsecure: false", "2-4 replicas | /healthz"))
    m = p.card(612, 304, 334, 80, "worker", "bower-management-api (Port 4320)", ("Internal-only | Strictly 1..1 replica", "SQLite WAL on /var/lib/bower-management"))
    c = p.card(612, 404, 334, 84, "worker", "bower-collector (Port 4319 / 4443)", ("Internal HTTPS + optional mTLS relay", "Strictly 1..1 replica | SQLite WAL queue"))
    p.box(612, 508, 334, 184, "<b>Outbound egress from snet-aca</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "- TCP 2049 -> snet-pe (Azure Files NFSv3)<br>"
          "- TCP 443 -> snet-pe (Key Vault PE &amp; AMPLS PE)<br>"
          "- TCP 443 -> Entra ID (JWKS &amp; MI token exchange)<br>"
          "- TCP 443 -> ACR (AcrPull image layers)<br>"
          "- TCP 443 -> DCE Logs Ingestion (public or AMPLS)<br>"
          "- Optional UDR 0.0.0.0/0 -> Azure Firewall (PROTECTED)"
          "</font>", fill="#ffffff")

    # Subnet 3: Private Endpoints
    p.zone(986, 144, 394, 568, "snet-pe (Private Endpoints)", "10.64.4.0/24 | nsg-bower-prod-pe (Policies: Enabled)", colours=Z_SEC, icon="pe")
    pe_file = p.card(1002, 210, 362, 74, "fileshare", "pe-bower-prod-file (NFSv3 :2049)", ("Azure Files Premium_ZRS | publicNetworkAccess: Disabled", "Shares: bower-management-data, bower-collector-queue"))
    pe_kv = p.card(1002, 304, 362, 74, "keyvault", "pe-bower-prod-kv (HTTPS :443)", ("Key Vault RBAC-only | publicNetworkAccess: Disabled", "Secrets & AppGW TLS PFX certificate"))
    pe_ampls = p.card(1002, 398, 362, 74, "monitor", "bower-ampls-pe (HTTPS :443, Optional)", ("Azure Monitor Private Link Scope (PrivateOnly)", "Private Logs Ingestion API + Log Analytics"))
    p.box(1002, 494, 362, 198, "<b>nsg-bower-prod-pe rules</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "100 Allow TCP 443 from snet-aca (10.64.2.0/23) -> snet-pe<br>"
          "110 Allow TCP 2049 from snet-aca (10.64.2.0/23) -> snet-pe<br>"
          "4000 DenyAllOtherVnetInbound (VirtualNetwork -> *)<br><br>"
          "<b>Result:</b> No lateral VNet workload, jump host, or internet client can reach Key Vault, NFSv3 SQLite shares, or AMPLS."
          "</font>", fill="#ffffff")

    # Numbered flows
    p.flow(u, gw, "1", SYNC, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(gw, w, "2", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(w, m, "3", SYNC, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(pr, c, "4", ASYNC, exit=(1, 0.5), entry=(0, 0.5), points=[(270, 276), (270, 446)])
    p.flow(m, pe_file, "5", DATA, exit=(1, 0.25), entry=(0, 0.6))
    p.flow(c, pe_file, "6", DATA, exit=(1, 0.25), entry=(0, 0.85), points=[(972, 425), (972, 272)])
    p.flow(m, pe_kv, "7", SEC, exit=(1, 0.6), entry=(0, 0.5))
    p.flow(c, pe_ampls, "8", OK, exit=(1, 0.65), entry=(0, 0.5))
    p.flow(m, en, "9", TELE, kind="dashed", exit=(0, 0.75), entry=(1, 0.5), points=[(584, 364), (584, 370), (264, 370)])
    p.flow(c, sn, "10", OK, kind="dashed", exit=(0, 0.8), entry=(1, 0.5), points=[(580, 471), (580, 467)])

    p.legend_flows(752, 188, [
        (1, SYNC, "Operators reach Application Gateway WAF_v2 over HTTPS 443 (filtered by NSG CIDR allowlist & OWASP DRS 2.1)."),
        (2, SYNC, "AppGW forwards TLS traffic to internal bower-web FQDN resolved via Private DNS Zone to CAE static IP."),
        (3, SYNC, "bower-web proxies /api/* over internal ACA mesh to bower-management-api (port 4320)."),
        (4, ASYNC, "Internal VNet producers & on-prem relays deliver redacted/scoped events to bower-collector (4319 / mTLS 4443)."),
        (5, DATA, "bower-management-api persists fleet, approvals, audit log & policies over NFSv3 TCP 2049 to Premium_ZRS share."),
        (6, DATA, "bower-collector persists SQLite WAL durable queue (synchronous=FULL) over NFSv3 TCP 2049."),
        (7, SEC, "Management API, Collector & AppGW resolve Key Vault secrets/PFX strictly over Private Endpoint TCP 443."),
        (8, OK, "Collector uploads redacted Custom-BowerSecurity batches via AMPLS Private Endpoint (or HTTPS DCE when public)."),
        (9, TELE, "Management API fetches Entra ID OIDC JWKS over HTTPS 443 to validate RS256 operator JWTs."),
        (10, OK, "Direct Logs Ingestion API HTTPS 443 path when AMPLS is not enabled (default for SME / initial rollout)."),
    ])
    return p


# ==============================================================================
# Page 3: Identity, RBAC & Secret Separation
# ==============================================================================
def page_identity():
    p = Page("identity", "3 Identity and access", 1420, 920)
    p.header(
        "Bower on Azure: Entra ID RBAC, collector enrolment and Managed Identity separation",
        "Four dedicated User-Assigned Managed Identities with resource-scoped RBAC. Zero static Azure storage keys or client secrets.",
    )

    # Top: Interactive Users -> Entra ID -> App Roles
    p.zone(20, 82, 1380, 240, "Human & Collector Authentication Plane (Microsoft Entra ID + Key-Bound Enrolment)", "JWT RS256 validation in ManagementApplication.cs — no anonymous mutating endpoints", colours=Z_ENTRA, icon="entra")
    usr = p.card(38, 144, 248, 74, "users", "Operators & Approvers", ("Sign in via SPA PKCE flow", "Zero static passwords in Bower"))
    ca = p.card(318, 144, 256, 74, "ca", "Conditional Access + MFA", ("Phishing-resistant FIDO2 / WHfB", "Compliant device & AU location"))
    appreg = p.card(606, 144, 286, 74, "appreg", "Entra App Registrations", ("SPA client (public PKCE, /config.js)", "API audience + 5 Bower App Roles"))
    roles = p.box(
        924, 138, 456, 166,
        "<b>Bower Management RBAC Policies (Server-Enforced)</b><br>"
        f'<font style="font-size:10.5px" color="{MUTED}">'
        "<b>View:</b> Bower.Viewer | Operator | Approver | Admin (read fleet/audit)<br>"
        "<b>Operate:</b> Operator | Approver | Admin (draft scopes, DLQ replay)<br>"
        "<b>Approve:</b> Approver | Admin (approve collectors, scopes, configs)<br>"
        "<b>Administer:</b> Administrator only (reload, rotate-credential, trust keys)<br>"
        "<b>Collector / EnrolledCollector:</b> Collector role + key-bound ECDSA assertion"
        "</font>",
        fill=PAPER,
    )
    enrol = p.card(38, 232, 854, 72, "keys", "Collector Enrolment & Key-Bound Assertions (BOWER_MANAGEMENT_AUTH=enrolment)",
                   ("One-time enrolment token (rate-limited 10/min) -> collector generates ECDSA P-256 keypair locally -> lands in Pending -> Approver approves",
                    "Subsequent heartbeats & signed commands authenticate via key-bound JWT assertion (no long-lived Entra client secrets on edge hosts)"))

    # Bottom: Four Separated User-Assigned Managed Identities
    p.zone(20, 342, 1380, 556, "Azure Runtime Managed Identities (deploy/azure/main.bicep)", "Each identity is scoped strictly to the single resource and role its workload requires", colours=Z_AZ, icon="mi")

    # 4 columns of identity cards -> target resource cards
    cols = [
        (38, "id-bower-acr-pull", "Attached: web, mgmt-api, collector", "AcrPull", "7f951dda-...-43fe172d538d",
         "acr", "Private ACR (Single Registry)", ("Pull-only image layers (@sha256)", "Zero AcrPush / AcrDelete rights", "adminUserEnabled: false"), SYNC),
        (378, "id-bower-mgmt", "Attached: bower-management-api ONLY", "Key Vault Secrets User\n+ Log Analytics Reader", "4633458b-... / 73c42c96-...",
         "loganalytics", "Key Vault + Sentinel Workspace", ("Read signing keys & alert secrets", "Read-only KQL delivery proof queries", "Zero write access to DCR or Sentinel"), SEC),
        (718, "id-bower-collector", "Attached: bower-collector ONLY", "Monitoring Metrics Publisher\n+ Key Vault Secrets User", "3913510d-... / 4633458b-...",
         "pipeline", "Single DCR + Ingest Secret", ("Publish ONLY to bower-dcr", "Read ingest token via KV reference", "Zero subscription or Log Read rights"), OK),
        (1058, "id-bower-appgw", "Attached: agw-bower-prod ONLY", "Key Vault Secrets User", "4633458b-...-0445c86b69e6",
         "keyvault", "TLS PFX Secret (Single Vault)", ("Fetch HTTPS TLS cert PFX only", "Zero compute, storage, or DCR access", "Auto-renews when KV version updates"), BRAND),
    ]

    for x, mi_name, attached, role, guid_s, tgt_icon, tgt_title, tgt_lines, col_c in cols:
        mi_c = p.card(x, 408, 320, 88, "mi", mi_name, (attached, "User-Assigned Managed Identity"), stroke=col_c)
        role_b = p.box(x, 518, 320, 74, f'<b>Azure RBAC Role</b><br><font color="{col_c}"><b>{esc(role)}</b></font><br><font style="font-size:10px" color="{MUTED}">GUID: {esc(guid_s)}</font>', fill="#ffffff", stroke=col_c)
        tgt_c = p.card(x, 616, 320, 96, tgt_icon, tgt_title, tgt_lines)
        p.flow(mi_c, role_b, "", col_c, exit=(0.5, 1), entry=(0.5, 0))
        p.flow(role_b, tgt_c, "Scoped grant", col_c, exit=(0.5, 1), entry=(0.5, 0))

    p.box(
        38, 736, 1340, 144,
        "<b>Cryptographic Secret &amp; Key Separation (Never Shared Across Planes)</b><br>"
        f'<font style="font-size:11px" color="{MUTED}">'
        "1. <b>Collector Ingest Token:</b> Stored in Key Vault, resolved via MI reference; CollectorSettings refuses unresolved <code>@Microsoft.KeyVault(</code> literals fail-closed.<br>"
        "2. <b>Management Signing Keys (ECDSA P-256):</b> Separate keys for commands (<code>BOWER_MANAGEMENT_COMMAND_SIGNING_KEY_FILE</code>), privacy profiles, and source setups.<br>"
        "3. <b>Signed Pack Trust Keys:</b> Public ECDSA verification keys only — unsigned or untrusted packs fail closed at startup.<br>"
        "4. <b>Deployment-Time Operator Roles:</b> Contributor + RBAC Administrator (scoped to the 4 role GUIDs) at deploy time only; zero control-plane roles exist at runtime."
        "</font>",
        fill=Z_AMBER[0], stroke=Z_AMBER[1],
    )

    p.flow(usr, ca, "Sign-in", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(ca, appreg, "Token", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(appreg, roles, "roles[]", SEC, exit=(1, 0.5), entry=(0, 0.5))
    return p


# ==============================================================================
# Page 4: High-Assurance / PROTECTED Target State (ISM / IRAP)
# ==============================================================================
def page_protected():
    p = Page("protected", "4 PROTECTED target network", 1420, 920)
    p.header(
        "Bower on Azure: High-Assurance / Australian Government PROTECTED topology",
        "Hub-and-spoke landing zone adding Azure Front Door Premium WAF, Azure Firewall UDR egress allow-listing, Bastion JIT, ExpressRoute & AMPLS.",
    )

    # Left: On-Prem & Sovereign Users
    p.zone(20, 82, 240, 816, "Agency & On-Premises", "OFFICIAL: Sensitive / PROTECTED", colours=Z_ENTRA)
    ag_users = p.card(34, 148, 212, 74, "users", "Agency SOC & Approvers", ("Protected corporate network", "Phishing-resistant MFA"))
    onprem_dc = p.card(34, 246, 212, 84, "onprem", "On-Premises Data Centre", ("RHEL Podman / VMware Tanzu", "DMZ Relay mTLS (4443)", "Zero direct internet egress"))
    er = p.card(34, 356, 212, 74, "expressroute", "ExpressRoute Private", ("Encrypted MACsec / IPsec", "Peered to Hub VNet"))
    p.box(34, 456, 212, 422, "<b>ISM / Essential Eight Controls</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "- Australian regions ONLY (australiaeast / australiacentral)<br><br>"
          "- Zone-redundant CAE, AppGW &amp; Premium_ZRS NFSv3<br><br>"
          "- Internal-only ACA (zero public IP)<br><br>"
          "- Private Link for Key Vault, FileStorage, ACR &amp; AMPLS<br><br>"
          "- UDR 0.0.0.0/0 -> Azure Firewall allowlist<br><br>"
          "- 365d Analytics + 7yr Archive (2555d) in Sentinel<br><br>"
          "- CanNotDelete locks on workspace &amp; Key Vault"
          "</font>", fill=PAPER)

    # Centre: Customer Hub VNet
    p.zone(286, 82, 420, 816, "Customer Landing Zone Hub VNet", "Shared ingress, egress firewall, Bastion & Sentinel", colours=Z_SEC, icon="vnet")
    fd = p.card(304, 148, 384, 78, "frontdoor", "Azure Front Door Premium + WAF", ("OWASP DRS 2.1 Prevention + Geo-filter (AU)", "Private Link origin to internal AppGW / ACA"))
    fw = p.card(304, 248, 384, 84, "firewall", "Azure Firewall Premium (IDPS)", ("UDR 0.0.0.0/0 from Bower spoke", "Allowlist: Entra ID, ACR, DCE/AMPLS only", "TLS inspection excluded for pinned endpoints"))
    bast = p.card(304, 354, 384, 74, "bastion", "Azure Bastion + Entra PIM JIT", ("Zero public SSH/RDP on jump hosts", "Break-glass SQLite backup & doctor CLI"))
    ampls = p.card(304, 450, 384, 82, "monitor", "Azure Monitor Private Link Scope", ("Ingestion: PrivateOnly (no public DCE)", "Private DNS: privatelink.monitor.azure.com"))
    sent_h = p.card(304, 554, 384, 82, "sentinel", "Microsoft Sentinel + Log Analytics", ("BowerSecurity_CL: 365d Analytics / 7yr Archive", "Defender for Cloud + Sentinel ASVS rules"))
    pol = p.card(304, 658, 384, 76, "policy", "Azure Policy (ISM PROTECTED)", ("Allowed locations = Australia only", "Enforce TLS 1.2+, Private Link, Purge Protection"))
    p.box(304, 754, 384, 124, "<b>Hub-Spoke Peering</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "Spoke VNet peers to Hub with UseRemoteGateways. ExpressRoute delivers on-prem relay batches directly to spoke bower-collector or AMPLS without touching the public internet."
          "</font>", fill="#ffffff")

    # Right: Bower Spoke VNet
    p.zone(732, 82, 668, 816, "Bower Workload Spoke VNet (10.64.0.0/16 — Zero Public IPs)", "deploy/azure/main.bicep + optional deploy/azure-function (Service Bus Premium PE)", colours=Z_AZ, icon="vnet")
    p.zone(750, 148, 314, 454, "snet-aca (10.64.2.0/23)", "internalIngressOnly = true", colours=Z_VNET, icon="aca_env")
    sp_web = p.card(764, 210, 286, 76, "worker", "bower-web (2-4 Replicas)", ("Zone-redundant | HTTPS only", "Static SPA + runtime /config.js"))
    sp_mgmt = p.card(764, 304, 286, 82, "worker", "bower-management-api (1..1)", ("Entra JWT + Enrolment CA", "Signing keys from Key Vault PE"))
    sp_col = p.card(764, 404, 286, 82, "worker", "bower-collector Relay (1..1)", ("mTLS 4443 + HTTPS 4319", "Redaction before SQLite WAL"))
    sp_fn = p.card(764, 504, 286, 82, "func", "Optional Functions + SB Prem", ("VNet-integrated Flex Consumption", "Service Bus Premium Private Link"))

    p.zone(1082, 148, 300, 454, "snet-pe (10.64.4.0/24)", "nsg-bower-prod-pe (Default Deny)", colours=Z_SUBNET, icon="pe")
    sp_nfs = p.card(1096, 210, 272, 80, "fileshare", "Premium_ZRS NFSv3 PE", ("Zone-redundant POSIX storage", "publicNetworkAccess: Disabled"))
    sp_kv = p.card(1096, 308, 272, 80, "keyvault", "Key Vault Premium HSM PE", ("FIPS 140-3 L3 HSM keys", "RBAC + Purge Protection"))
    sp_acr = p.card(1096, 406, 272, 80, "acr", "ACR Premium Private Link", ("Pinned @sha256 + tag lock", "Defender for Containers scan"))
    sp_pe = p.card(1096, 504, 272, 82, "pe", "AMPLS & Service Bus PE", ("Private Logs Ingestion API", "Private SB namespace"))

    p.box(750, 622, 632, 256,
          "<b>PROTECTED Bicep Hardening Switches (deploy/azure/main.bicep)</b><br>"
          f'<font style="font-size:11px" color="{MUTED}">'
          "- <code>location = 'australiaeast'</code> (or <code>australiacentral</code> for Gov); <code>allowNonAustralianRegion = false</code><br>"
          "- <code>internalIngressOnly = true</code> (no public IP on Container Apps Environment)<br>"
          "- <code>enableZoneRedundancy = true</code> (3 AZs for AppGW, CAE, Premium_ZRS NFSv3)<br>"
          "- <code>enablePrivateLinkScope = true</code> (creates AMPLS PrivateOnly + PE in snet-pe)<br>"
          "- <code>keyVaultPublicNetworkAccess = 'Disabled'</code> (steady-state private only)<br>"
          "- <code>allowInternetIngress = false</code> + explicit <code>allowedIngressCidrs</code><br>"
          "- <code>logRetentionInDays = 365</code> (plus Sentinel 7-year archive table policy)<br>"
          "- <code>collectorProducerScopesJson = '[...]'</code> (exact reviewed tuples; empty denies all)"
          "</font>",
          fill=Z_AMBER[0], stroke=Z_AMBER[1],
          )

    p.flow(ag_users, fd, "HTTPS 443", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(onprem_dc, er, "mTLS 4443", ASYNC, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(er, fw, "Private Peering", ASYNC, exit=(1, 0.5), entry=(0, 0.7))
    p.flow(fd, sp_web, "Private Link", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(fw, sp_col, "Allowed Relay", ASYNC, exit=(1, 0.5), entry=(0, 0.5), points=[(718, 290), (718, 445)])
    p.flow(sp_mgmt, sp_nfs, "NFS 2049", DATA, exit=(1, 0.3), entry=(0, 0.6))
    p.flow(sp_col, sp_nfs, "NFS 2049", DATA, exit=(1, 0.3), entry=(0, 0.85))
    p.flow(sp_mgmt, sp_kv, "KV PE", SEC, exit=(1, 0.7), entry=(0, 0.5))
    p.flow(sp_col, sp_pe, "AMPLS", OK, exit=(1, 0.75), entry=(0, 0.4))
    p.flow(sp_pe, ampls, "Private Ingestion", OK, exit=(0, 0.8), entry=(1, 0.5), points=[(1074, 570), (1074, 610), (710, 610), (710, 491)])
    p.flow(ampls, sent_h, "BowerSecurity_CL", OK, exit=(0.5, 1), entry=(0.5, 0))
    return p


# ==============================================================================
# Page 5: Build, Signed Packs, Bicep IaC & Safe Upgrade Pipeline
# ==============================================================================
def page_pipeline():
    p = Page("pipeline", "5 Deployment pipeline", 1420, 880)
    p.header(
        "Bower on Azure: supply chain, ACR BuildKit, Bicep IaC and verified rollout pipeline",
        "Zero floating :latest tags, Native AOT Linux images built in ACR BuildKit, ECDSA-signed packs, plan-first what-if, and 12-point verification.",
    )

    # Row 1: Build & Sign
    p.zone(20, 86, 1380, 214, "Stage 1 — Source, Native AOT Build & Cryptographic Signing", "Reproducible supply chain with zero local Docker/QEMU requirement", colours=Z_NET)
    s1 = p.card(40, 152, 240, 114, "devops", "1. Git & CI Gates", ("dotnet build/test Release", "dotnet format --verify", "Signed pack ECDSA verify", "DCR schema parity test"))
    s2 = p.card(312, 152, 252, 114, "acr", "2. ACR Tasks BuildKit", ("az acr run acr-build.yaml", "linux/amd64 Native AOT", "bower-collector, mgmt, web", "Chiseled non-root UID 1654"))
    s3 = p.card(596, 152, 248, 114, "keys", "3. Digest Pinning & Scan", ("Resolve @sha256:<64-hex>", "Defender / Trivy image scan", "Lock ACR manifest tag", "Reject :latest fail-closed"))
    s4 = p.card(876, 152, 244, 114, "policy", "4. Preflight Validator", ("./deploy/azure/preflight.sh", "Rejects :latest & 0.0.0.0/0", "Enforces AU region guard", "Compiles Bicep & bicepparam"))
    s5 = p.card(1152, 152, 228, 114, "keyvault", "5. Out-of-Band Secrets", ("Seed ingest token & PFX", "Directly into Key Vault", "Never in Git or stdout", "Zero Bicep secret outputs"))

    p.flow(s1, s2, "", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s2, s3, "", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s3, s4, "", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(s4, s5, "", SEC, exit=(1, 0.5), entry=(0, 0.5))

    # Row 2: Plan-first Deploy & Verify
    p.zone(20, 324, 1380, 248, "Stage 2 — Plan-First Bicep Rollout, Health Probes & Sentinel Proof", "Default what-if preview; explicit --apply required for Azure mutations", colours=Z_AZ)
    d1 = p.card(40, 392, 244, 136, "devops", "6. Plan-Only What-If", ("./deploy/azure/deploy.sh", "az deployment group what-if", "Review RBAC, NSG & cost", "Zero mutations until --apply"))
    d2 = p.card(316, 392, 248, 136, "vnet", "7. Idempotent Bicep Apply", ("deploy/azure/main.bicep", "VNet, NSGs, Private DNS", "Key Vault, Premium NFSv3", "Canonical ../bicep/main.bicep"))
    d3 = p.card(596, 392, 250, 136, "aca_env", "8. ACA Revision Rollout", ("Single-replica safe cutover", "bower-web: /healthz (2-4x)", "mgmt-api: /health (1..1)", "collector: /health & /live"))
    d4 = p.card(878, 392, 242, 136, "defender", "9. 12-Point Posture Verify", ("./deploy/azure/verify.sh", "KV RBAC+Purge, NFS private", "1..1 WAL scale, @sha256", "WAF Prevention, DCR check"))
    d5 = p.card(1152, 392, 228, 136, "sentinel", "10. Sentinel Proof Bundle", ("Send canary / verify event", "Query BowerSecurity_CL", "bower evidence verify", "Signed proof — not 204"))

    p.flow(s5, d1, "Approved", BRAND, exit=(0.5, 1), entry=(0.5, 0), points=[(1266, 312), (162, 312)])
    p.flow(d1, d2, "--apply", BRAND, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(d2, d3, "", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(d3, d4, "", OK, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(d4, d5, "", OK, exit=(1, 0.5), entry=(0, 0.5))

    # Row 3: Safe Upgrades & Rollback Rules
    p.zone(20, 596, 1380, 264, "Stage 3 — Day-2 Safe Upgrades, Rollbacks & Schema Compatibility", "Zero-loss queue & database preservation rules", colours=Z_AMBER)
    p.box(40, 658, 424, 182,
          "<b>Zero-Loss Collector &amp; Management Upgrades</b><br>"
          f'<font style="font-size:11px" color="{MUTED}">'
          "1. Take an online SQLite <code>.backup</code> snapshot of <code>management.db</code> and check collector queue depth is healthy.<br>"
          "2. Update the pinned <code>@sha256</code> digest in <code>parameters.bicepparam</code>.<br>"
          "3. Run <code>deploy.sh</code> (what-if) then <code>deploy.sh --apply</code>.<br>"
          "4. ACA activates the new revision only after <code>/health</code> succeeds; NFSv3 preserves every queued event across restarts."
          "</font>", fill="#ffffff")
    p.box(488, 658, 434, 182,
          "<b>Rollback Procedure</b><br>"
          f'<font style="font-size:11px" color="{MUTED}">'
          "1. Re-pin the previous known-good <code>@sha256</code> digest in <code>parameters.bicepparam</code> and re-apply Bicep (takes 1–2 min).<br>"
          "2. Additive SQLite schema migrations stay backward compatible within minor releases.<br>"
          "3. For breaking rollbacks, restore the pre-upgrade SQLite backup onto the NFS share before activating the prior revision."
          "</font>", fill="#ffffff")
    p.box(946, 658, 434, 182,
          "<b>Schema &amp; Policy Governance</b><br>"
          f'<font style="font-size:11px" color="{MUTED}">'
          "- <code>SentinelSchema.Default</code>, <code>deploy/bicep/main.bicep</code>, and <code>bower dcr generate</code> are CI-locked identical.<br>"
          "- Policy changes require version bump, stable hash, and population diff.<br>"
          "- Signed packs require valid ECDSA signature from a trusted key; tampered packs are refused at load."
          "</font>", fill="#ffffff")
    return p


# ==============================================================================
# Page 6: Six-Layer Security Controls & Collect->Prove Data Plane
# ==============================================================================
def page_controls():
    p = Page("controls", "6 Security controls", 1420, 900)
    p.header(
        "Bower on Azure: six-layer defence in depth and Collect -> Select -> Arrange -> Deliver -> Prove",
        "Every stage enforces fail-closed security invariants before data crosses the next boundary.",
    )

    # Top: Collect -> Select -> Arrange -> Deliver -> Prove pipeline
    p.zone(20, 84, 1380, 224, "Bower Deterministic Telemetry Pipeline (Zero Arbitrary Code Execution)", "Redaction runs before persistence; nothing is deleted before destination acknowledgement", colours=Z_AZ)
    st1 = p.card(40, 152, 240, 124, "browser", "1. Collect", ("Bounded HTTP / Syslog / File", "Windows Event Log / M365 / AWS", "Producer scope allowlist", "Default deny unknown sources"))
    st2 = p.card(312, 152, 244, 124, "policy", "2. Select (PolicyEngine)", ("Deterministic policy hash", "Default deny unknown events", "Signed pack parsers (ECDSA)", "No arbitrary script execution"))
    st3 = p.card(588, 152, 248, 124, "keys", "3. Arrange (Redaction)", ("AU TFN/Medicare/ABN, cards", "Secrets, JWTs, private keys", "REDACTS BEFORE PERSISTENCE", "Redaction error = hard reject"))
    st4 = p.card(868, 152, 244, 124, "fileshare", "4. Deliver (Durable WAL)", ("SQLite WAL synchronous=FULL", "At-least-once leases & retries", "Never delete before 204/ack", "Dead-letter + destination circuit"))
    st5 = p.card(1144, 152, 236, 124, "sentinel", "5. Prove (Evidence)", ("Query BowerSecurity_CL (KQL)", "ECDSA-signed evidence bundle", "Simulated always marked so", "Reproducible audit trail"))

    p.flow(st1, st2, "", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(st2, st3, "", SEC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(st3, st4, "Redacted only", BRAND, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(st4, st5, "Logs Ingestion", OK, exit=(1, 0.5), entry=(0, 0.5))

    # Bottom: 6 Defence-in-Depth Control Layers (2x3 grid)
    p.zone(20, 332, 1380, 548, "Six-Layer Azure & Application Security Control Architecture", "Controls implemented directly in deploy/azure/main.bicep and Bower runtime", colours=Z_NET)

    layers = [
        (40, 396, "waf", "Layer 1 — Edge & Perimeter", SYNC, (
            "Application Gateway WAF_v2 (OWASP DRS 2.1 + Bot Manager 1.0 Prevention)",
            "AppGwSslPolicy20220101S (TLS 1.2+ strict ciphers, Key Vault PFX)",
            "NSG explicit office/VPN CIDR allowlist; 0.0.0.0/0 refused by default",
            "Strict CSP, HSTS, X-Frame-Options: DENY, Referrer-Policy: no-referrer",
        )),
        (494, 396, "vnet", "Layer 2 — Network Isolation", ASYNC, (
            "Internal Container Apps Environment (internal: true, zero public IP)",
            "Three segmented subnets: snet-appgw, snet-aca, snet-pe",
            "Default-deny nsg-bower-prod-pe allowing ONLY TCP 443 & 2049 from snet-aca",
            "Optional AMPLS Private Link Scope (PrivateOnly) for Sentinel ingestion",
        )),
        (948, 396, "entra", "Layer 3 — Identity & Access", SEC, (
            "Entra ID JWT RS256 validation + 5 least-privilege App Roles",
            "Key-bound ECDSA collector enrolment with Approver sign-off",
            "Four isolated User-Assigned Managed Identities (zero static Azure keys)",
            "Enrolment rate limit (10/min/IP) + global per-OID rate limiter",
        )),
        (40, 628, "worker", "Layer 4 — Container & Compute", BRAND, (
            "Native AOT Linux binaries on chiseled runtime-deps (no shell / pkg mgr)",
            "Non-root UID 1654 (collector/api) and UID 101 (nginx web)",
            "Read-only rootfs, cap_drop ALL, no-new-privileges, seccomp default",
            "Immutable @sha256 digest pinning enforced by preflight & deploy scripts",
        )),
        (494, 628, "keyvault", "Layer 5 — Data & Cryptography", DATA, (
            "Privacy & secret redaction strictly before SQLite WAL persistence",
            "Azure Key Vault RBAC-only, 90d soft delete, purge protection, Private Endpoint",
            "Premium_ZRS NFSv3 FileStorage: publicNetworkAccess Disabled, no shared keys",
            "ECDSA P-256 signing for packs, commands, privacy profiles & evidence",
        )),
        (948, 628, "sentinel", "Layer 6 — Detection & Evidence", OK, (
            "Diagnostic settings on Key Vault, WAF, ACA & ACR to Log Analytics",
            "BowerSecurity_CL Analytics table (90-365d) + Sentinel ASVS analytics rules",
            "Signed evidence bundles verified by live Sentinel KQL query",
            "12-point automated posture check (verify.sh / Test-BowerAzure.ps1)",
        )),
    ]

    for x, y, ic, title, accent, bullets in layers:
        p.card(x, y, 432, 58, ic, title, (), fill="#ffffff", stroke=accent, isz=30, fs=12.5, title_colour=accent)
        body = '<font style="font-size:10.8px" color="#334155">' + "<br>".join(f"- {esc(b)}" for b in bullets) + "</font>"
        p.box(x, y + 62, 432, 148, body, fill="#ffffff", stroke=RULE, fs=10.8)
    return p


# ==============================================================================
# Page 7: STRIDE Threat Model & Trust Boundaries
# ==============================================================================
def page_threat():
    p = Page("threat", "7 Threat model and trust boundaries", 1420, 960)
    p.header(
        "Bower on Azure: STRIDE threat model and trust boundaries (TB-1 to TB-8)",
        "Red badges T1–T12 map 1:1 to the STRIDE threat register in docs/azure/threat-model.md.",
    )

    # TB-1 External
    p.zone(20, 82, 246, 640, "TB-1: External / Untrusted", "Browsers, producers, CI, internet", colours=Z_WARN, dashed=True)
    t_usr = p.card(34, 146, 218, 72, "users", "Operators & Attackers", ("HTTPS 443 to WAF edge", "OIDC / Entra sign-in"))
    t_prd = p.card(34, 240, 218, 72, "browser", "Producers & Relays", ("HTTP /v1/events | mTLS 4443", "Scoped ingest credentials"))
    t_ci = p.card(34, 334, 218, 72, "devops", "Build & Supply Chain", ("ACR BuildKit + signed packs", "Bicep deploy identity"))
    p.box(34, 430, 218, 272, "<b>Boundary Legend</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "Red dashed boxes mark security trust boundaries (TB-1..TB-8).<br><br>"
          "Red numbered badges (T1..T12) mark primary STRIDE threat vectors:<br>"
          "S=Spoofing, T=Tampering,<br>R=Repudiation, I=Info Disclosure,<br>D=DoS, E=Elevation of Privilege."
          "</font>", fill="#ffffff")

    # TB-2 Edge WAF
    p.zone(290, 82, 214, 640, "TB-2: Edge WAF", "snet-appgw + NSG", colours=Z_SUBNET, dashed=True, icon="waf")
    t_gw = p.card(304, 146, 186, 86, "appgw", "AppGW WAF_v2", ("DRS 2.1 Prevention", "CIDR allowlist", "TLS 1.2+ strict"))
    t_ent = p.card(304, 260, 186, 78, "entra", "Entra ID Auth", ("RS256 JWT + MFA", "Conditional Access"))
    t_enr = p.card(304, 366, 186, 84, "keys", "Enrolment Gate", ("10/min/IP limit", "Pending -> Approve", "Audited failures"))

    # TB-3 Split Compute Plane
    p.zone(528, 82, 316, 640, "TB-3: Internal Compute Plane", "snet-aca | Non-root Native AOT", colours=Z_VNET, dashed=True, icon="aca_env")
    t_web = p.card(544, 146, 284, 76, "worker", "bower-web (UID 101)", ("Static SPA + nginx proxy", "Zero Azure MI data roles"))
    t_api = p.card(544, 246, 284, 88, "worker", "bower-management-api (1654)", ("RBAC policies & audit log", "MI: KV Secrets + LAW Reader", "Zero DCR write permissions"))
    t_col = p.card(544, 360, 284, 96, "worker", "bower-collector (1654)", ("PolicyEngine + Redaction", "BEFORE persistence (SQLite)", "MI: DCR Publisher + KV Token"))
    t_fn = p.card(544, 482, 284, 82, "func", "Optional Functions + SB", ("Entra Bower.Producer auth", "Service Bus + Table conflict"))
    p.box(544, 584, 284, 118, "<b>Privilege Separation</b><br>"
          f'<font style="font-size:10px" color="{MUTED}">'
          "Web SPA has zero Key Vault/DCR/Storage rights. Management API cannot write Sentinel. Collector cannot read Sentinel or modify fleet approvals."
          "</font>", fill="#ffffff")

    # Right side: TB-4..TB-8
    p.zone(868, 82, 532, 138, "TB-4: Durable SQLite Storage Boundary (snet-pe)", "Premium_ZRS NFSv3 | publicNetworkAccess: Disabled | nsg-pe TCP 2049", colours=Z_SEC, dashed=True)
    t_nfs = p.card(884, 140, 500, 64, "fileshare", "Azure Files Premium NFSv3 (management.db & queue.db)", ("Single-writer 1..1 | Only redacted events stored | allowSharedKeyAccess: false",))

    p.zone(868, 236, 532, 138, "TB-5: Secret & Cryptographic Boundary (snet-pe)", "Azure Key Vault RBAC + Purge Protection | Private Endpoint", colours=Z_SEC, dashed=True)
    t_kv = p.card(884, 294, 500, 64, "keyvault", "Key Vault Secrets & Signing Keys (ECDSA P-256 / PFX)", ("Unresolved @Microsoft.KeyVault( rejected fail-closed | Audit logs to LAW",))

    p.zone(868, 390, 532, 138, "TB-6: Supply Chain & Registry Boundary", "Private ACR | adminUserEnabled: false | Pinned @sha256", colours=Z_NET, dashed=True)
    t_acr = p.card(884, 448, 500, 64, "acr", "Private ACR + Signed Packs", ("AcrPull-only MI | Unsigned / untrusted packs rejected at startup",))

    p.zone(868, 544, 532, 178, "TB-7 & TB-8: Sentinel Ingestion & Audit Evidence Boundary", "DCE/DCR + Log Analytics + Microsoft Sentinel + Optional AMPLS", colours=Z_OPT, dashed=True)
    t_dce = p.card(884, 602, 240, 102, "pipeline", "TB-7: DCE & DCR", ("Custom-BowerSecurity", "DCR-scoped publisher", "Optional AMPLS Private"))
    t_snt = p.card(1144, 602, 240, 102, "sentinel", "TB-8: Sentinel & Proof", ("BowerSecurity_CL table", "365d+ audit retention", "Signed KQL proof"))

    # Flows
    p.flow(t_usr, t_gw, "", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(t_gw, t_web, "", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(t_web, t_api, "", SYNC, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(t_ent, t_api, "", SEC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(t_prd, t_col, "", ASYNC, exit=(1, 0.5), entry=(0, 0.4), points=[(276, 276), (276, 504), (514, 504), (514, 398)])
    p.flow(t_enr, t_api, "", BRAND, exit=(1, 0.5), entry=(0, 0.8), points=[(508, 408), (508, 316)])
    p.flow(t_api, t_nfs, "", DATA, exit=(1, 0.25), entry=(0, 0.5))
    p.flow(t_col, t_nfs, "", DATA, exit=(1, 0.15), entry=(0, 0.8), points=[(852, 374), (852, 192)])
    p.flow(t_api, t_kv, "", SEC, exit=(1, 0.7), entry=(0, 0.5))
    p.flow(t_ci, t_acr, "", BRAND, kind="dashed", exit=(1, 0.5), entry=(0, 0.5), points=[(270, 370), (270, 710), (856, 710), (856, 480)])
    p.flow(t_col, t_dce, "", OK, exit=(1, 0.85), entry=(0, 0.5), points=[(848, 442), (848, 653)])
    p.flow(t_dce, t_snt, "", OK, exit=(1, 0.5), entry=(0, 0.5))

    # Red STRIDE Threat Badges T1..T12
    p.badge(264, 152, "T1", DANGER)
    p.badge(474, 248, "T2", DANGER)
    p.badge(474, 356, "T3", DANGER)
    p.badge(806, 236, "T4", DANGER)
    p.badge(806, 352, "T5", DANGER)
    p.badge(806, 442, "T6", DANGER)
    p.badge(1366, 130, "T7", DANGER)
    p.badge(1366, 284, "T8", DANGER)
    p.badge(1366, 438, "T9", DANGER)
    p.badge(1108, 594, "T10", DANGER)
    p.badge(1366, 594, "T11", DANGER)
    p.badge(806, 548, "T12", DANGER)

    p.legend_flows(742, 198, [
        ("T1", DANGER, "S/D: Edge WAF bypass, XSS/clickjacking, or request flood -> WAF DRS 2.1, strict CSP/HSTS, CIDR allowlist."),
        ("T2", DANGER, "S/E: Token forgery or weak auth -> Entra RS256 JWKS, MFA/CA, no dev auth outside Development."),
        ("T3", DANGER, "S/D: Enrolment brute force or rogue collector -> 10/min rate limit, Pending approval gate, audit log."),
        ("T4", DANGER, "E/T: Operator RBAC bypass or forged collector command -> Server policies + ECDSA-signed commands."),
        ("T5", DANGER, "I/T: Sensitive PII/secrets persisted in queue -> Redaction runs BEFORE SQLite write; failure rejects event."),
        ("T6", DANGER, "S/T: Producer spoofing another app's events -> Exact producer-scope tuples; default deny '[]'."),
        ("T7", DANGER, "I/T/D: Lateral VNet access or WAL corruption on NFS -> nsg-pe TCP 2049 only, public disabled, 1..1 writer."),
        ("T8", DANGER, "I/E: Key Vault secret theft or unresolved KV literal -> RBAC+PE+Purge Protection; fail-closed literal guard."),
        ("T9", DANGER, "T/E: Floating :latest image or tampered pack -> @sha256 pinning, AcrPull-only MI, ECDSA pack verification."),
        ("T10", DANGER, "D/T: Event loss during Sentinel outage or replay conflict -> SQLite WAL + never delete pre-ack + 409 conflict check."),
        ("T11", DANGER, "R: False Sentinel delivery claim or log tampering -> KQL-verified signed evidence bundles + 365d LAW diagnostics."),
        ("T12", DANGER, "T/D: Oversized or poisoned serverless batch -> 413 pre-send ceiling, Service Bus DLQ, audited Operator replay."),
    ])
    return p


def main():
    pages = [
        page_logical(),
        page_network(),
        page_identity(),
        page_protected(),
        page_pipeline(),
        page_controls(),
        page_threat(),
    ]
    doc = '<mxfile host="app.diagrams.net" agent="build_drawio.py">' + "".join(p.xml() for p in pages) + "</mxfile>\n"
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(doc)
    print(f"Wrote {OUT} ({len(pages)} pages)")


if __name__ == "__main__":
    main()
