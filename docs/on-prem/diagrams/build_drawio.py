#!/usr/bin/env python3
"""Generates docs/on-prem/diagrams/bower-on-prem.drawio: the Bower On-Premises
and Hybrid reference architecture diagrams (3 pages):
  1. On-premises & hybrid relay topology (segmented zones -> DMZ relay -> Azure Sentinel)
  2. Red Hat Enterprise Linux 9 rootless Podman Quadlets & SELinux architecture
  3. VMware Tanzu (vSphere with Tanzu / TKG) architecture with vSAN, Harbor, Contour & NSX-T

Python 3 standard library only. Deterministic output. Kelpie brand palette.
Uses official Microsoft Azure 2 icons from draw.io for Azure, Kubernetes, VMware,
Red Hat / container, identity, and security nodes.

Usage: python3 docs/on-prem/diagrams/build_drawio.py
"""
import os
from html import escape
from xml.sax.saxutils import quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "bower-on-prem.drawio")

# Kelpie operational palette
INK, MUTED, BRAND, PAPER, RULE = "#0f172a", "#475569", "#b45309", "#f8fafc", "#cbd5e1"
SYNC, ASYNC, DATA, TELE, OK, SEC = "#1d4ed8", "#0369a1", "#0f766e", "#64748b", "#15803d", "#7c3aed"
DANGER = "#b91c1c"
FONT = "Helvetica"

Z_ENTRA = ("#ffffff", "#94a3b8")
Z_AZ = ("#eef5fc", "#60a5fa")
Z_ONPREM = ("#f8fafc", "#64748b")
Z_ZONE = ("#ffffff", "#94a3b8")
Z_RHEL = ("#fef2f2", "#dc2626")
Z_TANZU = ("#eff6ff", "#1d4ed8")
Z_SEC = ("#f6f1fb", "#a78bfa")
Z_OPT = ("#ecf7f6", "#5eead4")
Z_AMBER = ("#fffbeb", "#f59e0b")

AZ = "img/lib/azure2/"
ICON = {
    "users": AZ + "identity/Users.svg",
    "entra": AZ + "identity/Azure_Active_Directory.svg",
    "mi": AZ + "identity/Managed_Identities.svg",
    "worker": AZ + "other/Worker_Container_App.svg",
    "acr": AZ + "containers/Container_Registries.svg",
    "k8s": AZ + "containers/Kubernetes_Services.svg",
    "netpol": AZ + "containers/AKS_Network_Policy.svg",
    "openshift": AZ + "containers/Azure_Red_Hat_OpenShift.svg",
    "avs": AZ + "azure_vmware_solution/AVS.svg",
    "vm": AZ + "compute/Virtual_Machine.svg",
    "server": AZ + "general/Server_Farm.svg",
    "storage": AZ + "storage/Storage_Accounts.svg",
    "fileshare": AZ + "storage/Azure_Fileshare.svg",
    "keyvault": AZ + "security/Key_Vaults.svg",
    "keys": AZ + "security/Keys.svg",
    "sentinel": AZ + "security/Azure_Sentinel.svg",
    "loganalytics": AZ + "analytics/Log_Analytics_Workspaces.svg",
    "monitor": AZ + "management_governance/Monitor.svg",
    "pipeline": AZ + "other/Azure_Monitor_Pipeline.svg",
    "arc": AZ + "management_governance/Azure_Arc.svg",
    "policy": AZ + "management_governance/Policy.svg",
    "firewall": AZ + "networking/Firewalls.svg",
    "appgw": AZ + "networking/Application_Gateways.svg",
    "waf": AZ + "networking/Web_Application_Firewall_Policies_WAF.svg",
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

    def zone(self, x, y, w, h, title, sub="", colours=Z_ONPREM, dashed=False, title_colour=INK, fs=13.5, icon=None):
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


# ==============================================================================
# Page 1: On-Premises & Hybrid Relay Architecture
# ==============================================================================
def page_onprem_hybrid():
    p = Page("onprem-hybrid", "1 On-premises and hybrid", 1420, 900)
    p.header(
        "Bower On-Premises & Hybrid: segmented zones, mTLS relay and Azure Sentinel delivery",
        "Redaction runs at the edge before persistence; segmented collectors forward through a single-hop pinned mTLS relay with zero inbound access.",
    )

    # Left: Restricted / Segmented Zone (no route to Azure)
    p.zone(20, 82, 370, 796, "Restricted / Segmented On-Prem Zone", "Zero direct internet or Azure route | Outbound to DMZ Relay only", colours=Z_ONPREM, icon="server")
    src_lin = p.card(36, 148, 338, 86, "vm", "Linux / RHEL Edge Collectors", ("RHEL 9 Podman Quadlets or RPM/DEB", "Syslog, journald, auth.log, local files", "Signed packs + Redact -> SQLite WAL"))
    src_win = p.card(36, 250, 338, 86, "server", "Windows / WEF Collectors", ("MSI service + Windows Event Log / WEC", "Narrow channel & Event ID allowlist", "Redact -> SQLite WAL before forward"))
    src_k8s = p.card(36, 352, 338, 86, "avs", "VMware Tanzu / On-Prem Apps", ("TKG workload pods + Bower .NET SDK", "HTTPS 4319 -> scoped producer tuples", "Redact -> SQLite WAL (vSAN RWO PVC)"))
    src_air = p.card(36, 454, 338, 82, "keys", "Air-Gapped / Offline Sites", ("Signed offline site bundles (.tar.gz)", "Verified by ECDSA trust keys on import"))
    p.box(36, 554, 338, 306,
          "<b>Edge Collector Guarantees</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "- Redacts AU TFN/Medicare/ABN, cards &amp; secrets BEFORE writing local SQLite WAL.<br><br>"
          "- <code>BOWER_OUTPUT=relay</code> forwards redacted envelopes over mTLS (SHA-256 client cert pin).<br><br>"
          "- <code>BOWER_MANAGEMENT_VIA_RELAY=true</code> tunnels enrolment, heartbeats &amp; signed commands end-to-end encrypted inside TLS.<br><br>"
          "- Never deletes queued events until the relay commits to its own WAL and returns <code>accepted</code> or <code>duplicate</code>."
          "</font>", fill=Z_AMBER[0], stroke=Z_AMBER[1])

    # Centre: On-Premises DMZ & Control Plane
    p.zone(416, 82, 470, 796, "On-Premises DMZ & Operations Plane", "Controlled egress proxy / ExpressRoute boundary | Corporate PKI", colours=Z_SEC, icon="firewall")
    relay = p.card(434, 148, 434, 108, "onprem", "Bower Relay Collector (DMZ)", ("BOWER_RELAY_LISTEN_URL=https://0.0.0.0:4443 (mTLS)", "SHA-256 downstream pin allowlist (1..1024 entries)", "Byte-for-byte store in durable WAL (never re-parses)", "Management tunnel: Upgrade bower-management-tunnel/1"))
    mgmt_web = p.card(434, 282, 434, 84, "browser", "On-Prem Management Console (bower-web)", ("Unprivileged nginx :8080 behind corporate TLS proxy", "Runtime /config.js Entra ID SSO (PKCE)"))
    mgmt_api = p.card(434, 384, 434, 96, "worker", "On-Prem Management API (bower-management)", ("Native AOT :4320 | Single-writer management.db", "Approver audit log, ECDSA command/profile signing", "Receives tunnelled heartbeats from edge collectors"))
    reg = p.card(434, 500, 434, 80, "acr", "Private On-Prem Registry (Harbor / Quay)", ("Mirrored via skopeo | Pinned @sha256 digests", "Signed Bower content packs mirror"))
    egress = p.card(434, 600, 434, 82, "firewall", "Corporate Egress Proxy / Firewall", ("HTTPS 443 allowlist ONLY: *.ingest.monitor.azure.com,", "login.microsoftonline.com, optional S3/Splunk HEC"))
    arc = p.card(434, 702, 434, 80, "arc", "Optional Azure Arc-Enabled Servers", ("Zero-secret local-msi Managed Identity on-prem", "Or Entra Workload Identity / Cert-backed SP"))
    p.box(434, 796, 434, 64, f'<b>One-hop rule:</b> <font color="{MUTED}">Relays never chain to another relay. Management TLS runs end-to-end inside the tunnel — the relay sees only ciphertext.</font>', fill="#ffffff")

    # Right: Microsoft Azure & Optional Extra Sinks
    p.zone(912, 82, 488, 796, "Microsoft Azure (australiaeast) & Extra Sinks", "ExpressRoute Private Peering / AMPLS or TLS 1.2+ HTTPS", colours=Z_AZ, icon="sentinel")
    er = p.card(930, 148, 452, 74, "expressroute", "ExpressRoute / VPN / AMPLS Private Link", ("Optional private path with zero internet traversal", "Private DNS: privatelink.monitor.azure.com"))
    dce = p.card(930, 242, 452, 84, "pipeline", "Data Collection Endpoint & Rule (DCE / DCR)", ("Stream: Custom-BowerSecurity -> SentinelSchema.Default", "Auth: Monitoring Metrics Publisher on exact DCR"))
    sent = p.card(930, 346, 452, 92, "sentinel", "Microsoft Sentinel & Log Analytics", ("BowerSecurity_CL Analytics table (90-365d)", "ASVS & security analytics rules + workbooks", "KQL query-verified signed evidence bundles"))
    entra = p.card(930, 460, 452, 80, "entra", "Microsoft Entra ID", ("Interactive console SSO (OIDC + MFA + CA)", "Collector DCR token issuance (Arc MSI / cert SP)"))
    p.zone(930, 566, 452, 294, "Optional Secondary Extra Sinks", "Never replace Microsoft Sentinel delivery proof", colours=Z_OPT, dashed=True)
    s3 = p.card(946, 630, 420, 74, "storage", "Amazon S3 NDJSON Archive (Bower.Output.S3)", ("Extra sink for long-term immutable cold retention", "KMS encrypted, AU region ap-southeast-2"))
    hec = p.card(946, 722, 420, 74, "monitor", "Splunk HEC / Generic NDJSON (Bower.Output.Http)", ("Extra sink for dual-SIEM migration periods", "Bounded retries & TLS pinning"))
    p.box(946, 808, 420, 40, f'<font style="font-size:10.5px" color="{MUTED}">Sentinel query validation remains mandatory for compliance proof.</font>', fill="#ffffff")

    p.flow(src_lin, relay, "mTLS 4443", SYNC, exit=(1, 0.5), entry=(0, 0.25))
    p.flow(src_win, relay, "mTLS 4443", SYNC, exit=(1, 0.5), entry=(0, 0.5), points=[(402, 293), (402, 202)])
    p.flow(src_k8s, relay, "mTLS 4443", SYNC, exit=(1, 0.5), entry=(0, 0.75), points=[(406, 395), (406, 229)])
    p.flow(src_air, mgmt_api, "Signed Bundle", BRAND, kind="dashed", exit=(1, 0.5), entry=(0, 0.7), points=[(404, 495), (404, 451)])
    p.flow(relay, mgmt_api, "TLS Tunnel", SEC, exit=(0.85, 1), entry=(0.85, 0), points=[(803, 270), (878, 270), (878, 374), (803, 374)])
    p.flow(mgmt_web, mgmt_api, "/api/*", SYNC, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(relay, er, "HTTPS 443", OK, exit=(1, 0.35), entry=(0, 0.5))
    p.flow(er, dce, "Logs Ingestion", OK, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(dce, sent, "BowerSecurity_CL", OK, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(mgmt_api, entra, "JWKS / SSO", SEC, kind="dashed", exit=(1, 0.75), entry=(0, 0.5), points=[(898, 456), (898, 500)])
    p.flow(egress, s3, "Optional", TELE, kind="dashed", exit=(1, 0.5), entry=(0, 0.5), points=[(900, 641), (900, 667)])
    p.flow(egress, hec, "Optional", TELE, kind="dashed", exit=(1, 0.75), entry=(0, 0.5), points=[(896, 661), (896, 759)])
    return p


# ==============================================================================
# Page 2: RHEL 9 Containers — Rootless Podman Quadlets & SELinux
# ==============================================================================
def page_rhel():
    p = Page("rhel-podman", "2 RHEL 9 Podman Quadlets", 1420, 880)
    p.header(
        "Bower on RHEL 9 Containers: rootless Podman Quadlets, SELinux and systemd",
        "deploy/on-prem/rhel-podman/ — zero root Docker daemon, SELinux Enforcing (:Z), Podman secrets, local XFS/ext4 SQLite WAL durability.",
    )

    # Left: Operators, Producers & Registry
    p.zone(20, 82, 260, 778, "Enterprise Network", "Internal LAN, PKI & Registry", colours=Z_ENTRA)
    ops = p.card(34, 148, 232, 74, "users", "Security Operators", ("HTTPS 443 -> RHEL TLS proxy", "Entra ID OIDC + MFA"))
    prods = p.card(34, 242, 232, 78, "browser", "App & Syslog Producers", ("HTTPS 4319 (ingest token)", "Optional RFC 5424 TLS syslog"))
    reg = p.card(34, 340, 232, 82, "acr", "Internal Registry Mirror", ("Red Hat Quay / Harbor / Satellite", "Mirrored via skopeo (@sha256)"))
    pki = p.card(34, 442, 232, 74, "keys", "Corporate PKI / IdM", ("Issues server TLS & mTLS certs", "Managed by certmonger"))
    p.box(34, 538, 232, 304,
          "<b>RHEL 9 Hardening Baseline</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "- SELinux: <b>Enforcing</b> (targeted)<br>"
          "- Rootless user: <code>bower</code> (UID unprivileged, <code>loginctl enable-linger</code>)<br>"
          "- Container UIDs: <code>1654:1654</code> &amp; <code>101:101</code><br>"
          "- <code>ReadOnly=true</code>, <code>DropCapability=ALL</code>, <code>NoNewPrivileges=true</code><br>"
          "- <code>firewalld</code>: 443/tcp &amp; 4319/tcp only<br>"
          "- FIPS 140-3 crypto policy compatible"
          "</font>", fill=PAPER)

    # Centre: RHEL 9 Host
    p.zone(304, 82, 780, 778, "Red Hat Enterprise Linux 9 Host (SELinux Enforcing | Rootless Podman + systemd Quadlets)", "deploy/on-prem/rhel-podman/install-rhel-quadlets.sh | Local XFS/ext4 disk", colours=Z_RHEL, icon="openshift")

    # Host Edge: firewalld + Reverse Proxy
    p.zone(322, 146, 224, 346, "Host Perimeter", "firewalld + Corporate TLS", colours=Z_ZONE)
    fw = p.card(334, 206, 200, 76, "firewall", "firewalld (Host)", ("Allow 443/tcp (console)", "Allow 4319/tcp (collector)", "Optional 4443/tcp (relay)"))
    px = p.card(334, 300, 200, 82, "appgw", "Host nginx / HAProxy", ("Terminates corp PKI TLS 1.2+", "Forwards -> 127.0.0.1:8080", "Sets X-Forwarded-For/Proto"))
    sd = p.card(334, 400, 200, 76, "policy", "systemd --user Quadlets", ("~/.config/containers/systemd/", "Auto-generated .service units", "Restart=always, MemoryMax=1G"))

    # Podman Rootless Network (bower-net)
    p.zone(564, 146, 502, 346, "Rootless Podman Network: bower-net.network", "User namespace isolation | Read-only rootfs | chiseled Native AOT", colours=Z_TANZU, icon="worker")
    r_web = p.card(580, 206, 228, 86, "worker", "bower-web", ("UID 101 | 127.0.0.1:8080", "Unprivileged nginx + /config.js", "Health: /healthz"))
    r_api = p.card(824, 206, 228, 86, "worker", "bower-management-api", ("UID 1654 | Internal :4320", "Entra JWT + Enrolment CA", "SQLite WAL management.db"))
    r_col = p.card(580, 314, 472, 92, "worker", "bower-collector (Durable Collector / Optional Relay)", ("UID 1654 | Published TLS :4319 (and optional mTLS :4443)", "Default-deny /etc/bower/producer-scopes.json ('[]')", "Redact BEFORE write -> SQLite WAL -> Azure Logs Ingestion API"))
    p.box(580, 420, 472, 58, f'<b>SELinux MCS Isolation:</b> <font color="{MUTED}">Every bind mount uses <code>:Z</code> or <code>:ro,Z</code> (<code>container_file_t</code>) so containers cannot read sibling volumes or host files.</font>', fill="#ffffff")

    # Local Disk, SELinux & Podman Secrets
    p.zone(322, 512, 744, 328, "Local XFS/ext4 Durable Storage, Podman Secrets & Verification", "Never place SQLite WAL on SMB/CIFS; use dedicated /var/lib/bower LV", colours=Z_AMBER)
    vol_c = p.card(338, 574, 224, 96, "storage", "/var/lib/bower/collector", ("Dedicated XFS/ext4 LV (20 GiB+)", "queue.db + WAL (:Z label)", "Cap: BOWER_QUEUE_MAX_BYTES=5GiB"))
    vol_m = p.card(580, 574, 224, 96, "storage", "/var/lib/bower/management", ("Dedicated XFS/ext4 LV (10 GiB+)", "management.db + WAL (:Z label)", "Nightly sqlite3 .backup timer"))
    sec_p = p.card(822, 574, 228, 96, "keyvault", "Podman Secret Store", ("bower_ingest_token (0440)", "ECDSA command/profile keys", "Mounted /var/run/secrets/*"))
    p.box(338, 690, 712, 132,
          "<b>Operator Verification &amp; Maintenance Commands</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "- Plan-first install: <code>./deploy/on-prem/rhel-podman/install-rhel-quadlets.sh</code> (then <code>sudo ... --apply</code>)<br>"
          "- Posture verification: <code>sudo ./deploy/on-prem/rhel-podman/verify-rhel.sh bower</code> (checks SELinux Enforcing, systemd active, WAL, /healthz)<br>"
          "- Image upgrade: update <code>@sha256</code> in <code>*.container</code> -> <code>systemctl --user daemon-reload &amp;&amp; systemctl --user restart ...</code><br>"
          "- Air-gapped image sync: <code>skopeo copy docker://... oci-archive:bower.tar</code> -> load into internal Quay/Harbor."
          "</font>", fill="#ffffff")

    # Right: Azure Destination
    p.zone(1108, 82, 292, 778, "Microsoft Azure Cloud", "Outbound HTTPS 443 only", colours=Z_AZ, icon="sentinel")
    az_ent = p.card(1124, 152, 260, 86, "entra", "Microsoft Entra ID", ("Console OIDC + MFA + CA", "Collector Arc MSI or Cert SP"))
    az_dce = p.card(1124, 264, 260, 92, "pipeline", "Azure Monitor DCE / DCR", ("Custom-BowerSecurity stream", "Direct HTTPS or AMPLS / ER"))
    az_snt = p.card(1124, 382, 260, 92, "sentinel", "Microsoft Sentinel", ("BowerSecurity_CL table", "KQL query-verified proof"))
    az_arc = p.card(1124, 500, 260, 86, "arc", "Optional Azure Arc Agent", ("Enables zero-secret local-msi", "on on-prem RHEL 9 servers"))
    p.box(1124, 612, 260, 228,
          "<b>Zero Inbound From Azure</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "RHEL hosts open outbound HTTPS 443 only. No inbound firewall holes from Azure or the public internet are required for Sentinel delivery or Entra authentication."
          "</font>", fill="#ffffff")

    p.flow(ops, fw, "HTTPS 443", SYNC, exit=(1, 0.5), entry=(0, 0.35))
    p.flow(fw, px, "", SYNC, exit=(0.5, 1), entry=(0.5, 0))
    p.flow(px, r_web, "127.0.0.1:8080", SYNC, exit=(1, 0.5), entry=(0, 0.5), points=[(552, 341), (552, 249)])
    p.flow(r_web, r_api, "/api/*", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(prods, r_col, "TLS 4319", ASYNC, exit=(1, 0.5), entry=(0, 0.5), points=[(292, 281), (292, 496), (556, 496), (556, 360)])
    p.flow(r_col, vol_c, "WAL :Z", DATA, exit=(0, 0.85), entry=(0.5, 0), points=[(558, 392), (558, 502), (450, 502)], pos=0.4)
    p.flow(r_api, vol_m, "WAL :Z", DATA, exit=(1, 0.8), entry=(0.5, 0), points=[(1062, 275), (1062, 502), (692, 502)], pos=0.65)
    p.flow(r_col, sec_p, "Secrets", SEC, kind="dashed", exit=(1, 0.8), entry=(0.5, 0), points=[(1058, 388), (1058, 536), (936, 536)], pos=0.65)
    p.flow(r_api, az_ent, "JWKS", SEC, kind="dashed", exit=(1, 0.3), entry=(0, 0.5), points=[(1084, 232), (1084, 195)])
    p.flow(r_col, az_dce, "Logs Ingestion", OK, exit=(1, 0.5), entry=(0, 0.5), points=[(1092, 360), (1092, 310)])
    p.flow(az_dce, az_snt, "BowerSecurity_CL", OK, exit=(0.5, 1), entry=(0.5, 0))
    return p


# ==============================================================================
# Page 3: VMware Tanzu (vSphere with Tanzu / TKG) Architecture
# ==============================================================================
def page_tanzu():
    p = Page("vmware-tanzu", "3 VMware Tanzu TKG", 1420, 900)
    p.header(
        "Bower on VMware Tanzu (vSphere with Tanzu / TKG): enterprise Kubernetes architecture",
        "deploy/on-prem/vmware-tanzu/ — vSAN RWO PVCs, Harbor private registry, Contour HTTPProxy, cert-manager, NSX-T NetworkPolicies, PSA restricted.",
    )

    # Left: Platform & External Consumers
    p.zone(20, 82, 250, 796, "Enterprise & Platform", "Operators, apps & Harbor", colours=Z_ENTRA)
    t_ops = p.card(34, 148, 222, 74, "users", "SOC & Platform Admins", ("Corporate network HTTPS 443", "Entra ID SSO + MFA"))
    t_prd = p.card(34, 242, 222, 76, "browser", "Cluster & VM Producers", ("Labelled pods (bower.io/producer)", "Scoped HTTPS 4319 intake"))
    t_har = p.card(34, 338, 222, 86, "acr", "VMware Harbor Registry", ("harbor-bower-pull imagePullSecret", "Trivy scan + immutable @sha256", "Signed content pack OCI/mirror"))
    t_tmc = p.card(34, 444, 222, 76, "devops", "GitOps / Tanzu Mission Ctrl", ("Kustomize overlays/tanzu-prod", "deploy-tanzu.sh (diff -> apply)"))
    p.box(34, 540, 222, 320,
          "<b>Tanzu Security Posture</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "- Pod Security Admission: <b>restricted</b><br>"
          "- <code>runAsNonRoot: true</code><br>"
          "- <code>readOnlyRootFilesystem: true</code><br>"
          "- <code>capabilities.drop: [ALL]</code><br>"
          "- <code>seccompProfile: RuntimeDefault</code><br>"
          "- <code>automountServiceAccountToken: false</code><br>"
          "- <code>strategy: Recreate</code> on 1..1 SQLite WAL deployments<br>"
          "- Velero scheduled PVC snapshots"
          "</font>", fill=PAPER)

    # Centre: VMware vSphere 8 + Tanzu Workload Cluster
    p.zone(294, 82, 792, 796, "VMware vSphere 8 + Tanzu Kubernetes Grid (TKG) Workload Cluster", "Namespace: bower-system (PSA restricted) | Antrea / NSX-T CNI | vSAN CSI", colours=Z_TANZU, icon="avs")

    # Tanzu System Packages strip
    p.zone(312, 146, 756, 134, "Tanzu Standard Packages (tanzu-system-ingress & cert-manager)", "Declarative ingress TLS and internal corporate PKI certificate rotation", colours=Z_ZONE)
    contour = p.card(328, 202, 354, 64, "appgw", "Contour Envoy Ingress (HTTPProxy)", ("projectcontour.io/v1 | TLS 1.2+ | HSTS & X-Frame-Options",))
    certmgr = p.card(700, 202, 352, 64, "keys", "cert-manager (corp-pki-issuer)", ("Auto-issues bower-console-tls & bower-collector-tls ECDSA",))

    # Namespace bower-system
    p.zone(312, 298, 756, 370, "Namespace: bower-system (Default-Deny NetworkPolicy + Explicit Allow Rules)", "deploy/on-prem/vmware-tanzu/base/ + overlays/tanzu-prod/", colours=Z_AZ, icon="k8s")
    k_web = p.card(328, 360, 224, 96, "worker", "bower-web (2 Replicas HA)", ("UID 101 | Service :8080", "Runtime /config.js ConfigMap", "Ingress ONLY from Contour NS"))
    k_api = p.card(574, 360, 232, 96, "worker", "bower-management-api (1..1)", ("UID 1654 | Service :4320", "Strategy: Recreate (WAL safe)", "Ingress ONLY from web & col"))
    k_col = p.card(828, 360, 224, 96, "worker", "bower-collector (1..1)", ("UID 1654 | Service TLS :4319", "Strategy: Recreate (WAL safe)", "Ingress ONLY bower.io/producer"))
    k_np = p.card(328, 476, 352, 76, "netpol", "NSX-T / Antrea NetworkPolicies", ("default-deny-all + 3 explicit allow policies", "Egress strictly DNS :53, API :4320, HTTPS :443"))
    k_sec = p.card(700, 476, 352, 76, "keyvault", "External Secrets / Vault CSI", ("bower-ingest-secret (0440), harbor-bower-pull", "bower-producer-scopes ConfigMap ('[]' default)"))
    p.box(328, 568, 724, 84,
          "<b>SQLite WAL Single-Writer Discipline on vSAN:</b> "
          f'<font color="{MUTED}">Both <code>bower-management-api</code> and <code>bower-collector</code> pin <code>replicas: 1</code> with <code>strategy: Recreate</code> on <code>ReadWriteOnce</code> vSAN PVCs so two pods never open the same SQLite WAL database simultaneously during rolling upgrades.</font>',
          fill=Z_AMBER[0], stroke=Z_AMBER[1])

    # vSAN Storage Layer
    p.zone(312, 686, 756, 174, "vSphere CSI + vSAN Storage Layer (StorageClass: vsan-default-storage-policy)", "Block-backed ReadWriteOnce volumes with FTT=1 raid protection & Velero backup", colours=Z_ONPREM, icon="storage")
    pvc_m = p.card(328, 748, 352, 92, "storage", "PVC: bower-management-data (10 GiB RWO)", ("Mounted /var/lib/bower-management (fsGroup 1654)", "Encrypted vSAN datastore | Velero pre-backup hook"))
    pvc_c = p.card(700, 748, 352, 92, "storage", "PVC: bower-collector-data (20 GiB RWO)", ("Mounted /var/lib/bower (fsGroup 1654)", "BOWER_QUEUE_MAX_BYTES=5GiB (headroom formula)"))

    # Right: Azure Cloud & Egress
    p.zone(1110, 82, 290, 796, "Egress & Microsoft Azure", "Outbound HTTPS 443 / ExpressRoute", colours=Z_AZ, icon="sentinel")
    t_eg = p.card(1126, 152, 258, 82, "firewall", "NSX-T Tier-0 / Egress Proxy", ("Allowlist Azure Monitor DCE,", "Entra ID & optional Arc/Relay"))
    t_ent = p.card(1126, 258, 258, 82, "entra", "Microsoft Entra ID", ("OIDC JWT validation & RBAC", "Workload Identity / Cert SP"))
    t_dce = p.card(1126, 364, 258, 86, "pipeline", "Azure Monitor DCE / DCR", ("Custom-BowerSecurity stream", "AMPLS Private Link or HTTPS"))
    t_snt = p.card(1126, 474, 258, 86, "sentinel", "Microsoft Sentinel", ("BowerSecurity_CL table", "Signed KQL delivery proof"))
    t_arc = p.card(1126, 584, 258, 82, "arc", "Optional Azure Arc K8s", ("Federated Workload Identity", "for secretless DCR ingestion"))
    p.box(1126, 690, 258, 168,
          "<b>Verification</b><br>"
          f'<font style="font-size:10.5px" color="{MUTED}">'
          "Run <code>verify-tanzu.sh</code> to confirm:<br>"
          "- PSA restricted enforced<br>"
          "- vSAN PVCs Bound<br>"
          "- 4+ NetworkPolicies active<br>"
          "- Contour HTTPProxy valid"
          "</font>", fill="#ffffff")

    p.flow(t_ops, contour, "HTTPS 443", SYNC, exit=(1, 0.5), entry=(0, 0.5), points=[(282, 185), (282, 234)])
    p.flow(contour, k_web, "HTTP :8080", SYNC, exit=(0.32, 1), entry=(0.5, 0), off=(42, 18))
    p.flow(k_web, k_api, "/api/*", SYNC, exit=(1, 0.5), entry=(0, 0.5))
    p.flow(t_prd, k_col, "TLS 4319", ASYNC, exit=(1, 0.5), entry=(0, 0.25), points=[(280, 280), (280, 290), (814, 290), (814, 384)])
    p.flow(certmgr, contour, "TLS Secret", SEC, kind="dashed", exit=(0, 0.5), entry=(1, 0.5))
    p.flow(k_api, pvc_m, "RWO Mount", DATA, exit=(0.5, 1), entry=(0.5, 0), points=[(690, 466), (318, 466), (318, 676), (504, 676)], pos=0.55)
    p.flow(k_col, pvc_c, "RWO Mount", DATA, exit=(1, 0.85), entry=(0.8, 0), points=[(1062, 442), (1062, 676), (982, 676)], pos=0.6)
    p.flow(k_col, t_eg, "Logs Ingestion", OK, exit=(1, 0.4), entry=(0, 0.5), points=[(1096, 398), (1096, 193)], pos=-0.2)
    p.flow(t_eg, t_dce, "HTTPS 443", OK, exit=(0, 0.8), entry=(0, 0.5), points=[(1114, 218), (1114, 407)], off=(-18, 0))
    p.flow(t_dce, t_snt, "BowerSecurity_CL", OK, exit=(0.5, 1), entry=(0.5, 0))
    return p


def main():
    pages = [
        page_onprem_hybrid(),
        page_rhel(),
        page_tanzu(),
    ]
    doc = '<mxfile host="app.diagrams.net" agent="build_drawio.py">' + "".join(p.xml() for p in pages) + "</mxfile>\n"
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(doc)
    print(f"Wrote {OUT} ({len(pages)} pages)")


if __name__ == "__main__":
    main()
