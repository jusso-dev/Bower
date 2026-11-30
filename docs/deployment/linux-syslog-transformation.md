# Transforming Linux syslog with Bower

Use this guide when you have a fleet of Linux machines producing syslog (or journald /
`/var/log/auth.log` / `/var/log/secure`) and you want to **parse, transform, redact, and
select** only high-value security signal into Microsoft Sentinel's `BowerSecurity_CL` table
without shipping raw text logs into Azure or running arbitrary JavaScript pipelines.

For why teams choose Bower over raw AMA forwarding or Cribl for this workflow, see
[Why Bower](../getting-started/why-bower.md). For the underlying ACSC ISM and Microsoft
Sentinel controls, see [ACSC and Microsoft logging best practices](../security/logging-best-practices.md).

## Choose your Linux architecture and agent

Bower supports two deployment patterns for Linux machines. Pick the one that matches your
network boundaries and agent footprint:

```mermaid
flowchart LR
    subgraph Fleet["Linux machines (no extra agent needed)"]
        L1["rsyslog (omrelp + mTLS)<br/>or syslog-ng (RFC 5424 TLS)"]
    end
    subgraph Gateway["Bower Collector (Privacy & Transform Gateway)"]
        S["Syslog / RELP listener<br/>(BOWER_SYSLOG_CONFIG)"]
        P["Signed Pack<br/>linux-syslog-security<br/>(transforms + Sigma)"]
        R["Privacy Engine +<br/>Default-Deny Policy"]
        Q[(SQLite WAL Queue<br/>Hash-Chained Ledger)]
        S --> P --> R --> Q
    end
    subgraph Sentinel["Microsoft Sentinel"]
        API["Logs Ingestion API<br/>(kind: Direct DCR)"]
        T["BowerSecurity_CL"]
        E["bower evidence run<br/>(read-only verifier)"]
        API --> T
        E -. canary query .-> T
    end
    L1 --> S
    Q --> API
```

### Option 1: Centralised Bower syslog gateway (recommended for Linux fleets)

- **Linux host agent:** Your existing Linux syslog daemon—**`rsyslog` with `omrelp` over mutual TLS** (recommended: acknowledged delivery after durable commit) or **`syslog-ng` over RFC 5424 TLS**. No extra agent binary is required on each Linux server.
- **Bower role:** One or more hardened Bower Collector VMs/containers run `BOWER_SYSLOG_CONFIG` with the signed **`linux-syslog-security`** pack.
- **What gets transformed:** Raw `sshd` / `sshd-session`, `sudo`, and shadow-utils (`useradd`, `usermod`, `userdel`, `groupadd`, `groupdel`, `gpasswd`) syslog lines are transformed deterministically into typed semantic events, usernames are pseudonymised with HMAC, accidental secrets or Australian identifiers (e.g. TFNs in a `sudo` command) are redacted before persistence, and all unmatched noise is dropped.
- **Delivery to Sentinel:** `BOWER_OUTPUT=azure-logs-ingestion` using Managed Identity, Azure Arc, or Workload Identity (no client secrets).

### Option 2: Per-host Bower collector (local journald or file tail)

- **Linux host agent:** Install the Bower deb/rpm package ([Linux and Windows packages](installers.md)) directly on each Linux host as a least-privilege `bower` service account.
- **Collection path:**
  - Read `systemd-journald` directly with `Bower.Source.Journald` (`systemd-journal` group, no root) + signed pack **`linux-journald-ssh`** ([systemd journald](journald-source.md)).
  - Or tail `/var/log/auth.log` / `/var/log/secure` with `BOWER_FILE_CONFIG` (no wildcards, `O_NOFOLLOW`, rotation-safe cursors) + signed pack **`linux-authlog-ssh`** ([Local files](file-tail-source.md)).
- **Delivery to Sentinel:** Either direct `BOWER_OUTPUT=azure-logs-ingestion`, or `BOWER_OUTPUT=ama-syslog` if the server already runs Azure Monitor Agent and you want AMA's managed identity to handle upload ([Quick start: Azure Monitor Agent](../getting-started/azure-monitor-agent.md)).

## Linux starter packs compared

Bower ships four signed-ready starter packs for Linux security telemetry. Every pack
bundles its policies, privacy profile, bounded transform parsers, Sigma detections (where
applicable), DCR template, and sample corpus—and cannot be signed if any sample fails.

| Pack | Linux agent / input source | Security events transformed | Privacy & detections included | When to pick it |
| --- | --- | --- | --- | --- |
| [`linux-syslog-security`](../../packs/linux-syslog-security) | **`rsyslog` (`omrelp`/TLS) or `syslog-ng` (TLS)** → `BOWER_SYSLOG_CONFIG` | **3 parsers:**<br/>`0`: `sshd`/`sshd-session` failed & accepted auth (`ISM-1895`)<br/>`1`: `sudo` commands & denials (`ISM-1509`)<br/>`2`: `useradd`/`usermod`/`userdel`/`groupadd`/`groupdel`/`gpasswd` (`ISM-1650`) | Default AU redaction + HMAC `actor.username`; local Sigma rules for SSH failures (`T1110`), `sudo` denials (`T1548.003`), and privileged group adds (`T1098`) | **Best starting point** for transforming syslog from Linux fleets (`ISM-1977`). |
| [`linux-journald-ssh`](../../packs/linux-journald-ssh) | **Local `systemd-journald`** (`Bower.Source.Journald` or `journalctl -o json`) | `sshd` authentication failures (`authentication_failure`) | Default AU redaction + HMAC `actor.username`; drops `MESSAGE` and other raw fields | Per-host collectors reading directly from systemd journald without rsyslog. |
| [`linux-authlog-ssh`](../../packs/linux-authlog-ssh) | **Local file tail** (`BOWER_FILE_CONFIG` on `/var/log/auth.log` or `/var/log/secure`) | `sshd`/`sshd-session` authentication failures (`authentication_failure`) with strict injection-resistant grammar | Default AU redaction + HMAC `actor.username`; drops line, hostname and file path | Per-host collectors tailing plain-text auth logs with logrotate-safe cursors. |
| [`linux-ssh-gateway`](../../packs/linux-ssh-gateway) | **Pre-normalised JSON** (`POST /v1/packs/...` or Docker sidecar) | `sshd`/PAM authentication failures (`authentication_failure`) | Default AU redaction + HMAC `actor.username`; SSH failure detection (`T1110`) | Containers or gateways already emitting structured JSON records. |

## Step-by-step: Transform Linux syslog with `linux-syslog-security`

The walkthrough below sets up a centralised Bower Collector receiving Linux syslog over
**RELP + mutual TLS** (or RFC 5424 TLS) and transforming `sshd`, `sudo`, and account
management events into `BowerSecurity_CL`.

### 1. Generate a signing key and build the signed pack

Never load an unsigned pack. On a secured build/admin machine:

```bash
bower keys generate --out-dir ./keys
bower pack build packs/linux-syslog-security \
  --key ./keys/bower-signing.key.pem \
  --out ./artifacts/packs
bower pack verify ./artifacts/packs/linux-syslog-security-1.0.0.bowerpack \
  --trusted-key ./keys/bower-signing.pub.pem
bower pack test ./artifacts/packs/linux-syslog-security-1.0.0.bowerpack \
  --trusted-key ./keys/bower-signing.pub.pem
```

`bower pack build` runs every positive, negative, spoofing, and privacy redaction sample in
[`packs/linux-syslog-security/samples/linux-syslog.jsonl`](../../packs/linux-syslog-security/samples/linux-syslog.jsonl)
before signing—including proving that an Australian TFN accidentally passed on a `sudo`
command line is redacted before persistence and that raw `CRON` or `sshd` noise lines are
rejected.

Distribute `linux-syslog-security-1.0.0.bowerpack` and `bower-signing.pub.pem` (never the
private key) to `/etc/bower/packs/` and `/etc/bower/keys/` on the collector host.

### 2. Create the HMAC pseudonymisation key and syslog listener config

Create a 32-byte base64 HMAC key for pseudonymising `actor.username`:

```bash
sudo install -d -m 0750 -o root -g bower /etc/bower/secrets /etc/bower/syslog /etc/bower/packs /etc/bower/keys
openssl rand -base64 32 | sudo tee /etc/bower/secrets/bower-hmac.key >/dev/null
sudo chown root:bower /etc/bower/secrets/bower-hmac.key
sudo chmod 0640 /etc/bower/secrets/bower-hmac.key
```

Copy the starter RELP listener configuration from
[`examples/linux-syslog/syslog-source-relp.json`](../../examples/linux-syslog/syslog-source-relp.json)
to `/etc/bower/syslog.json` (or use
[`examples/linux-syslog/syslog-source-tls.json`](../../examples/linux-syslog/syslog-source-tls.json)
for plain RFC 5424 TLS on port `6514`):

```json
{
  "apiVersion": "bower.security/v1",
  "kind": "SyslogSource",
  "listeners": [
    {
      "id": "linux-security-relp",
      "protocol": "relp",
      "address": "0.0.0.0",
      "port": 20514,
      "allowedSenders": ["192.0.2.0/24"],
      "idleTimeoutSeconds": 0,
      "frameTimeoutSeconds": 60,
      "handshakeStartTimeoutSeconds": 60,
      "maximumConnections": 128,
      "tls": {
        "certificateFile": "/etc/bower/syslog/server.pem",
        "privateKeyFile": "/etc/bower/syslog/server-key.pem",
        "clientCertificateAuthorityFile": "/etc/bower/syslog/senders-ca.pem"
      },
      "routes": [
        { "appName": "sshd", "pack": "linux-syslog-security", "parser": 0 },
        { "appName": "sshd-session", "pack": "linux-syslog-security", "parser": 0 },
        { "appName": "sudo", "pack": "linux-syslog-security", "parser": 1 },
        { "appName": "useradd", "pack": "linux-syslog-security", "parser": 2 },
        { "appName": "usermod", "pack": "linux-syslog-security", "parser": 2 },
        { "appName": "userdel", "pack": "linux-syslog-security", "parser": 2 },
        { "appName": "groupadd", "pack": "linux-syslog-security", "parser": 2 },
        { "appName": "groupdel", "pack": "linux-syslog-security", "parser": 2 },
        { "appName": "gpasswd", "pack": "linux-syslog-security", "parser": 2 }
      ]
    }
  ]
}
```

Replace `allowedSenders` with your Linux subnet CIDRs or host IPs, and place your server
certificate, private key, and sender CA bundle in `/etc/bower/syslog/`. For certificate
rotation without restart and CRL checking, see [Syslog source](syslog-source.md#configure).

Configure `/etc/bower/bower.env` on the collector:

```bash
BOWER_PACKS=/etc/bower/packs/linux-syslog-security-1.0.0.bowerpack
BOWER_PACK_TRUSTED_KEYS=/etc/bower/keys/bower-signing.pub.pem
BOWER_PRIVACY_HMAC_KEY_FILE=/etc/bower/secrets/bower-hmac.key
BOWER_PRIVACY_HMAC_KEY_ID=linux-syslog-k1
BOWER_SYSLOG_CONFIG=/etc/bower/syslog.json
BOWER_OUTPUT=azure-logs-ingestion
# Configure your Sentinel DCR endpoint, immutable rule ID, and stream name:
# See docs/deployment/logs-ingestion-api.md
```

Restart the collector (`sudo systemctl restart bower`) and confirm it started cleanly.

### 3. Configure the Linux agent (`rsyslog` or `syslog-ng`)

#### Recommended: Linux `rsyslog` with `omrelp` + mutual TLS

Install `rsyslog-relp` (`sudo apt install rsyslog-relp` on Debian/Ubuntu, or
`sudo dnf install rsyslog-relp` on RHEL/Rocky/AlmaLinux). Place the collector CA and sender
client certificate in `/etc/pki/bower/`, then install
[`examples/linux-syslog/rsyslog-relp-client.conf`](../../examples/linux-syslog/rsyslog-relp-client.conf)
at `/etc/rsyslog.d/60-bower-linux-security.conf`:

```text
global(maxMessageSize="64k")
module(load="omrelp")
main_queue(queue.timeoutEnqueue="86400000")

ruleset(name="bower_linux_security") {
  action(
    name="bower_relp"
    type="omrelp"
    target="bower-collector.example.internal"
    port="20514"
    template="RSYSLOG_SyslogProtocol23Format"
    tls="on"
    tls.cacert="/etc/pki/bower/collector-ca.pem"
    tls.mycert="/etc/pki/bower/sender.pem"
    tls.myprivkey="/etc/pki/bower/sender-key.pem"
    tls.authmode="name"
    tls.permittedpeer=["bower-collector.example.internal"]
    windowSize="128"
    timeout="90"
    conn.timeout="10"
    rebindInterval="0"
    queue.type="LinkedList"
    queue.filename="bower_linux_security"
    queue.saveOnShutdown="on"
    queue.size="200000"
    queue.highWatermark="150000"
    queue.lowWatermark="100000"
    queue.maxDiskSpace="2g"
    queue.timeoutEnqueue="86400000"
    queue.discardMark="200000"
    queue.discardSeverity="8"
    queue.checkpointInterval="100"
    action.resumeRetryCount="-1"
    action.resumeInterval="5"
    action.reportSuspension="on"
  )
}

if $programname == ['sshd', 'sshd-session', 'sudo', 'useradd', 'usermod', 'userdel', 'groupadd', 'groupdel', 'gpasswd'] then {
  call bower_linux_security
}
```

Validate and restart:

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
```

:::tip[Using the Management Console?]
In **Sources → Syslog**, select **RELP over TLS (acknowledged delivery for Linux rsyslog)**
and pack `linux-syslog-security` to generate an approved, four-eyes-reviewed `syslog.json`
and matching `rsyslog` `omrelp` snippet automatically.
:::

#### Alternative: Linux `syslog-ng` over RFC 5424 TLS

`syslog-ng` does not ship a RELP output; use RFC 5424 over TLS (`TCP/6514`) with a reliable
disk buffer. Copy
[`examples/linux-syslog/syslog-ng-tls-client.conf`](../../examples/linux-syslog/syslog-ng-tls-client.conf)
to `/etc/syslog-ng/conf.d/60-bower-linux-security.conf`, validate with
`syslog-ng --syntax-only`, and reload `syslog-ng`.

### 4. Inspect transformed events and prove Sentinel arrival

1. **Watch redacted, transformed events live on the collector:**
   ```bash
   bower tap --source syslog
   bower top
   ```
   You will see only post-redaction semantic envelopes (`linux_ssh_authentication`,
   `linux_privilege_escalation`, `linux_account_management`) with HMAC-pseudonymised
   usernames and zero raw syslog lines.
2. **Check listener counters via `/v1/status`:**
   Confirm `relpAcknowledged`, `queued`, `notSelected` (noise lines dropped safely), and
   `rejected` match expectations.
3. **Run preflight and Sentinel arrival proof:**
   ```bash
   bower doctor
   bower evidence run --collector-url http://127.0.0.1:4319
   ```
4. **Query deduplicated Linux syslog events in Microsoft Sentinel (Defender portal):**
   ```kusto
   BowerSecurityEvents
   | where ApplicationName == "linux-syslog"
   | project TimeGenerated, EventType, EventAction, EventResult,
             EventOutcomeReason, ActorUsername, SourceIpAddress,
             TargetName, Labels
   | order by TimeGenerated desc
   ```

## Extending transforms for your own Linux daemons

Need to transform another Linux syslog source (such as `nftables`, `auditd`, `haproxy`,
`nginx`, or `systemd`)?

1. Copy [`packs/linux-syslog-security`](../../packs/linux-syslog-security) as a starting
   template or add a new numbered parser under `parsers/` (for example `03-nftables-syslog.json`).
2. Write bounded, linear-time `regex_extract` and `lookup` statements using the
   [transform language reference](../developer-integration/transform-language.md). Bower's
   validator checks static sensitivity flow, field caps, and step budgets at build time.
3. Add a matching default-deny policy in `policies/` and (optionally) Sigma detections in
   `detections/`.
4. Add positive, negative, privacy (`mustNotContain`), `expectFields`, and adversarial
   samples to `samples/`.
5. Build, test, and inspect the population diff before rolling out:
   ```bash
   bower pack build ./my-linux-pack --key ./keys/bower-signing.key.pem --out ./artifacts/packs
   bower pack test ./artifacts/packs/my-linux-pack-1.0.0.bowerpack --trusted-key ./keys/bower-signing.pub.pem
   bower pack diff ./old.bowerpack ./artifacts/packs/my-linux-pack-1.0.0.bowerpack --trusted-key ./keys/bower-signing.pub.pem
   ```

## Related guides

- [Syslog source reference](syslog-source.md) — protocol limits, CRL checking, RELP semantics, and residual risks.
- [01 — Reliable firewall syslog delivery](../production-readiness/01-syslog-delivery-reliability.md) — measured RELP vs plain TLS recovery results on Linux.
- [Syslog vendor guides](syslog-vendors.md) — rsyslog, syslog-ng, PAN-OS, FortiGate, and Cisco forwarding configs.
- [Transform language reference](../developer-integration/transform-language.md) — full grammar, functions, limits, and error codes.
- [Bower Packs](packs.md) — signing, verification, `expectFields`, and CI JUnit test reports.
