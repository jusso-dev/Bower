# Bower

[Documentation](https://jusso-dev.github.io/Bower/) · [Get started](https://jusso-dev.github.io/Bower/getting-started/) · [Send app logs](https://jusso-dev.github.io/Bower/getting-started/send-app-logs/) · [High-value log examples](https://jusso-dev.github.io/Bower/developer-integration/high-value-examples/) · [Tour the console](https://jusso-dev.github.io/Bower/guides/console-tour/)

![Bower turns scattered application noise into trusted security signal through Collect, Select, Arrange, Deliver and Prove](docs/images/bower-readme-hero.png)

> Bower helps security teams collect meaningful security events from custom
> applications and legacy products that do not integrate cleanly with Microsoft
> Sentinel.
>
> Inspired by the Australian bowerbird, Bower deliberately selects and arranges
> valuable security signals rather than forwarding every available log.
>
> It filters low-value noise, runs a deterministic **Privacy & Secret Protection
> Engine** (Australian-regulated identifiers first), validates and redacts
> records, reliably buffers events, and delivers them through Azure Monitor
> Agent-compatible files or the Azure Monitor Logs Ingestion API.
>
> Developers can use the Bower SDK and generated AGENTS.md instructions to
> instrument security-relevant actions consistently without needing to understand
> Sentinel ingestion internals.

**Turn application security events into selected signal, with privacy controls
applied before persistence and forwarding.**

## Start with what you're trying to do

| I'm trying to… | Start here |
|---|---|
| **Send high-value security logs from my app** (5-minute local quick start) | [Send high-value security logs from your app](docs/getting-started/send-app-logs.md) |
| **See concrete examples of high-value events** (JSON, C#, Node, Python & what not to send) | [High-value security log examples](docs/developer-integration/high-value-examples.md) |
| **Prove an event actually arrived in Microsoft Sentinel** | [Your first verified event](docs/getting-started/first-event.md) |
| **Transform Linux `sshd`/`sudo` syslog for Sentinel** | [Transform Linux syslog](docs/deployment/linux-syslog-transformation.md) |
| **Pick the right deployment path** (Linux, Windows, containers, AWS, GCP, AMA, relays) | [Choose a deployment](docs/getting-started/deployment.md) |
| **Compare Bower with AMA, Cribl or Elastic** | [Why Bower](docs/getting-started/why-bower.md) |

## Part of the Microsoft security logging stack

1. **[microsoft-security-logging-guide](https://github.com/jusso-dev/microsoft-security-logging-guide):** What to log: practical, product-by-product guidance on getting high-value security logs from Microsoft products into Microsoft Sentinel and Microsoft Defender XDR.
2. **[soc-ready-logging](https://github.com/jusso-dev/soc-ready-logging):** How to instrument custom applications: OWASP and ACSC ISM schemas, CLI validators, language wrappers, starter detections, and AI agent skills for high-value, low-noise security logging.
3. **[Bower](https://github.com/jusso-dev/Bower)** *(you are here)*: How to normalise, redact, and ship logs: self-hosted security telemetry normaliser and Australian privacy gateway with default-deny selection, host-side PII redaction, tamper-evident buffering, and signed Sentinel arrival proof.
4. **Operate on the logs in Microsoft Defender XDR and Microsoft Sentinel:**
   - **[blueboard](https://github.com/jusso-dev/blueboard):** Shared board where AI agents and SOC analysts work incidents together across Microsoft Defender XDR and Microsoft Sentinel, with human-approved containment and eradication.
   - **[crosswire](https://github.com/jusso-dev/crosswire):** Open-source SOC kit for GitHub Copilot and Squad agents that hunt in Microsoft Defender XDR and Microsoft Sentinel, cross-compare threat intelligence, and propose gated responses for human approval.

## Why Bower

Azure Monitor Agent, Elastic Agent and Cribl Stream move logs. Bower makes a narrower
scope: **approved semantic security events, configured host-side redaction, durable
delivery accounting, and destination-query evidence when verification is run.**
Local tests do not prove tenant delivery or complete detection of arbitrary secrets.

| | Bower | Typical alternative |
|---|---|---|
| **Proof of arrival** | `bower evidence run` can query a canary in Sentinel and sign the observed result; unrelated privacy, retention and regulatory dimensions remain `not-assessed` without separate evidence | AMA, Elastic and Cribl stop at "the API accepted it"; checking Sentinel is manual |
| **Redaction before data leaves the host** | Deterministic engine with checksum-validated TFN, Medicare, IHI, ABN/ACN and cards, pattern-matched CRN and secrets; runs before anything is stored; any failure quarantines | DCR transformations redact in Azure after transfer; Elastic's redact processor runs in Elasticsearch on a paid licence; ML-based detectors elsewhere |
| **Default deny** | Only event types an approved, versioned policy names are kept; everything else is rejected and explained | Forward everything configured, then filter |
| **Delivery accounting** | Durable queue with acknowledged retention, bounded destination outages, retained dead letters and audited replay; SDK acceptance is memory-only until collector acceptance; preflight and DCR drift checks | Azure truncates and drops rows without a per-record error |
| **Tamper evidence** | Hash-chained queue ledger, head witnessed by the management plane | Not offered at the collector |
| **Signed content** | Packs (policy, privacy profile, parsers, detections, samples, DCR) are signed, hash-pinned and tested before signing | Unsigned community content |
| **AWS and Google Cloud, same contract** | GuardDuty, Security Hub, high-value CloudTrail, Security Command Center and admin audit logs arrive as the same semantic events through the same redaction and policy; cloud queues are acknowledged only after the collector accepts, with no stored cloud keys and Australian region pinning | Per-cloud connectors that forward everything, or polling with stored access keys |
| **Zero-secret Managed Identity (MSI)** | Uses Azure VM / Azure Arc Managed Identity by default (`BOWER_AZURE_CREDENTIAL=managed-identity`) with single-DCR RBAC (`deploy/bicep/main.bicep`) and 1-command `bower init linux-syslog` setup (zero client secrets, zero TLS certs in local loopback RELP mode) | AMA uses MSI too, but forwards raw unredacted logs off-host; Cribl typically uses Entra client secrets and manual DCRs |
| **Sovereignty** | Self-hosted, region checks for Australian endpoints, no data leaves your tenant except to your Sentinel | Hosted control planes; Sentinel processes Australian workspace data in a US region |

The comparison reflects vendor documentation reviewed in October 2026; see
[Why Bower (vs AMA, Cribl, and Elastic)](docs/getting-started/why-bower.md) for a
detailed decision guide, [ACSC and Microsoft logging best practices](docs/security/logging-best-practices.md)
for ISM / Essential Eight / Sentinel alignment,
[Transforming Linux syslog with Bower](docs/deployment/linux-syslog-transformation.md)
for Linux `rsyslog`/`syslog-ng` agents and the signed `linux-syslog-security` starter pack,
and the [competitive analysis](docs/research/competitive-analysis-2026-10.md) for sources
and caveats.

![Bower management console fleet posture: collector, pending, unhealthy, stale and queued counts with an exceptions table and source coverage](docs/images/bower-management-overview.png)

*The management console with synthetic preview data. Walkthrough below.*

Bower follows **Collect → Select → Arrange → Deliver → Prove**. It is a
self-hosted security telemetry privacy gateway, not a generic log shipper, APM
platform, SIEM, or replacement for Azure Monitor Agent.

### Australian privacy focus

Bower is built for Australian security operations. Before any event is
persisted or forwarded, the **Privacy & Secret Protection Engine** inspects
every string and number value, and every property name, with deterministic pattern matching, checksum validation and
policy actions (no AI at runtime):

| Australian identifiers | Validation |
|---|---|
| Tax File Numbers (TFN) | ATO 8/9-digit checksum; default masked to last 4 digits |
| Centrelink CRN | Pattern only (9 digits + letter; no published check algorithm, so never reported as validated) |
| Medicare numbers | Official check digit + issue number |
| Individual Healthcare Identifiers (IHI) | `800360…` + Luhn |
| ABN / ACN | Mod-89 / company check digit |
| Passport, driver licence (state formats), DVA | Format + context |

Also covered: payment cards (Luhn), BSB/account, IBAN/SWIFT/PayID; email and
Australian/international phone numbers; cloud credentials (AWS, Azure, Entra,
GCP), JWT/OAuth, common API keys; PEM/SSH/PGP keys; optional protective security
markings (OFFICIAL through TOP SECRET).

Configurable actions per detector: Allow, Remove, Replace, Mask, SHA-256, HMAC,
Encrypt, AlertOnly. Events emit `privacy` metadata describing what was detected
and which action ran, **never** the original values.

Your own identifiers need no code: a **privacy profile** can add custom detectors
(custom redaction rules) and secret field names, tested on load and reviewed and
rolled out from the management console. See [privacy profiles and custom redaction
rules](#privacy-profiles-and-custom-redaction-rules).

**Security team notification:** high-risk findings (regulated AU identifiers,
secrets, crypto material, payment cards, field-name secrets) also enqueue a
first-class semantic event `sensitive_data_detected` (`privacy-control`) so the
SOC can alert in Sentinel/SIEM. Routine email/phone masking alone does not fire
that event (noise control). Original values are never included on the alert.

Full catalogue, policy configuration, SOC event shape and extension points:
[Privacy & Secret Protection Engine](docs/privacy/privacy-secret-engine.md).

> [!WARNING]
> Bower cannot make inaccurate application events trustworthy. Applications must
> emit semantic events at authoritative points in their workflows. Never send
> passwords, credentials, tokens, cookies, unrestricted bodies, or file contents.

## Project status

**Pre-alpha foundation. Not production-ready.** Current code implements typed
contracts, bounded SDK buffering, local HTTP collection, the Australian-first
Privacy & Secret Protection Engine (pre-persistence), deterministic default-deny
policy evaluation, SQLite WAL queue and deduplication, retry/dead-letter
transitions, AMA spool output, real Azure Monitor Logs Ingestion SDK output,
Entra-protected fleet management and approval UI, Sentinel query-verified evidence
bundles, signed packs, DCR generation and drift checks, a tamper-evident queue
ledger, per-key suppression with summary events, selection metrics, source silence
detection, policy population diff, a ledger-verified long-term archive with replay,
CLI tooling, schemas and deployment examples.

Production readiness is tracked against a specific deployment and release artefact,
not feature count. The first candidate is the C# Windows WEC and TLS firewall
syslog path to Microsoft Sentinel. See the
[production readiness gates](docs/operations/production-readiness.md) for current
evidence, unresolved blockers and the validation required before this status changes.
The [1 November candidate evidence](docs/evidence/ws6-20261101-final/README.md)
records completed final tests and verified session cleanup. The idle schedule
reconciled all 6,300 native, queue and Sentinel identities with zero missing,
extra or duplicate rows. Native completeness still failed for forced collector
kill (21 missing of 6,000), TCP reset (4 of 1,200), and combined collector stop /
sender reboot (2 of 600). Every admitted identity in those phases reached Sentinel.
Plain TCP/TLS has no durable application acknowledgement; a crash-lossless
deployment needs qualified source retention and replay or an acknowledged delivery
path. These retained failures and deferred release signing leave production
qualification incomplete.
The [live Sentinel qualification](docs/evidence/sentinel-native-20261030/README.md)
adds destination-query evidence from packaged Windows WEC and firewall collectors,
including process-crash and Windows reboot recovery. It also records a real syslog
loss before durable acceptance and a tested sender reconnect mitigation.
The [native pilot campaign](docs/evidence/pilot-native-20261030/README.md) now measures
10 events/sec per collector, 100/sec bursts for 60 seconds and a real one-hour
destination outage. Both final campaigns reconcile all 59,400 distinct native
events in Sentinel; firewall/WEC backlog drain took 48.5/55.8 seconds. Four Windows
replayed rows fail the retained strict zero-duplicate check. Two failed firewall
attempts remain documented; the final persistent-connection profile had no measured
source loss. Signed release installation, populated upgrades and remaining
operational gates are still open. This evidence does not certify the whole platform
for production.

![Recorded native WEC and firewall pilot qualification](docs/evidence/pilot-native-20261030/report.png)

## Architecture

```mermaid
flowchart LR
    A[Application or source] --> B[Candidate event]
    B --> C["Privacy & Secret Protection Engine"]
    C --> D[Schema validation]
    D --> E[Deterministic value policy]
    E -->|reject/quarantine| F[Decision evidence]
    E -->|accept| G[(SQLite durable queue)]
    G --> H[AMA JSONL spool]
    G --> I[Azure Logs Ingestion API]
    H --> J[Microsoft Sentinel]
    I --> J
    J --> K[Canary query and evidence]
```

Full design: [architecture](docs/architecture/overview.md).

## Supported foundation

| Capability | Status |
|---|---|
| .NET runtime | .NET 11 STS (supported until 14 November 2028) |
| Windows | `win-x64`, `win-arm64` publishing configured by release workflow |
| Linux | `linux-x64`, `linux-arm64` publishing configured by release workflow |
| macOS | `osx-x64`, `osx-arm64` publishing configured by release workflow |
| Local collector HTTP | Implemented; loopback default; bearer-token ingest auth and rate limiting off-host |
| Privacy & Secret Protection Engine | Implemented; AU identifiers (TFN, CRN, Medicare, IHI, ABN/ACN, …), secrets, crypto; policy actions + metadata; high-risk findings emit `sensitive_data_detected` for SOC |
| Durable SQLite queue | Implemented; retention purge, undelivered-byte cap, attempt-limited dead-lettering, replay, tamper-evident ledger |
| Background jobs | In-process cron scheduler (`Bower.Jobs`) for retention, maintenance, heartbeat and staleness |
| AMA companion spool | Implemented |
| Logs Ingestion API | Real Azure SDK client implemented; tenant test required |
| Docker, systemd, Kubernetes | Baseline deployment assets |
| Native installers | deb, rpm and MSI (service as a least-privilege account) built in CI, Ansible role, offline bundles with a pre-seeded enrolment token; install-tested on Ubuntu, Rocky Linux 9 and Windows Server; unsigned until signing secrets are configured. [Installers](docs/deployment/installers.md) |
| Console container | Standalone nginx image configured at runtime (`Dockerfile.web`) |
| Docker sidecar | Read-only collection from opted-in containers' json-file logs (`Bower.Agent.Docker`) |
| Management UI and API | Fleet inventory, approval, health, audit, custom-log parser generation, privacy profile versioning with two-person review and signed assignment, and Entra app-role RBAC implemented |
| AI-assisted custom log parser generator | Deterministic local JSON, CSV, key/value and common-regex inference with OCSF/ASIM mappings and redacted preview |
| Windows Service | MSI installs the collector as the `Bower` service (`NT SERVICE\Bower`) |
| Microsoft cloud sources | Intune audit events and daily device compliance snapshots, Dataverse audit, Power Platform / Power Automate activity, and Entra provisioning pulled with least-privilege read permissions, durable checkpoints, retry and throttling handling; signed `microsoft-intune`, `microsoft-power-platform` and `microsoft-entra-provisioning` packs. [Details](docs/deployment/microsoft-cloud-sources.md) |
| SQL Server source | EF Core adapter library with durable keyset/overlap cursors; collector polling orchestration not yet wired |
| AWS security signal | GuardDuty, Security Hub and high-value CloudTrail via EventBridge → SQS, plus Bower events from CloudWatch Logs via Firehose → S3; CloudFormation, signed `aws-security` pack, `bower-cloud` agent with IAM-role credentials |
| Google Cloud security signal | Security Command Center findings and Admin Activity audit logs via Pub/Sub with Australian storage policy; Terraform, signed `gcp-security` pack, ADC / Workload Identity Federation (key files refused) |
| Windows Event Log source | Channel and event ID allow-list per signed pack parser, generated query, durable bookmarks in the queue database (C# collector on Windows; [details](docs/deployment/windows-event-log-source.md)) |
| Syslog & RELP source | RFC 5424/3164 over RELP + mTLS (acknowledged after durable commit), TLS, TCP and UDP routed into signed packs such as `linux-syslog-security` (SSH, `sudo`, account management). [Linux syslog guide](docs/deployment/linux-syslog-transformation.md) |
| File tail & journald sources | Local file tail (`BOWER_FILE_CONFIG`, rotation-safe cursors, `O_NOFOLLOW`, `linux-authlog-ssh`) and allow-listed `systemd-journald` (`linux-journald-ssh`) |
| Generic REST pull sources | Not implemented (Microsoft cloud pull sources for Intune, Dataverse, Power Platform and Entra provisioning are implemented via `BOWER_MICROSOFT_CONFIG`) |
| Sentinel query proof/evidence bundle | Implemented: canary + KQL arrival + retention + ISM/E8 mapping, signed (`bower evidence`); tenant test required |
| Signed Bower Packs | Implemented: policy, privacy profile, parsers (with an optional bounded, deterministic transform program that runs before redaction), detections, samples, DCR template; tested before signing |
| DCR generator, drift and doctor | Implemented: schema-driven ARM template, live/offline drift, ingestion preflight, region checks |
| Fleet controls | Per-producer revocable ingest tokens, desired-policy acknowledgement, inactivity suspension and reinstate |
| Queue integrity | Hash-chained ledger witnessed by management; dead-letter holding area with replay |
| Privacy profiles | YAML detector actions, custom detectors (custom redaction rules), secret field names, field rules, HMAC pseudonymisation with key ids, truncation, field-length cap; local file, signed pack or management console |
| Azure Functions collector | Native C# isolated worker (Flex Consumption): Entra-authenticated `/v1/events`, managed identity to Logs Ingestion; no durable queue; tenant test required |
| PowerShell modules | `Bower.Events`, `Bower.Management`, `Bower.Deployment` (plan-first), `Bower.Privacy` for PowerShell 7.4+ |

## Deploy to Microsoft Sentinel

Deploy Bower's `BowerSecurity_CL` table, Data Collection Endpoint, Data Collection Rule,
replay-safe KQL parsers (`BowerSecurityEvents`, `BowerSecurityEventsOfType`), scheduled
analytics rules (created disabled by default), and operations workbook into an existing
Log Analytics workspace:

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjusso-dev%2FBower%2Fmain%2Fdeploy%2Fsentinel%2Fazuredeploy.json)

The button deploys [`deploy/sentinel/azuredeploy.json`](deploy/sentinel/azuredeploy.json),
compiled from [`deploy/sentinel/deploy-to-azure.bicep`](deploy/sentinel/deploy-to-azure.bicep),
using `workspaceName` and `location` parameters for an existing workspace. All analytics
rules start disabled (`enableRules=false`) until validated against live workspace data.

Bower also ships a Microsoft Sentinel Content Hub V3 solution package under
[`Solutions/Bower/`](Solutions/Bower/README.md) (`Data/Solution_Bower.json`, 2 Parsers,
10 Analytic Rule templates, 6 Hunting Queries, 1 Workbook, 1 Data Connector definition,
and `Package/mainTemplate.json` with `Package/createUiDefinition.json`).

## Getting started

Requires the .NET 11 SDK (`11.0.100`, pinned in `global.json`) and Node.js 26 for
the console. Everything below runs locally with synthetic data.

### 1. Build and test

```bash
dotnet restore
dotnet build --configuration Release
dotnet test --configuration Release
```

### 2. Run a collector and send a canary event

For this isolated local demo, explicitly use one trust domain. Production collectors
should configure [producer identity scopes](docs/security/producer-scopes.md);
unscoped ingest is denied by default, including loopback.

```bash
BOWER_SINGLE_TRUST_DOMAIN=true \
BOWER_QUEUE_PATH=./artifacts/bower.db \
BOWER_POLICY_DIRECTORY=./policies/default \
BOWER_OUTPUT=ama-spool \
BOWER_AMA_SPOOL_PATH=./artifacts/spool \
dotnet run --project src/Bower.Collector
```

In another shell, emit a synthetic authentication failure and inspect the queue:

```bash
dotnet run --project src/Bower.Cli -- test emit
dotnet run --project src/Bower.Cli -- queue inspect --database ./artifacts/bower.db
curl -s http://127.0.0.1:4319/health          # {"status":"healthy"}
```

`test emit` prints the policy decision (`accept`, policy id, hash and score). The
event is redacted, queued, and written to `./artifacts/spool/ready/` as JSONL for
Azure Monitor Agent. Canary output proves local receipt, policy acceptance and
queue/output state only; it does not prove Sentinel queryability.

### 3. Expose the collector to other hosts

Any non-loopback listener requires a shared ingest token; the collector refuses to
start without one. Configure `BOWER_PRODUCER_SCOPES_FILE` before ingesting;
a valid token alone does not authorise an application, tenant or source.

```bash
export BOWER_INGEST_TOKEN="$(dotnet run --project src/Bower.Cli -- token generate)"
BOWER_LISTEN_URL=http://0.0.0.0:4319 dotnet run --project src/Bower.Collector

# Producers send it as a bearer token. The CLI reads BOWER_INGEST_TOKEN:
dotnet run --project src/Bower.Cli -- test emit --endpoint http://collector:4319
curl -s -H "Authorization: Bearer $BOWER_INGEST_TOKEN" http://127.0.0.1:4319/v1/status
```

In the SDK set `options.LocalCollector.IngestToken` from your secret store. For
containers, prefer `BOWER_INGEST_TOKEN_FILE` pointing at a mounted secret.

### 4. Run the management console with preview data

```bash
# Terminal 1: management API in explicit local-only development mode
ASPNETCORE_ENVIRONMENT=Development BOWER_AUTH_MODE=development \
BOWER_MANAGEMENT_DB_PATH=./artifacts/management.db \
dotnet run --project src/Bower.Management.Api

# Terminal 2: console on http://127.0.0.1:5173
cd ui/Bower.Management.Web
cp .env.example .env.local
# Edit .env.local: VITE_BOWER_AUTH_MODE=development (local development only)
npm ci
npm run dev

# Terminal 3: synthetic collectors, approvals, heartbeats and job reports
cd ui/Bower.Management.Web && npm run seed:preview
```

The seed script refuses to run unless the API reports development
authentication. Then walk through the console:

0. **Setup** takes a new tenant from empty to a test event found in Microsoft
   Sentinel without the CLI: sign-in and Entra role checks, workspace and DCR (with a
   read-only drift check and a template download), first collector approval, the probe
   to run, the test event and its query-verified proof. Progress is saved on the
   server; only administrators change it. See
   [console onboarding](docs/operations/console-onboarding.md).

   ![Setup wizard, step 4: approved and waiting collectors with plain-language checks and a suggested fix](docs/images/bower-management-setup.png)

1. **Home** answers three questions in plain English: is my data flowing, what was
   protected this week (counts by kind of detail, never values) and what needs my
   attention. Each collector group (environment) gets a traffic light with a
   one-sentence reason and the page that fixes it. Sentinel delivery is shown as
   proven only after a query-verified test event. See
   [console home](docs/operations/console-home.md).

   ![Home view: what was protected this week, with tax file numbers, email addresses and other sensitive details removed counted by kind](docs/images/bower-management-home-protected.png)

   ![Home view: collector groups with traffic lights, one-sentence reasons and how to fix each](docs/images/bower-management-home-groups.png)

   **Overview** (shown at the top of this README, one click from Home) puts exceptions first: the
   pending `hr-app-02`, the degraded `claims-api-03` with 1,294 queued events,
   and the suspended `records-app-04`.

2. **Approvals:** a pending collector cannot send heartbeats until an approver
   records a reason. Enter one and approve `hr-app-02`; the decision appears in
   history and in **Audit**.

   ![Enrolment approvals in dark mode: pending hr-app-02 with a required decision reason, Approve and Reject buttons, and decision history](docs/images/bower-management-approvals-dark.png)

   Hosts without an Azure identity enrol with a one-time token from **Enrolment**
   (administrators only, shown once, stored hashed). They still land here in
   Pending.

3. **Jobs** shows recurring job schedules: the management `collector-staleness` job
   (administrators can *Run now*) and each collector's retention, maintenance and
   heartbeat jobs. `claims-api-03` reports a failed retention run.

   ![Background jobs: collector-staleness with Run now, and per-collector queue retention, maintenance and heartbeat states including one failed run](docs/images/bower-management-jobs.png)

4. **Pipelines:** paste JSON log lines and choose *Infer parser and schema*.
   Bower infers field types and OCSF/ASIM mappings, generates parser tests, and
   shows a live preview with identities and IP addresses redacted.

   ![Pipeline builder: two pasted JSON log lines, inferred fields with OCSF and ASIM mappings, generated parser tests and a redacted live preview](docs/images/bower-management-pipelines.png)

### 5. Run the full stack in Docker

```bash
export BOWER_INGEST_TOKEN="$(dotnet run --project src/Bower.Cli -- token generate)"
docker compose -f deploy/docker/compose.homelab.yaml up --build
```

This starts a collector on `127.0.0.1:4319` and the development-auth console on
`127.0.0.1:4320`. It is a homelab preview; production management requires Entra ID
(see [management identity and RBAC](docs/security/management-identity-and-rbac.md)).

For production, run the console as its own container configured at start-up;
`deploy/docker/compose.console.yaml` pairs it with the management API. See
[standalone console image](docs/deployment/console-image.md).

### 6. Run the local pipeline with Aspire

For development and testing, `src/Bower.AppHost` starts collectors for the S3, HTTP and
syslog outputs, the management API and the Azure Functions collector, with local stand-ins
for each destination (an S3 emulator container, an NDJSON endpoint and a syslog socket) and
the Aspire dashboard for logs, traces and metrics. It is not a deployment path: Compose,
Bicep and the native packages stay the production paths. Azure Logs Ingestion cannot be
emulated, so nothing here proves Sentinel delivery.

```bash
export DOCKER_CONTEXT=orbstack          # name your container runtime context
aspire run --apphost src/Bower.AppHost -lp http
# or: dotnet run --project src/Bower.AppHost --launch-profile http

aspire resource collector-s3 send-canary   # one synthetic event per collector
aspire resource devsinks read-s3
```

Needs a container runtime and Azure Functions Core Tools (`func`). The opt-in integration
test boots the same AppHost: `BOWER_ASPIRE_TESTS=1 dotnet test --project tests/Bower.AppHost.Tests`.
See [local development with Aspire](docs/getting-started/aspire.md).

![Aspire dashboard with the Bower collectors, management API, Functions collector and local stand-ins](docs/images/aspire-resources.png)

![Aspire traces: canary ingest on each collector and the S3 read](docs/images/aspire-traces.png)

### 7. Collect security events from an existing Docker stack

Add the sidecar to any Compose stack and label the containers it may read. The
compose file uses the published `ghcr.io/jusso-dev/bower-sidecar` image:

```bash
docker compose -f compose.yaml -f /path/to/bower/deploy/docker/compose.sidecar.yaml up -d
```

```yaml
services:
  ssh-gateway:
    labels:
      bower.collect: "true"
```

The sidecar runs as a non-root user and reads Docker's json-file logs through a
read-only mount (no Docker socket). It forwards Bower JSON events and recognised
sign-in failures and lockouts, and drops everything else. Try the full flow with
`docker compose -f deploy/docker/compose.sidecar-demo.yaml up --build`. Details:
[Docker sidecar](docs/deployment/docker-sidecar.md).

### 8. Forward AWS and Google Cloud security signal

Deploy the queue side in each cloud, then run one agent for both:

```bash
# AWS: SQS + EventBridge rules (rules start disabled) in Sydney or Melbourne
aws cloudformation deploy --region ap-southeast-2 --template-file deploy/aws/bower-aws-security.yaml \
  --stack-name bower-aws-security --capabilities CAPABILITY_IAM
# Google Cloud: topic, subscription, audit sink and SCC notifications
terraform -chdir=deploy/gcp apply

BOWER_AWS_SQS_QUEUE_URL=https://sqs.ap-southeast-2.amazonaws.com/123456789012/bower-security \
BOWER_GCP_SUBSCRIPTION=projects/acme-security/subscriptions/bower-security \
BOWER_INGEST_TOKEN=… docker compose -f deploy/docker/compose.cloud.yaml up -d
```

Load the signed `aws-security` and `gcp-security` packs in the collector so the new
event types pass default deny. The agent uses the platform identity (instance
profile, ECS task role, IRSA, GKE Workload Identity or Workload Identity Federation),
acknowledges a message only after the collector accepts it, and stops receiving while
the collector is down. Details: [AWS](docs/deployment/aws.md),
[Google Cloud](docs/deployment/gcp.md).

## Container images

Release tags and manual Images workflow runs publish multi-arch (`amd64`, `arm64`)
images to GitHub Container Registry with SBOMs and signed build provenance.
`vX.Y.Z` tags publish versioned and `latest` tags; dispatching Images on `main`
refreshes `edge`. Ordinary merges run [change-based CI](docs/architecture/ci.md)
without rebuilding and publishing every image.

```bash
docker pull ghcr.io/jusso-dev/bower-collector:edge
docker pull ghcr.io/jusso-dev/bower-management:edge
docker pull ghcr.io/jusso-dev/bower-web:edge
docker pull ghcr.io/jusso-dev/bower-sidecar:edge
docker pull ghcr.io/jusso-dev/bower-cloud:edge
```

Tags, verification and runtime configuration:
[container images](docs/deployment/container-images.md).

## Native packages

CI builds deb and rpm packages, a Windows MSI, offline bundles and an Ansible role from
the Native AOT release artefacts. A silent install with a pre-seeded one-time enrolment
token joins management as `Pending`; the token is deleted once used, and uninstall
removes every secret. Packages are unsigned until the signing secrets are configured.

```bash
sudo ./install.sh                                          # Linux offline bundle
powershell -File .\Install-BowerCollector.ps1 -ManagementEndpoint https://bower-management.example.com/   # Windows
```

Layout, Intune, ConfigMgr and Group Policy guidance, uninstall and signing:
[installers](docs/deployment/installers.md). Azure Arc:
[evaluation](docs/deployment/azure-arc-extension.md).

## Serverless hosting

Where a VM or container is not wanted, the Azure Functions collector runs the same
validation, default-deny policy and privacy profile (custom detectors included) as the
collector. It has no durable queue, ledger or management heartbeat: it answers success
only after the destination accepted the event, so producers retry on failure
(at-least-once).

| Host | Ingest auth | Destination auth | Guide |
|---|---|---|---|
| **Azure Functions collector** (C#, isolated worker, Flex Consumption) | Entra token with the `Bower.Producer` app role, plus producer scopes | Managed identity (system-assigned by default) with Monitoring Metrics Publisher on the DCR only; no keys or connection strings | [Azure Functions](docs/deployment/azure-function.md) · [`deploy/azure-function`](deploy/azure-function/main.bicep) |

It is plan-first: `az deployment group what-if` (or `Deploy-BowerAzureFunction` in
PowerShell). It has not been exercised against a live tenant yet.

## Collector configuration

| Variable | Default | Purpose |
|---|---|---|
| `BOWER_LISTEN_URL` | `http://127.0.0.1:4319` | HTTP listener. Non-loopback requires a token. |
| `BOWER_SETTINGS_FILE` | MSI: `%ProgramData%\Bower\bower.env` | C#: `KEY=VALUE` file (`BOWER_*` and `AZURE_*` only; other keys stop startup) that installer upgrades keep; its values override the service environment. Windows: only SYSTEM, Administrators or TrustedInstaller may own or write it. Linux: owned by root or the collector account, not group- or world-writable. An untrusted file stops startup. [Details](docs/deployment/installers.md) |
| `BOWER_COLLECTOR_ID` | `collector-id` file beside the queue, else the host name | Stable collector identity; Sentinel deduplication keys on `(CollectorId, EventId)`. When unset, the first start records the host name in `collector-id` beside the queue and later starts reuse it, so a recreated container keeps its id if the data volume persists. [Details](docs/production-readiness/04-upgrade-backup-recovery.md) |
| `BOWER_INGEST_TOKEN` / `BOWER_INGEST_TOKEN_FILE` | (unset) | Shared bearer token (≥ 32 characters) for `/v1/events` and `/v1/status`. An unresolved App Service `@Microsoft.KeyVault(...)` reference stops startup. |
| `BOWER_INGEST_TOKENS_FILE` | (unset) | Per-producer revocable credentials (`<producer> sha256:<hex>` lines, hot reloaded). |
| `BOWER_PRODUCER_SCOPES_FILE` | (unset) | Exact per-producer application/environment/tenant/instance/source tuples; restart to reload. Missing scope denies ingest. |
| `BOWER_PRODUCER_SCOPES_JSON` | (unset) | The same scopes as an inline JSON array, for hosts without a mounted file. `[]` denies all. Mutually exclusive with the scopes file. [Details](docs/security/producer-scopes.md) |
| `BOWER_SINGLE_TRUST_DOMAIN` | `false` | Explicit legacy trust mode; every producer may assert any identity. Mutually exclusive with scopes file and inline scopes. |
| `BOWER_PACKS` / `BOWER_PACK_TRUSTED_KEYS` | (unset) | Signed `.bowerpack` files to load, and the public keys trusted to sign them. |
| `BOWER_PRIVACY_PROFILE` | (unset) | Privacy profile YAML (detector actions, custom detectors, secret field names, field rules, length limits). |
| `BOWER_PRIVACY_PROFILE_SOURCE` | `local` | `management` takes the privacy profile from the management console (signed, verified, cached). |
| `BOWER_MANAGED_PRIVACY_TRUSTED_KEYS` / `BOWER_MANAGED_PRIVACY_DIRECTORY` | (unset) / `managed-privacy` next to the queue | Public keys trusted to sign managed privacy profiles, and the verified cache directory. |
| `BOWER_PRIVACY_HMAC_KEY_FILE` / `BOWER_PRIVACY_HMAC_KEY_ID` | (unset) / `k1` | Pseudonymisation key (32+ bytes, base64) and the id embedded in HMAC output. |
| `BOWER_ALLOW_UNAUTHENTICATED_INGEST` | `false` | Explicit opt-out for isolated networks only. |
| `BOWER_INGEST_RATE_PER_SECOND` | `500` | Token-bucket limit (burst 2×); excess returns HTTP 429. |
| `BOWER_QUEUE_PATH` | `./data/bower.db` | SQLite queue. |
| `BOWER_QUEUE_MAX_BYTES` | 10 GiB | Cap on **undelivered** bytes; excess returns HTTP 503. The database file can reach 1.75 × (cap + 4 MiB) while a full backlog settles; size the volume for it ([sizing](docs/production-readiness/03-storage-pressure.md#3-capacity-planning)). |
| `BOWER_QUEUE_RETENTION_HOURS` | `168` | How long acknowledged events stay for duplicate detection. |
| `BOWER_QUEUE_PRESSURE_RETENTION_MINUTES` | `60` | C#: acknowledged events younger than this survive early purging under storage pressure, unless new events are refused. [Details](docs/production-readiness/03-storage-pressure.md#4-configuration-reference) |
| `BOWER_STORAGE_WARNING_FREE_BYTES` / `BOWER_STORAGE_WARNING_FREE_PERCENT` | 1 GiB / `10` | C#: queue volume warning below max(bytes, percent) free; retention reclaims acknowledged events early. |
| `BOWER_STORAGE_CRITICAL_FREE_BYTES` / `BOWER_STORAGE_CRITICAL_FREE_PERCENT` | 256 MiB / `5` | C#: below max(bytes, percent) free, new events are refused (HTTP 503) while delivery and acknowledgement continue. [Details](docs/production-readiness/03-storage-pressure.md) |
| `BOWER_MAX_DELIVERY_ATTEMPTS` | `20` | Retryable failures dead-letter after this many leases. |
| `BOWER_DELIVERY_LEASE_SECONDS` | `300` | C# delivery lease (31–3600 seconds); live leases are never reset on restart. |
| `BOWER_DELIVERY_TIMEOUT_SECONDS` | `240` | C# output cancellation deadline; at least 1 second and at least 30 seconds below the lease. Destination timeouts retain events for retry. |
| `BOWER_HEALTH_RECORD_INTERVAL_SECONDS` | unset (off) | C#: queue a metadata-only `collector_health` record at startup and then every 60–3600 seconds, through the configured output, for destination-side monitoring. Startup fails unless the loaded policy accepts the record. [Details](docs/production-readiness/06-monitoring-and-runbooks.md#the-collector-health-record) |
| `BOWER_POLICY_DIRECTORY` | `./policies/default` | Versioned policy YAML. |
| `BOWER_OUTPUT` | `none` | `none`, `ama-spool`, `azure-logs-ingestion`, `ama-syslog` (local syslog for Azure Monitor Agent on Linux), `relay` (deliver through a relay collector), `s3` (NDJSON objects in Amazon S3; not Sentinel delivery) or `http` (Splunk HEC or an NDJSON endpoint; not Sentinel delivery). |
| `BOWER_AMA_SYSLOG_SOCKET` / `BOWER_AMA_SYSLOG_FACILITY` / `BOWER_AMA_SYSLOG_MAX_BYTES` / `BOWER_AMA_SYSLOG_BUSY_WAIT_SECONDS` | `/dev/log` / `local4` / `7680` / `2` | `BOWER_OUTPUT=ama-syslog`: one message per redacted envelope, base64-encoded after `bower-b64:`, for the AMA syslog collection rule `deploy/bicep/ama-syslog-dcr.bicep`. Facility `local0` to `local7` (16 to 23 also accepted), the same name as the rule's `facility` parameter. The size limit covers the whole message: the default fits 5,730 bytes of event JSON and leaves room for the header rsyslog adds when it forwards (it cuts lines at 8,096 characters by default); keep it at least 512 below rsyslog's `MaxMessageSize`. An envelope over the limit is dead-lettered, never truncated. Busy wait is how long one message may wait for a full daemon queue (1 to 30, below `BOWER_DELIVERY_TIMEOUT_SECONDS`). Delivery means the local daemon accepted it. [Reference](docs/deployment/ama-syslog-output.md) |
| `BOWER_S3_BUCKET` / `BOWER_S3_REGION` / `BOWER_S3_PREFIX` / `BOWER_S3_SSE` / `BOWER_S3_KMS_KEY_ID` / `BOWER_S3_EXPECTED_BUCKET_OWNER` / `BOWER_S3_MAX_OBJECT_BYTES` / `BOWER_S3_MAX_OBJECT_EVENTS` / `BOWER_S3_GZIP` | (unset) / (unset) / `bower` / unset (bucket default) / (unset) / (unset) / `8388608` / `1000` / `true` | S3 output (`BOWER_OUTPUT=s3`). Keys are namespaced by `BOWER_COLLECTOR_ID`. Credentials come only from the AWS default chain; key settings are refused. [S3 output](docs/deployment/s3-output.md) |
| `BOWER_HTTP_URL` / `BOWER_HTTP_FORMAT` / `BOWER_HTTP_TOKEN_FILE` / `BOWER_HTTP_TOKEN` / `BOWER_HTTP_CA_BUNDLE` / `BOWER_HTTP_HEC_*` / `BOWER_HTTP_MAX_BATCH_*` | (unset) / `splunk-hec` | `BOWER_OUTPUT=http`: HTTPS endpoint, `splunk-hec` or `ndjson`, token (file preferred, never logged or hashed), extra CA roots, HEC index/sourcetype/source/host/channel and batch caps. Delivery means accepted by the endpoint, not Sentinel or indexed. [HTTP output](docs/deployment/http-splunk-hec-output.md) |
| `BOWER_RELAY_URL` / `BOWER_RELAY_CLIENT_CERTIFICATE_FILE` / `BOWER_RELAY_CLIENT_KEY_FILE` / `BOWER_RELAY_CA_BUNDLE` | (unset) | Downstream of a relay (`BOWER_OUTPUT=relay`): the relay's https URL and the mutual TLS client certificate. [Relay mode](docs/deployment/relay.md) |
| `BOWER_MANAGEMENT_VIA_RELAY` | `false` | Send management traffic through the relay's tunnel; TLS to management stays end to end. Needs `BOWER_MANAGEMENT_AUTH=enrolment`. |
| `BOWER_RELAY_LISTEN_URL` / `BOWER_RELAY_CERTIFICATE_FILE` / `BOWER_RELAY_KEY_FILE` / `BOWER_RELAY_DOWNSTREAMS_FILE` | (unset) | Relay role: a mutual TLS listener for downstream collectors pinned in the downstreams file. [Relay mode](docs/deployment/relay.md) |
| `BOWER_RELAY_MANAGEMENT_TUNNEL` | `false` | Relay role: let pinned downstreams tunnel to this relay's `BOWER_MANAGEMENT_ENDPOINT` (and nowhere else). |
| `BOWER_AZURE_CREDENTIAL` | `managed-identity` | `managed-identity`, `workload-identity`, `environment` or `azure-cli`. |
| `BOWER_AZURE_CLIENT_ID` | (unset) | User-assigned managed identity client id. |
| `BOWER_MANAGEMENT_ENDPOINT` / `BOWER_MANAGEMENT_SCOPE` | (unset) | Enables the heartbeat job. HTTPS required unless loopback. |
| `BOWER_MANAGEMENT_AUTH` | `entra` | `entra` (machine token for `BOWER_MANAGEMENT_SCOPE`) or `enrolment` (one-time token exchanged for a key-bound credential, for hosts without an Azure identity). [Details](docs/security/management-identity-and-rbac.md#token-enrolment-for-collectors-without-an-azure-identity) |
| `BOWER_MANAGEMENT_ENROLMENT_TOKEN_FILE` | (unset) | File holding a one-time enrolment token (`enrolment` mode). Never stored or logged; a new token re-enrols, back to Pending. |
| `BOWER_MANAGEMENT_ENROLMENT_TOKEN_REMOVE_AFTER_USE` | `false` | `true` deletes the token file once management consumed or refused the token (set by the native installers). |
| `BOWER_SOURCE_EXPECTATIONS` | (unset) | JSON file of applications that must keep sending events; quiet ones degrade `/health`. [Details](docs/operations/suppression-archive-and-source-silence.md#source-silence) |
| `BOWER_ARCHIVE_PATH` | (unset) | Directory for the ledger-verified long-term archive; retention then purges only events a verified archive of this queue covers. [Details](docs/operations/suppression-archive-and-source-silence.md#archive-and-replay) |
| `BOWER_FILE_CONFIG` | (unset) | JSON file of security-selected local files (no wildcards), their allowed roots and routes to signed pack parsers; lines no parser selects are counted and dropped. [Details](docs/deployment/file-tail-source.md) |
| `BOWER_MICROSOFT_CONFIG` | (unset) | JSON file of Microsoft cloud API inputs (Intune audit and device compliance, Dataverse audit, Power Platform activity and Entra provisioning), each one tenant and one route to a signed pack parser; least-privilege read-only permissions. [Details](docs/deployment/microsoft-cloud-sources.md) |
| `BOWER_SYSLOG_CONFIG` | (unset) | JSON file of syslog listeners (RFC 5424/3164 over RELP, TLS, TCP or UDP), sender allow-lists and routes to signed pack parsers. Loopback unless TLS or RELP mTLS. [Details](docs/deployment/syslog-source.md) |
| `BOWER_ORIGIN_PRODUCERS` | (unset) | Tokens-file producer IDs trusted to report where an event came from (the cloud forwarder's `X-Bower-Origin`: CloudWatch Logs group and stream). Others' headers are ignored; `anonymous` is refused. Fills the `Origin` column. [Details](docs/reference/sentinel-table.md#origin) |
| `BOWER_TAP_ENABLED` / `BOWER_TAP_PRODUCERS` | `true` / (unset) | Serve the post-redaction `bower tap` stream; tokens-file producers allowed to tap besides the shared token. [Details](docs/operations/tap-and-top.md) |
| `BOWER_TAP_MAX_SESSIONS` / `_EVENTS_PER_SECOND` / `_DURATION_SECONDS` / `_EVENTS` / `_EVENT_BYTES` | `2` / `20` / `300` / `1000` / `16384` | Tap caps: concurrent sessions, frames per second per session, longest session, frames per session, largest event shown. [Details](docs/operations/tap-and-top.md#limits) |
| `BOWER_WINDOWS_EVENTLOG_CONFIG` | (unset) | JSON file of Windows Event Log subscriptions: channel, event ID allow-list and signed pack parser each. Windows only; elsewhere, start-up fails. [Details](docs/deployment/windows-event-log-source.md) |

## Background jobs

Recurring maintenance runs on Bower's in-process cron scheduler (`Bower.Jobs`, state in
memory and rebuilt at start-up); event delivery stays in the durable queue's
low-latency worker.

| Host | Job | Schedule (UTC) |
|---|---|---|
| Collector | `queue-retention`: purge acknowledged events past retention | Hourly |
| Collector | `queue-maintenance`: WAL checkpoint and `PRAGMA optimize` | Daily 03:00 |
| Collector | `management-heartbeat`: register and report health | Every minute |
| Collector | `managed-privacy-profile`: fetch, verify and stage the assigned privacy profile (management mode) | Every minute |
| Collector | `source-activity`: save per-application last-seen times | Every minute |
| Collector | `queue-archive`: copy new events into the archive (`BOWER_ARCHIVE_PATH`) | Every minute |
| Management API | `collector-staleness`: flag and audit silent collectors | Every 5 minutes |

Design, observability and how to add a job:
[background jobs](docs/operations/background-jobs.md). Dependency rationale:
[dependency decisions](docs/architecture/dependencies.md).

## Operating Bower

| Task | Command | Details |
|---|---|---|
| Prove delivery to Sentinel | `bower evidence run --collector-url … --workspace-id … --signing-key …` | [Evidence bundles](docs/operations/evidence-bundles.md) |
| Watch what Bower decides and would send (post-redaction only) | `bower tap --collector URL --stage decided --event-type authentication_failure --limit 20` | [Tap and top](docs/operations/tap-and-top.md); bounded, audited, never persisted |
| Watch per-stage throughput, queue, delivery and syslog counters | `bower top --collector URL` | [Tap and top](docs/operations/tap-and-top.md#bower-top) |
| Check a deployment | `bower doctor --collector-url … --dcr-resource-id … --workspace-resource-id …` | [Doctor and DCRs](docs/operations/doctor-and-dcr.md) |
| Generate / diff the DCR | `bower dcr generate --out bower-dcr.json` · `bower dcr diff --rule rule.json` | [Doctor and DCRs](docs/operations/doctor-and-dcr.md) |
| Build and sign a pack | `bower pack build packs/linux-ssh-gateway --key bower-signing.key.pem` | [Packs](docs/deployment/packs.md) |
| Test one parser's samples with a CI report | `bower pack test pack.bowerpack --trusted-key pub.pem --parser sshd-json --report out.xml --report-format junit` | [Field assertions](docs/deployment/packs.md#field-assertions-expectfields); post-redaction values only |
| Issue / revoke a producer token | `bower token generate --id sidecar-01` | [Fleet and queue integrity](docs/operations/fleet-and-queue-integrity.md) |
| Replay dead letters | `bower queue dead-letters` · `bower queue replay --code preflight-` | [Fleet and queue integrity](docs/operations/fleet-and-queue-integrity.md) |
| Verify queue integrity | `bower queue verify --database queue.db` | [Fleet and queue integrity](docs/operations/fleet-and-queue-integrity.md) |
| Validate a privacy profile | `bower privacy validate profile.yaml --sample event.json` | [Custom redaction rules](docs/privacy/custom-redaction-rules.md) |
| Test sample events against policies offline | `bower policy test samples/*.json --policy-directory policies/default --expect accept` | Metadata only; exit 3 when `--expect` does not match |
| Show which events a policy change affects | `bower policy diff --baseline policies/current --candidate policies/proposed samples/*.json` | [Population diff](docs/operations/suppression-archive-and-source-silence.md#population-diff) |
| Check expected sources offline | `bower sources check --expectations sources.json --database queue.db` | [Source silence](docs/operations/suppression-archive-and-source-silence.md#source-silence) |
| Verify or replay the archive | `bower archive verify --archive DIR --anchor SEQ:HASH` · `bower archive replay --archive DIR --collector-url URL` | [Archive and replay](docs/operations/suppression-archive-and-source-silence.md#archive-and-replay) |
| Review and roll out a privacy profile | Management console → **Privacy profiles** | [Managed privacy profiles](docs/privacy/managed-privacy-profiles.md) |
| Pseudonymise identifiers | privacy profile `action: hmac` (detector, custom detector or field rule) + `BOWER_PRIVACY_HMAC_KEY_FILE` | [Privacy & Secret Protection Engine](docs/privacy/privacy-secret-engine.md) |
| Relay a segmented or DMZ network | `BOWER_RELAY_LISTEN_URL` on the relay, `BOWER_OUTPUT=relay` on each downstream | [Relay mode](docs/deployment/relay.md) · [Private Link](docs/operations/doctor-and-dcr.md#private-link-and-expressroute) |
| Forward AWS / GCP security signal | `deploy/aws` CloudFormation, `deploy/gcp` Terraform, `bower-cloud` agent | [AWS](docs/deployment/aws.md) · [Google Cloud](docs/deployment/gcp.md) |
| Validate a pipeline document | `bower pipeline validate --file pipeline.yaml` · `bower pipeline template aws-security` | Exit 2 when invalid |

CLI arguments: every value-taking `--option` requires the next argument as
its value (omitting the value fails with exit 1), the first occurrence wins, and unknown options are ignored **together with
their value**. A positional argument (pack, bundle or pipeline file, template id) is
the first argument that is neither an option nor an option's value, so
`bower pipeline validate --format json p.yaml` validates `p.yaml`. HTTP timeouts are
reported as errors (exit 1), or as a `FAIL` check in `doctor`, never as a crash.

`pipeline validate` reports cycles, unknown source and output types (Azure Monitor /
Sentinel delivery is `azure-logs-ingestion`), secrets in node config and nodes with no
edges. Its `estimate` is `null` when the graph has a cycle or duplicate node ids.
A node `kind` is a declared name (`Source`, `Filter`, `Redact`, `Normalise`, `Detect`,
`Enrich`, `Output`; any ASCII case) or its declared ordinal `0`–`6`. Anything else
(`999`, `-1`, `+1`, `Source,Filter`) fails to load with exit 1 and names the node:
`Node 'mid' has unknown kind '999'. Supported: ...`. A model built in code with an
undefined kind fails validation with code `node-kind`. Exported documents always
write names, so prefer names over ordinals.

## AWS validation evidence (30 October 2026)

Tested in Sydney (`ap-southeast-2`) using **commit `473c6ec` as the base**, with
the Windows Event Log/WEC and syslog adapters backported in C#. The initial run
tested the unchanged commit; the additional native-source run used these backports,
including signed parser transforms and receiving-log bookmarks for WEC.

| Validation | Observed result |
| --- | --- |
| Unchanged `473c6ec` baseline | 618 .NET tests and 10 UI tests passed; 201 events delivered to a local AMA spool; crash recovery and SQS replay verified |
| Backport checks | 758 local tests passed; the Windows-only test skipped on macOS and passed separately on AWS Windows Server 2022 |
| Real WEC ingestion | 22 Security 4625 events forwarded from two Windows hosts into WEC `ForwardedEvents`; all identities matched the durable queue and local spool |
| WEC recovery and privacy | 8 events arrived while Bower was stopped; restart recovered them, then re-read zero acknowledged events; usernames were HMAC-pseudonymised before persistence |
| Real firewall syslog | nftables dropped 10 actual UDP packets; rsyslog forwarded all 10 deny events over mutual TLS; one separate synthetic replay event tested deduplication |
| Syslog failure handling | SIGKILL recovery, required client certificates, malformed-input rejection, unknown-route rejection and 11-record local spool delivery passed |

**Windows WEC:** controlled failed network logons produced native Windows events
on an isolated domain controller and member server. This tested actual Windows
Event Forwarding to a separate WEC host. Source record IDs differed from WEC's
receiving-log bookmarks; the adapter preserved correct positions across both
sources and restarts.

![Recorded Windows WEC validation evidence](docs/images/aws-wec-validation-20261030.png)

**Firewall syslog:** an Amazon Linux 2023 host ran a client network namespace,
nftables and rsyslog. Kernel drop counters matched the ten ingested deny events.
The raw kernel message was excluded from persistence. The source and collector
shared the Linux host and used loopback mutual TLS; no proprietary appliance was
tested. The extra replay event is explicitly synthetic.

![Recorded firewall syslog validation evidence](docs/images/aws-syslog-validation-20261030.png)

These screenshots show **recorded evidence reports rendered from AWS Systems
Manager results**, rather than Windows desktop screenshots. The underlying
command IDs, per-event identity matches, counters, artefact hashes and test output
are retained in the [validation write-up](docs/evidence/aws-native-20261030/README.md)
and [machine-readable proof](docs/evidence/aws-native-20261030/capture-summary.json).
Delivery was verified to the **local AMA spool**; Microsoft Sentinel delivery was
not tested. **All temporary AWS resources were removed**, with an independent
[cleanup audit](docs/evidence/aws-native-20261030/cleanup.json) confirming deletion.

See [native source configuration](docs/deployment/native-sources.md) for setup,
trust requirements and delivery limits.

## Native AOT binaries

Bower pins .NET SDK `11.0.100` and runs tests on Microsoft.Testing.Platform.
`bower`, the collector, the management API, the Docker sidecar and the cloud agent
(`bower-cloud`) publish as self-contained Native AOT binaries that need no .NET runtime
on the target machine. `bower-cloud` implements Google Application Default Credentials
in-house so no reflection-based Google library is needed
([dependency decisions](docs/architecture/dependencies.md)). Trim and AOT analysis runs on every build and its
warnings are errors. Native AOT compiles for the operating system it runs on (Linux
can cross-compile between x64 and arm64 with a cross toolchain, as the container
builds do), so publish each RID on a matching host with the platform C toolchain
(clang or gcc on Linux, Xcode command line tools on macOS, Visual Studio C++ tools on
Windows):

```bash
# Choose one:
# win-x64 win-arm64 linux-x64 linux-arm64 osx-x64 osx-arm64
RID=linux-x64

dotnet publish src/Bower.Cli/Bower.Cli.csproj \
  --configuration Release \
  --runtime "$RID" \
  --output "artifacts/releases/$RID/cli"

dotnet publish src/Bower.Collector/Bower.Collector.csproj \
  --configuration Release \
  --runtime "$RID" \
  --output "artifacts/releases/$RID/collector"
```

Windows outputs end in `.exe`; Linux and macOS outputs are native executable
binaries without an extension. The CLI, collector and management API ship the native
SQLite library (`libe_sqlite3`) beside the executable; keep it in the same directory.
Debug symbols (`.dbg`, `.dSYM`, `.pdb`) are written next to the binary and need not
be deployed.

### Signing with an organisation-trusted CA

Keep signing keys in an HSM, Azure Key Vault or OS certificate store. Never
commit a private key or PFX. Sign after publishing, then verify before release.
An internal CA only creates trust on machines where the organisation has
distributed that CA root.

For Windows, issue a certificate with the Code Signing EKU, import it into the
signing agent certificate store, and use Authenticode:

```powershell
$artifact = "artifacts\releases\win-x64\cli\bower.exe"
$thumbprint = $env:BOWER_SIGNING_CERT_THUMBPRINT

signtool sign /fd SHA256 /sha1 $thumbprint `
  /tr https://timestamp.example.org /td SHA256 $artifact
signtool verify /pa /all /v $artifact
```

For Linux, or cross-platform verification with the same organisation CA, create
a detached CMS signature and distribute the approved CA chain:

```bash
artifact="artifacts/releases/linux-x64/cli/bower"

openssl cms -sign -binary -md sha256 \
  -in "$artifact" \
  -signer org-code-signing.crt \
  -inkey org-code-signing.key \
  -outform DER -nosmimecap \
  -out "$artifact.p7s"

openssl cms -verify -binary -inform DER \
  -in "$artifact.p7s" \
  -content "$artifact" \
  -CAfile org-code-signing-chain.pem \
  -purpose any -out /dev/null
```

An organisation CA does not satisfy macOS Gatekeeper for external distribution.
Sign macOS binaries with an Apple Developer ID Application identity and notarise
the release archive; optionally add the detached organisation CMS signature for
internal assurance:

```bash
artifact="artifacts/releases/osx-arm64/cli/bower"

codesign --force --options runtime --timestamp \
  --sign "Developer ID Application: Example Org (TEAMID)" "$artifact"
codesign --verify --strict --verbose=2 "$artifact"

ditto -c -k --keepParent "$artifact" "$artifact.zip"
xcrun notarytool submit "$artifact.zip" \
  --keychain-profile BOWER_NOTARY --wait
```

See Microsoft guidance for
[SignTool](https://learn.microsoft.com/dotnet/framework/tools/signtool-exe) and
[macOS notarisation for .NET](https://learn.microsoft.com/dotnet/core/install/macos-notarization-issues).

## Management UI

Bower includes a self-hosted React management console and ASP.NET Core API.
The [walkthrough](#4-run-the-management-console-with-preview-data) covers
overview, approvals, background jobs and the pipeline builder. The remaining
views:

### Collector and machine inventory

Lifecycle state, environment, source count, queue depth, delivery health and
last heartbeat for every enrolled machine, so missing, degraded or backlogged
collectors stand out.

![Collector inventory: machines with lifecycle state, environment, sources, queue depth, delivery health and last heartbeat](docs/images/bower-management-collectors.png)

### Microsoft Entra ID SSO and group-based RBAC

The authenticated session and the group-assignable `Bower.Viewer`,
`Bower.Operator`, `Bower.Approver`, `Bower.Administrator` and machine-only
`Bower.Collector` app roles. The Azure Functions collector uses a separate
registration with one application-only role, `Bower.Producer`.

![Access control: current Entra identity, assigned app roles and the RBAC model](docs/images/bower-management-access.png)

### Management audit history

Who changed collector state, which job was triggered, and when. Event payloads
and credentials are never displayed.

![Management audit: timestamps, actions, targets, actors and Entra object IDs](docs/images/bower-management-audit.png)

### Privacy profiles

Submit a new privacy profile version from a YAML editor that validates it and
previews redaction of a sample event. Reviewers see a line diff against the previous
approved version. A second person (`Bower.Approver`, never the author) approves or
rejects it. An administrator then assigns the approved version to collectors and
watches each one report **In sync**. Every step needs a reason and is audited.
[Managed privacy profiles](docs/privacy/managed-privacy-profiles.md).

### Responsive operations

Every console area works on narrow screens without horizontal scrolling.

<img src="docs/images/bower-management-mobile.png" alt="Mobile fleet posture with the navigation menu open" width="360">

Screenshots use synthetic fleet metadata from the loopback-only development
preview. The production deployment requires Entra ID authentication.

Entra security groups are assigned to Bower app roles. Group members receive the
role in their access token, avoiding direct dependence on large or overage-prone
group claims. The interactive roles are `Bower.Viewer`, `Bower.Operator`,
`Bower.Approver` and `Bower.Administrator`; collector service principals receive
the separate `Bower.Collector` role.

```bash
# Explicit local-only development mode.
ASPNETCORE_ENVIRONMENT=Development \
BOWER_AUTH_MODE=development \
BOWER_MANAGEMENT_DB_PATH=./artifacts/management.db \
dotnet run --project src/Bower.Management.Api

cd ui/Bower.Management.Web
cp .env.example .env.local
# Set VITE_BOWER_AUTH_MODE=development only for local development.
npm ci
npm run dev

# Against a running development-auth deployment (API serving the built console):
npm run seed:preview
BOWER_UI_BASE_URL=http://127.0.0.1:4320 npm run test:e2e
BOWER_UI_BASE_URL=http://127.0.0.1:4320 npm run screenshots   # refreshes docs/images
```

Production Entra setup and collector identity flow:
[management identity and RBAC](docs/security/management-identity-and-rbac.md).
Custom parser limits and API:
[custom log parser generator](docs/developer-integration/custom-log-parser.md).
Signed pack parser transforms (grammar, functions, limits):
[transform language](docs/developer-integration/transform-language.md).
The UI shell is original Bower code informed by the MIT-licensed
[Shadcn Dashboard](https://github.com/shadcndashboard/shadcndashboard) layout
patterns.

## Developer SDK

```csharp
builder.Services.AddBower(options =>
{
    options.Application.Name = "CustomerPortal";
    options.Application.Environment = builder.Environment.EnvironmentName;
    options.Application.Instance = Environment.MachineName;
    options.LocalCollector.Endpoint = "http://127.0.0.1:4319";
    options.FailApplicationOnTelemetryFailure = false;
});

await bower.AuthenticationFailedAsync(
    new AuthenticationFailedEvent
    {
        Username = request.Username,
        SourceIpAddress = httpContext.Connection.RemoteIpAddress,
        FailureReason = "InvalidPassword",
        CorrelationId = httpContext.TraceIdentifier
    },
    cancellationToken);
```

SDK enqueues into bounded memory and sends asynchronously. Default behaviour is
fail-open for business work. Buffer overflow returns a structured failure.

Initialise guidance in another .NET repository:

```bash
bower developer init --path ./CustomerPortal
```

Existing `AGENTS.md` content is preserved; Bower owns only marked section.

## PowerShell modules

PowerShell 7.4+ modules (Windows, Linux, macOS) wrap the collector, management API,
`bower` CLI and deployment templates:

| Module | Commands |
|---|---|
| `Bower.Events` | `New-`, `Test-`, `Send-BowerSecurityEvent` (collector, Azure Functions collector) |
| `Bower.Management` | Connect, collectors (approve, deny, suspend, resume, revoke), audit, jobs, privacy profile versions (preview, submit, approve, deny, assign, clear) |
| `Bower.Deployment` | `New-BowerEntraApplication`, `Deploy-BowerSentinelResource`, `Deploy-BowerAzureFunction`, `Deploy-BowerAwsSecurity`, `Deploy-BowerGcpSecurity` |
| `Bower.Privacy` | `Test-BowerPrivacyProfile`, `New-BowerCustomDetector`, `ConvertTo-BowerSecretFieldName` |
| `Bower.Policy` | `New-BowerPolicy`, `Test-BowerPolicy`, `Test-BowerPolicyEvent` (offline, through the `bower` CLI) |

```powershell
Import-Module ./powershell/modules/Bower/Bower.psd1
Test-BowerPrivacyProfile -Path ./contoso.privacy.yaml -SamplePath ./sample-event.json
Connect-BowerManagement -Endpoint https://bower-api.example.gov.au -Audience api://<api-client-id>
Submit-BowerPrivacyProfile -Path ./contoso.privacy.yaml -ChangeSummary 'Add custom.employee-id'
```

Deployments only plan until `-Apply` is confirmed. Revoke, privacy profile
assignment and deployments prompt for confirmation, and management decisions need
`-Reason`. Tokens stay in memory as `SecureString`. Guide:
[PowerShell](docs/operations/powershell.md).

## Policy

Policies are versioned YAML, hashed after parsing and cannot execute code:

```yaml
apiVersion: bower.security/v1
kind: TelemetryPolicy
metadata:
  id: BWR-POL-AUTH-FAILURE
  name: Authentication failures
  version: 1.0.0
  owner: Security Operations
match:
  eventCategories: [authentication]
  eventTypes: [authentication_failure]
requirements:
  requiredFields: [timeGenerated, eventType, eventResult, application.name]
  atLeastOne: [actor.userId, actor.username]
decision:
  action: accept
  minimumValueScore: 70
  neverSample: true
```

Test a policy change offline before rollout: `bower policy test samples/*.json`
runs sample events through the collector's redaction, validation and selection and
prints each decision with its reasons (metadata only; `--expect DECISION` exits 3 on
a mismatch, for CI). `bower policy diff --baseline DIR --candidate DIR samples/*.json`
lists every sample whose decision or deciding policy changes between two policy sets.
Add `--baseline-pack`/`--candidate-pack` (with trusted keys), privacy profiles and
`--at` to compare complete signed bundles, including privacy action and detection
changes ([bundle comparison](docs/operations/suppression-archive-and-source-silence.md#comparing-complete-bundles)).

A policy can cap a noisy event type per key with `suppression` (key fields, window
seconds, allowance). Events over the allowance are counted durably and reported by
one `telemetry_aggregation_summary` event per window, so nothing disappears silently.
See [suppression](docs/operations/suppression-archive-and-source-silence.md#suppression).

Unknown events are rejected. Every policy must list `eventTypes`; unknown or
misspelt YAML keys and numeric actions fail the load. Missing required
investigation context is quarantined. Policy response includes ID, version, hash, score and reasons.

Policies load identically on every machine and culture, so values must be written
canonically. Anything else fails the load with the line number:

- `minimumValueScore` is a decimal integer (`70`); `070`, `0x46`, `+70`, `7_0`
  and `1:10` are rejected rather than read as octal, hex or base-60.
- `neverSample` is `true` or `false`; YAML 1.1 forms (`yes`, `on`, `y`, `True`)
  are rejected.
- `reviewDate` is an ISO 8601 date (`2027-01-31`); `01/02/2027`, `2027/1/31` and
  `Jan 31, 2027` are rejected.
- `metadata`, `match`, `requirements` and `decision` are required sections. Lists
  and their items cannot be null (`~`), and event categories and field paths
  cannot be blank.

Field paths in `requiredFields`, `atLeastOne` and `recommendedFields` name envelope
fields (`timeGenerated`, `actor.userId`, `request.correlationId`, ...), a label as
`labels.<key>` or a top-level attribute as `attributes.<key>`. Label and attribute
keys match exactly; an attribute is present unless it is JSON `null` or a blank
string. Unknown paths are never present.

## Privacy profiles and custom redaction rules

Policies decide *which* events are kept. A **privacy profile** decides *how* they
are redacted by the Privacy & Secret Protection Engine, before anything is stored
or forwarded. Without one, the built-in Australian defaults apply. A privacy profile
can:

| Rule | YAML key | Example |
|---|---|---|
| Change a built-in detector | `detectors`, `disabled`, `enableOptIn` | `id.email: remove` |
| Add a **custom detector** (custom redaction rule) | `customDetectors` | Mask `EMP-123456` employee numbers anywhere in an event |
| Add **secret field names** | `secretFieldNames` | Always remove `sessionKey` properties |
| Add a **field rule** | `fields` | HMAC-pseudonymise `actor.username` |

```yaml
apiVersion: bower.security/v1
kind: PrivacyProfile
metadata: { id: contoso-custom-redaction, version: 1.1.0 }
customDetectors:
  - id: custom.employee-id
    description: Contoso employee numbers (EMP- and six digits).
    pattern: 'EMP-\d{6}'
    wholeWord: true
    action: mask
    tests:
      match: ["EMP-123456", "user EMP-000001 logged in"]
      noMatch: ["EMP-12345", "XEMP-123456"]
secretFieldNames: [sessionKey, x-contoso-signature]
fields:
  - path: actor.username
    action: hmac        # needs BOWER_PRIVACY_HMAC_KEY_FILE
```

1. **Write** custom detectors with the portable pattern syntax (no lookaround or
   back-references; `wholeWord` instead of `\b`). Every custom detector carries its
   own `tests`: each `match` sample must match and no `noMatch` sample may. A host
   refuses to load a privacy profile whose tests fail.
2. **Test** locally or in CI: `bower privacy validate profile.yaml --sample event.json`
   (or `Test-BowerPrivacyProfile` in PowerShell). Editor validation:
   [`schemas/privacy-profile.schema.json`](schemas/privacy-profile.schema.json).
3. **Version and review**: keep the file in Git and bump `metadata.version` on every
   change. Or submit it in the management console, where every privacy profile
   version is immutable, diffed and approved by a second person.
4. **Deploy** one privacy profile per host: `BOWER_PRIVACY_PROFILE`, a signed pack,
   or `BOWER_PRIVACY_PROFILE_SOURCE=management` so collectors fetch the version an
   administrator assigned, verify its signature and restart to apply it.

Full syntax, limits and troubleshooting: [custom redaction
rules](docs/privacy/custom-redaction-rules.md). Review, signing and roll-out:
[managed privacy profiles](docs/privacy/managed-privacy-profiles.md). Built-in
detectors and actions: [Privacy & Secret Protection
Engine](docs/privacy/privacy-secret-engine.md). Starting point:
[`deploy/privacy/custom-redaction-example.yaml`](deploy/privacy/custom-redaction-example.yaml).

## Outputs

AMA companion mode writes one UTF-8 JSON object per line through an active
temporary file and atomic rename into a ready directory. Configure AMA and its
DCR to watch only ready files. Bower does not modify AMA.

Direct mode uses `Azure.Monitor.Ingestion.LogsIngestionClient` with one explicit
credential source (`BOWER_AZURE_CREDENTIAL`, managed identity by default). Set:

```text
BOWER_OUTPUT=azure-logs-ingestion
BOWER_DCE_ENDPOINT=https://<dce>.<region>.ingest.monitor.azure.com
BOWER_DCR_ID=dcr-<immutable-id>
BOWER_STREAM_NAME=Custom-BowerSecurity
```

Relay mode (`BOWER_OUTPUT=relay`) sends the queue's stored envelopes, unchanged, to a
relay collector over mutual TLS; the relay queues them durably and delivers them as
above. An event counts as delivered only after the relay committed it. See
[relay mode](docs/deployment/relay.md).

S3 mode (`BOWER_OUTPUT=s3`) writes the same envelopes as gzip NDJSON objects to one
bucket, one conditional, checksummed and encrypted PUT per object, with credentials from
the AWS default chain only. It is an extra sink, not Sentinel delivery. See
[S3 output](docs/deployment/s3-output.md).

HTTP mode (`BOWER_OUTPUT=http`) posts the stored envelopes to Splunk HTTP Event
Collector or a generic NDJSON endpoint over HTTPS. An event counts as delivered when the
endpoint accepted it (HEC `code` 0, or 24/25 near capacity); that is not Sentinel delivery and not proof of
indexing. See [HTTP output](docs/deployment/http-splunk-hec-output.md).

Failed uploads map back to their exact events; unattributable failures retry the
whole batch, never count as delivered. Azure upload acknowledgement
(`azure-logs-ingestion:accepted:<request-id>`) still needs a Log Analytics query
before evidence can claim end-to-end delivery.

## SQL Server source adapter

`Bower.Source.SqlServer` ships a real EF Core adapter for legacy audit tables.
It does not accept free-form SQL. Table and column identifiers are validated,
EF Core generates parameterised predicates, `Take` bounds every batch, and
cursor-specific LINQ ordering is fixed by the adapter.
EF Core LINQ over a runtime-configured mapping needs reflection, so this library is the
one Bower project that is not Native AOT compatible; no shipped executable references it.

Supported cursors:

- incrementing sequence;
- timestamp with optional bounded replay overlap;
- composite timestamp plus sequence.

Fingerprints remain stable across overlap replay. A saturated overlap window
fails explicitly instead of silently skipping records. Incrementing and composite
cursors do not advance past rows newer than `CommitSettleDelay` (default 5 s), so
identity values that commit out of order are not skipped. Records larger than
`MaximumRecordBytes` drop their previous/new values and set `ValuesOmitted`
instead of blocking the source (`OversizedRecords = Fail` restores the old
behaviour). Cursor checkpoints use
a SQLite store (`Microsoft.Data.Sqlite`, the same schema EF Core created, so existing
cursor files keep working) with optimistic concurrency and survive process restart.
Commit a checkpoint only after every selected event in that batch is durably
persisted.

```csharp
EfSourceCursorStore cursorStore = new("./data/sql-source-cursors.db");
await cursorStore.InitializeAsync(cancellationToken);

SqlServerSourceAdapter source = new(
    new SqlServerSourceOptions
    {
        SourceId = "legacy-finance-audit",
        ConnectionString = Environment.GetEnvironmentVariable("BOWER_FINANCE_SQL")
            ?? throw new InvalidOperationException("BOWER_FINANCE_SQL is required."),
        Schema = "dbo",
        Table = "AuditLog",
        CursorKind = SqlServerCursorKind.Incrementing,
        BatchSize = 1_000,
        Columns = new SqlServerColumnMappings
        {
            Sequence = "AuditId",
            EventTime = "EventTime",
            Username = "Username",
            Action = "Action",
            TargetType = "TargetType",
            TargetId = "TargetId",
            PreviousValue = "PreviousValue",
            NewValue = "NewValue",
            SourceIpAddress = "SourceIp"
        }
    },
    cursorStore);

SqlServerPollBatch batch = await source.PollAsync(cancellationToken);

// Map and process each record through Bower redaction, validation and policy.
// Commit only after those accepted events are durable.
if (batch.Checkpoint is not null)
{
    await source.CommitAsync(batch.Checkpoint, cancellationToken);
}
```

The connection must specify `Application Intent=ReadOnly`. Use a database
principal restricted to `SELECT` on the approved audit table or view. Bower does
not create, alter or delete source database objects.

## Evidence

`bower evidence run` sends a canary through the real collector, finds it in Sentinel
with a KQL query under a separate read-only identity, records latency, retention and
region, maps the result to ISM and Essential Eight controls, and signs the bundle.
Without a workspace the bundle is labelled `simulated`; a 2xx from the ingestion API
is never treated as proof. See [evidence bundles](docs/operations/evidence-bundles.md)
and how Bower supports the ISM [security monitoring controls](docs/security/ism-alignment.md).

## AWS validation lab

The [AWS lab and stress-testing guide](docs/operations/lab-and-stress-testing.md)
records real Linux/Windows delivery, redaction and recovery checks, including
failed latency/recovery thresholds and the work still required. Local spool
results are not Sentinel delivery proof.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), root `AGENTS.md`, nearest scoped
instructions and [security policy](SECURITY.md). All first-party warnings are
errors. New behaviour needs tests and honest documentation.
