# Why Bower (over AMA, Cribl, and Elastic)

Azure Monitor Agent (AMA), Cribl Stream/Edge, and Elastic Agent/Logstash all move logs.
Bower solves a narrower, harder problem for teams running Microsoft Sentinel (especially
in Australian government and regulated environments): **deterministic, default-deny
security event selection, host-side privacy redaction before data is written anywhere,
tamper-evident durable delivery, and query-verified proof of arrival in Sentinel.**

Bower is not a general log shipper, an APM tool, a SIEM, or a replacement for AMA's
infrastructure and performance monitoring. It is a self-hosted security telemetry bridge
and privacy gateway for the high-value signals that generic shippers either forward
unredacted, drop silently, or leave unproven.

## Side-by-side comparison

The points below reflect vendor documentation reviewed for Bower's
[competitive analysis](https://github.com/jusso-dev/Bower/blob/main/docs/research/competitive-analysis-2026-10.md) and Bower's current
implementation. Local collector tests never prove tenant Sentinel delivery; run
`bower evidence run` against your workspace for proof.

| Capability | Bower | Microsoft AMA / Azure Monitor pipeline | Cribl Stream / Edge / Guard | Elastic Agent / Logstash to Sentinel |
| --- | --- | --- | --- | --- |
| **Proof of arrival in Sentinel** | `bower evidence run` emits a canary, queries `BowerSecurity_CL` in Sentinel using a separate read-only verifier identity, checks `DCRLogErrors` and workspace retention, and signs the evidence bundle. | Stops at agent upload or HTTP 2xx from the Logs Ingestion API; `DCRLogErrors` is rate-muted and "Bytes Out" does not confirm persisted rows. Checking Sentinel is manual. | Stops at destination acceptance; checking arrival in Sentinel is a manual KQL workflow. | Microsoft's Logstash-to-Sentinel plugin logs to local files; defaults to 3 retries with no Sentinel DLQ. |
| **Where redaction happens** | **On the host, before persistence or network transit.** Deterministic checksum-validated Australian identifiers (TFN, Medicare, IHI, ABN/ACN), cards, secrets and custom rules. Any redaction failure quarantines the event. | Cloud-side DCR KQL transformations run in Azure *after* data leaves your host and network (no built-in PII/AU detectors). Client-side AMA processors are preview. | Cribl Guard uses probabilistic regex/ML and background AI on workers; framed around GDPR/CCPA/HIPAA with no built-in AU checksum detectors documented. | Elasticsearch `redact` processor runs server-side on a commercial licence (`skip_if_unlicensed` can silently skip redaction). |
| **Selection & transform safety** | **Default deny.** Only event types named by an approved, versioned policy are kept. Signed pack transforms use a bounded, side-effect-free language with static sensitivity checks, so configuration cannot execute arbitrary code. | Collects configured facilities/channels broadly; filtering depends on hand-written KQL transformations (15,360-char cap, 10-column `parse` limit, regex full-match trap). | Flexible JavaScript expressions and auto-discovery on Edge; powerful, but configuration executes arbitrary code and auto-discovery conflicts with default-deny. | Broad integrations plus `script` processors that run arbitrary JavaScript. |
| **Linux syslog transformation** | Receives RFC 5424/3164 over **RELP + mutual TLS** (acknowledged only after durable SQLite commit) or TLS; transforms raw `sshd`, `sudo`, and account-management lines into structured semantic events inside a signed pack (`linux-syslog-security`), drops noise, and redacts secrets before storage. | Forwards raw `Syslog` / `CommonSecurityLog` text lines to Azure; parsing/extraction happens later in DCR KQL or at query time, and raw secrets leave the host unless stripped beforehand. | Strong routing and JS transforms on Stream workers, but requires commercial licensing, manual Sentinel DCR creation per table, and typically Entra client secrets. | Requires Beats/Agent + Logstash + closed-source Sentinel plugin; higher memory footprint per host. |
| **Delivery durability & accounting** | SQLite WAL queue (`synchronous=FULL`), explicit byte caps, dead-letter holding area with audited replay, preflight checks (`bower doctor`), and live DCR drift checks. | AMA's default offline cache is 10 GB and loses data beyond the limit; renaming monitored text files causes duplicates and overwriting loses data. | Persistent queues with block/drop policy and S3 replay; no automated Sentinel DCR/schema drift check. | Persistent queues and Logstash DLQ, but not wired to the Sentinel output plugin. |
| **Tamper evidence** | Hash-chained queue ledger whose head is witnessed by the management plane, plus optional write-once archive verification (`bower archive verify --anchor`). | Not offered at the collector. | Not offered at the collector. | Tamper protection is paywalled at Platinum and tied to Elastic Defend. |
| **Content integrity** | Signed, hash-pinned `.bowerpack` bundles (policy + privacy profile + parsers/transforms + Sigma detections + sample assertions + DCR). Fails closed if unsigned or modified, and cannot be signed if any sample fails. | Unsigned community parsers and manual KQL/DCR templates. | Configuration bundles (Packs) without mandatory cryptographic signature verification at load. | Integration packages; unsigned custom pipelines. |
| **Sentinel plumbing & identity** | **Managed Identity (MSI) by default** on Azure VMs and Azure Arc servers (`BOWER_AZURE_CREDENTIAL=managed-identity`, zero client secrets, single-DCR RBAC via `deploy/bicep/main.bicep`) plus 1-command `bower init linux-syslog` bootstrap. Generates `BowerSecurity_CL`, `kind: Direct` DCR, KQL parsers, and Content Hub solution from one contract. | Native Managed Identity on Azure/Arc VMs; custom JSON tables require PowerShell provisioning and manual DCR authoring. | No built-in Sentinel DCR wizard; one destination per table; typically configured with Entra client ID and secret. | Uses `DefaultAzureCredential` in recent Logstash plugin releases; manual DCR setup. |
| **Control plane & licensing** | **Open source (MIT), self-hosted.** Collectors run on your hosts; the management console runs in your Azure tenant with Entra ID app-role RBAC and four-eyes approvals. Zero per-GB pipeline tax. | Included with Azure; ingestion and transformation billed through Log Analytics/Sentinel meters. | Commercial per-GB / worker licensing; often operated via Cribl.Cloud control plane. | Commercial tiers for enterprise security, redaction and tamper protection. |

## Why use Bower instead of (or alongside) Microsoft AMA?

Teams already running Microsoft Sentinel often ask: *"AMA already uses Managed Identity
(MSI) and takes two clicks to attach: why add Bower?"*

1. **Same zero-secret Managed Identity (MSI) and 2-step setup, with stronger security.** Bower uses **Azure Managed Identity (MSI) by default** (`BOWER_AZURE_CREDENTIAL=managed-identity`) on Azure VMs and Azure Arc-enabled Linux and Windows servers. One `az deployment group create` against `deploy/bicep/main.bicep` provisions `BowerSecurity_CL`, the `kind: Direct` DCR, and grants `Monitoring Metrics Publisher` scoped strictly to that single DCR, with zero Entra app registrations and zero client secrets. On Linux, `bower init linux-syslog` builds and signs the starter pack, wires loopback RELP (zero TLS certificates to manage in `local-msi` mode), generates the HMAC key, and writes the `rsyslog` drop-in and `bower.env` in one command.
2. **AMA forwards raw logs first and filters in the cloud.** For Linux `Syslog` or custom text files, AMA ships the raw message off the host before any DCR KQL transformation runs. If a developer logs a Tax File Number, Medicare number, bearer token, or secret flag in a `sudo` command or application error, that sensitive data has already crossed your network boundary and entered Microsoft's ingestion pipeline, and Microsoft documents that for workspaces outside Europe and Israel, Sentinel processes customer data in a US region even when raw storage remains in Australia. Bower redacts and pseudonymises deterministically **on the host before writing to disk or transmitting**.
3. **AMA has no per-record proof of arrival.** HTTP 2xx or DCR "Bytes Out" metrics do not prove a row is queryable in Sentinel, and `DCRLogErrors` is rate-muted. When an ASD Essential Eight or ISM assessor asks for proof that security events from Linux servers actually arrive in Sentinel, screenshots are rated only *fair* while testing a control with a simulated activity is rated *excellent*. `bower evidence run` automates that canary query and signs the result.
4. **AMA text/syslog pipelines are fragile for structured extraction.** AMA text-log collection has known caveats around file renames, overwrites, and ISO 8601 fractional-second timestamps, and DCR KQL transformations hit hard limits (15,360-character cap, 10 columns per `parse`, full-string regex matching). Bower runs versioned, sample-tested, linear-time transforms on the collector and writes one clean, typed `BowerSecurity_CL` contract.
5. **Bower also works *with* AMA when you want AMA's managed identity.** On Linux Azure VMs and Azure Arc servers where you prefer to reuse AMA's upload channel, set `--output ama-syslog` (`BOWER_OUTPUT=ama-syslog`; see [Quick start: Azure Monitor Agent](azure-monitor-agent.md)). Bower still selects, transforms, and redacts locally before handing the compact base64-encoded envelope to local rsyslog for AMA to upload. Where local accounts are not trusted or you want direct API dead-lettering and per-upload confirmation, keep the default `azure-logs-ingestion` with Managed Identity.

## Why use Bower instead of Cribl Stream or Edge?

Cribl is a strong general-purpose telemetry router for large enterprises routing terabytes across many SIEMs, data lakes, and analytics tools. Bower is a better fit when:

- **You want deterministic, auditable compliance controls rather than programmable JavaScript pipelines.** Cribl's strength (arbitrary JS expressions, dynamic routes, and Cribl Edge auto-discovery) means configuration is executable code and requires careful governance to prevent unintended data exposure. Bower enforces default-deny selection, a total/bounded transform language with static sensitivity flow analysis, and fail-closed redaction.
- **You need Australian-regulated PII protection out of the box without runtime AI.** Bower ships checksum-validated Australian detectors (TFN, Medicare, IHI, ABN, ACN, plus CRN, cards, and cloud/API secrets) that run deterministically before persistence with zero LLM/ML in the runtime path.
- **You do not want a per-GB telemetry tax or hosted control plane.** Bower is MIT-licensed and runs entirely inside your infrastructure and Entra tenant, with a single `BowerSecurity_CL` schema, generated DCRs, and `bower doctor` preflight checks instead of building manual Sentinel DCRs per destination.
- **You need assessor-ready delivery proof and tamper evidence.** Cribl leaves Sentinel arrival verification to manual KQL checks and does not maintain a witnessed hash-chained ledger at the collector.

## When NOT to use Bower

Be clear about boundaries. Bower is deliberately scoped:

- **Keep AMA** for Azure VM Insights, performance counters, Defender for Servers telemetry, and broad infrastructure or Windows Event collection where native Sentinel connectors already meet your privacy and selection requirements.
- **Use Cribl or a general log router** if you need an enterprise-wide, multi-SIEM data fabric routing raw application debug logs, metrics, and traces across dozens of destinations with arbitrary JavaScript enrichment.
- **Use native Sentinel cloud connectors** (Entra ID, Defender XDR, Microsoft 365) where Microsoft already delivers structured first-party security tables directly into Sentinel.

## Next steps

- **Transforming Linux syslog for Sentinel?** Follow [Transforming Linux syslog with Bower](../deployment/linux-syslog-transformation.md) using the signed `linux-syslog-security` pack.
- **Aligning to Australian government or Microsoft guidance?** Read [ACSC and Microsoft logging best practices](../security/logging-best-practices.md).
- **Ready to deploy?** [Choose a deployment](deployment.md) or run [your first verified event](first-event.md).
