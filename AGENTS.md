# Bower contributor instructions

## Purpose

Bower is a self-hosted security telemetry bridge. It follows
`Collect → Select → Arrange → Deliver → Prove`: semantic application security
events become validated, redacted, durable Microsoft Sentinel signal.

Bower is not a generic log shipper, APM system, SIEM, AMA replacement, hosted
control plane, or runtime AI filter.

## Architecture and repository map

- `src/Bower.Contracts`: immutable event contracts and serialization.
- `src/Bower.Abstractions`: shared runtime interfaces and bounded HTTP helpers.
- `src/Bower.PolicyEngine`: deterministic, explainable event selection.
- `src/Bower.Redaction`: Privacy & Secret Protection Engine with modular detectors (AU identifiers, financial, secrets, crypto), policy actions and privacy metadata; redacts before persistence.
- `src/Bower.Persistence`: SQLite queue, cursors, delivery state and evidence.
- `src/Bower.Core`: source-to-policy-to-queue orchestration.
- `src/Bower.Jobs`: in-process cron scheduler for recurring maintenance and health jobs.
- `src/Bower.Integrity`: ECDSA signing and canonical JSON for packs and evidence.
- `src/Bower.Packs`: signed, versioned packs (policy, privacy, parsers, Sigma detections in `Detection/`, samples, DCR).
- `src/Bower.Evidence`: Sentinel query-verified, signed evidence bundles.
- `src/Bower.Sdk`: semantic developer API and transports.
- `src/Bower.Cli`: operator CLI (`bower`) for policy, privacy, packs, queue, evidence, doctor, and bundle workflows.
- `src/Bower.Collector`: local HTTP collector host, including the relay role (`Relay/`, mutual TLS listener and management tunnel).
- `src/Bower.Functions.Collector`: serverless Azure Functions collector (Entra-authenticated, no durable queue).
- `src/Bower.Management.Api`: Entra-protected fleet, approval and audit API.
- `ui/Bower.Management.Web`: tenant-controlled operational console.
- `src/Bower.Output.*`: bounded delivery adapters (`AmaSpool`, `AzureLogsIngestion`, `AmaSyslog`: local `/dev/log` for Azure Monitor Agent on Linux (`BOWER_OUTPUT=ama-syslog`); `S3`: NDJSON objects in Amazon S3, and `Http`: Splunk HEC or NDJSON endpoints, both extra sinks and never Sentinel delivery).
- `src/Bower.Source.Aws`: AWS security telemetry parsers (CloudTrail, GuardDuty, Security Hub, CloudWatch), EventBridge/SNS/S3 queue message parser and Firehose log object reader.
- `src/Bower.Source.Gcp`: Cloud Audit Logs and Security Command Center mapper for Pub/Sub messages.
- `src/Bower.Forwarding`: shared collector client for agents (at-least-once acknowledgement rule) and the relay output and wire contract.
- `src/Bower.Agent.Cloud`: AWS SQS and Google Pub/Sub forwarder host.
- `src/Bower.Pipeline`: declarative telemetry pipeline model, templates and validation, and the bounded parser transform language (`Transforms/`).
- `src/Bower.Dcr`: Data Collection Rule health assessment and Sentinel schema definitions.
- `src/Bower.Source.Docker`: read-only Docker json-file discovery, tailing and event mapping.
- `src/Bower.Source.Syslog`: RFC 5424/3164 syslog over TCP, TLS and UDP, routed to signed pack parsers (collector `BOWER_SYSLOG_CONFIG`).
- `src/Bower.Source.File`: security-selected local file tail (operator-named files under allowed roots, no wildcards), routed to signed pack parsers with durable cursors (collector `BOWER_FILE_CONFIG`).
- `src/Bower.Source.WindowsEventLog`: channel and event ID allow-listed Windows Event Log subscriptions with durable bookmarks, mapped by signed pack parsers (Windows collector, `BOWER_WINDOWS_EVENTLOG_CONFIG`).
- `src/Bower.Source.MicrosoftCloud`: least-privilege pull of Microsoft cloud admin and audit APIs (Intune audit and device compliance, Dataverse audit, Power Platform / Power Automate activity, and Entra provisioning) with bounded HTTPS, a token host allow-list and durable per-page/blob cursors, mapped by signed pack parsers (collector `BOWER_MICROSOFT_CONFIG`). Not the Unified Audit Log or an audit archive.
- `src/Bower.Source.SqlServer`: SQL Server Extended Events / audit polling library (EF Core SQL Server; not referenced by AOT executables).
- `src/Bower.Agent.Docker`: Docker sidecar that forwards opted-in container security events.
- `src/Bower.ServiceDefaults`: opt-in OpenTelemetry host defaults; inert unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
- `src/Bower.AppHost`, `tools/Bower.DevSinks`, `tests/Bower.AppHost.Tests`: Aspire local development and integration-test harness with local stand-in destinations (development only, never deployed). See `docs/getting-started/aspire.md`.
- `packs`: signed content packs (`linux-syslog-security`, `linux-ssh-gateway`, `linux-journald-ssh`, `linux-authlog-ssh`, `windows-security-logon`, `aws-security`, `gcp-security`, `owasp-asvs-app-logging`, `microsoft-intune`, `microsoft-power-platform`, `microsoft-entra-provisioning`).
- `deploy/aws`, `deploy/gcp`: CloudFormation and Terraform for cloud signal and the S3 output policy (plan-only by default).
- `deploy/azure-function`: Bicep for the Azure Functions collector (Flex Consumption, managed identity; plan-only by default).
- `deploy/azure-serverless`: simplified single-stack Azure serverless hosting (APIM + Azure Functions collector + Key Vault + durable Service Bus + canonical Sentinel DCE/DCR, without Container Apps/ACR/Management Console/NFS/WAF; plan-only by default). See `docs/azure/serverless-hosting.md`.
- `deploy/azure-webapp`, `deploy/docker/hosted`: private App Service pilot (Bicep, ephemeral queue) and hardened Compose for a hosted HTTPS collector. See `docs/deployment/hosted-collectors.md`.
- `deploy/installers`, `deploy/ansible`: deb, rpm and MSI packages, offline installers with a pre-seeded enrolment token, and an example Ansible role. See `deploy/installers/AGENTS.md`.
- `powershell`: PowerShell 7.4+ modules (events, management, plan-first deployment, privacy tooling). See `powershell/AGENTS.md`.
- `schemas`, `policies`, `deploy`, `docs`, `tests`: versioned product assets.

Inspect nearest `AGENTS.md` before editing.

## Commands

```bash
dotnet restore
dotnet build --configuration Release
dotnet test --configuration Release   # Microsoft.Testing.Platform runner
dotnet format --verify-no-changes
docker compose build
cd ui/Bower.Management.Web && npm ci && npm run lint && npm test && npm run build
pwsh -NoProfile -File powershell/build.ps1   # PSScriptAnalyzer + Pester
DOCKER_CONTEXT=orbstack aspire run --apphost src/Bower.AppHost -lp http   # local harness
DOCKER_CONTEXT=orbstack BOWER_ASPIRE_TESTS=1 dotnet test --project tests/Bower.AppHost.Tests
```

Regenerate NuGet lock files with `dotnet restore --force-evaluate -p:Version=1.0.0`:
project references stay `[1.0.0, )`, which locked-mode restore accepts for any
`VERSION`. Without the property every lock file churns to the current version.
The `lab/**` probe projects are outside `Bower.sln` but have their own lock files
(`find lab -name packages.lock.json`); regenerate those too whenever
`Directory.Packages.props` changes, or CI fails with NU1004.

## Invariants

- Keep evaluation deterministic. Configuration cannot execute arbitrary code.
- Default deny unknown events. Never weaken tests or bypass policy validation.
- Redact before persistence. Treat redaction failure as security failure.
- Never log secrets, credentials, tokens, cookies, unrestricted bodies, or raw
  payloads. Status commands return metadata only.
- Preserve cursor correctness, queue durability, idempotency and acknowledgement
  semantics. Never delete before acknowledgement.
- Never claim Sentinel delivery without destination query validation. Simulated
  evidence must say `simulated`.
- Never load an unsigned pack or one signed by an untrusted key.
- Keep `SentinelSchema.Default`, the Bicep template and generated DCRs identical.
- Use supported Azure Monitor ingestion APIs only, least privilege, and no
  persisted access tokens.
- Schemas evolve additively by default. Required-field changes need explicit
  approval, version bump, compatibility tests and migration notes.
- Policy changes need version bump, stable hash, population diff and tests.
- New adapters require bounded input, cancellation, durable cursor tests,
  malformed-input tests, backpressure and scoped `AGENTS.md`.
- Queue or redaction changes require crash/recovery or adversarial tests.
- Do not add dependencies without written justification in
  `docs/architecture/dependencies.md`.
- Never move event delivery, acknowledgement or queue state into scheduled jobs.
- Update docs, schemas and event catalogue with behavior changes.

## Pull requests and definition of done

Keep changes focused. Explain security and compatibility impact. Add tests before
marking work complete. Run build, tests and formatting. Report limits honestly;
inaccessible evidence cannot pass. Do not turn Bower into general logging.
