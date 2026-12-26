# Choose a deployment

**I'm trying to work out how and where to deploy Bower for my environment.**

Pick the row that matches what you are trying to collect or where your workloads run. Once
your collector is up, return to [Your first verified event](first-event.md) to prove arrival
in Microsoft Sentinel.

## Match your scenario

| I'm trying to… | Start here | What to know up front |
| --- | --- | --- |
| **Self-host the full Bower stack on Microsoft Azure** | [Bower on Microsoft Azure](../azure/index.md) · [Azure reference architecture](../azure/reference-architecture.md) · [Azure deployment guide](../azure/deployment-guide.md) | Zero-trust Bicep stack (`deploy/azure/main.bicep`) with internal Container Apps, Premium NFSv3 single-writer SQLite WAL, Key Vault PE, Application Gateway WAF v2, Sentinel DCE/DCR, and 7 official-icon diagrams. |
| **Host simplified serverless collection on Azure (Functions + APIM + Key Vault only)** | [Simplified serverless hosting](../azure/serverless-hosting.md) | Single-stack `deploy/azure-serverless/` deployment (APIM + Flex Consumption Functions + Key Vault + optional Service Bus + Sentinel DCE/DCR), with no Container Apps, ACR, NFS, or Management Console. |
| **Self-host Bower on-premises (RHEL 9 containers, VMware Tanzu, Docker Compose)** | [Bower on-premises hosting](../on-prem/index.md) · [RHEL 9 Podman Quadlets](../on-prem/rhel-containers.md) · [VMware Tanzu (TKG)](../on-prem/vmware-tanzu.md) | Production stacks under `deploy/on-prem/` with SELinux `:Z` rootless Quadlets, Tanzu Contour `HTTPProxy` + vSAN RWO PVCs + Harbor + NSX-T NetworkPolicies, and mTLS DMZ relay support. |
| **Send security events from my own web app or API** | [Send high-value security logs from your app](send-app-logs.md) and [High-value examples](../developer-integration/high-value-examples.md) | Run a collector beside your app (loopback or internal HTTPS) and issue a scoped ingest token per application. |
| **Transform Linux SSH, `sudo` and account logs for Sentinel** | [Transform Linux syslog](../deployment/linux-syslog-transformation.md) | Supports zero-secret Managed Identity (`local-msi`) on Azure VMs and Arc servers with the signed `linux-syslog-security` pack. |
| **Install Bower as a service on Linux or Windows hosts** | [Linux and Windows packages](../deployment/installers.md) | deb, rpm, MSI, offline enrolment bundles and Ansible role. |
| **Collect Windows Security events** | [MSI installer](../deployment/installers.md), [Windows Event Log](../deployment/windows-event-log-source.md) and [Windows Event Forwarding](../deployment/windows-event-forwarding.md) | Current native source uses a narrow channel/event ID allow-list; WEC-first rollout remains in progress. |
| **Run Bower in Docker or alongside containers** | [Container images](../deployment/container-images.md), [Management console](../deployment/console-image.md) and [Docker sidecar](../deployment/docker-sidecar.md) | Mount a durable volume for the SQLite queue; containers must explicitly opt in. |
| **Send events from Linux Azure VMs / Arc servers through Azure Monitor Agent** | [Quick start: Azure Monitor Agent](azure-monitor-agent.md) | Compare the [three Azure paths](../deployment/ama-syslog-output.md#which-azure-path) first: local syslog lets any local account write rows unless isolated. |
| **Collect from AWS EC2 hosts using the CloudWatch agent** | [Quick start: AWS CloudWatch agent](aws-cloudwatch-agent.md) | Events reach CloudWatch Logs before Bower redacts them; keep CloudWatch retention short. |
| **Bring in AWS security findings (GuardDuty, Security Hub, CloudTrail)** | [AWS security sources](../deployment/aws.md) | Uses EventBridge → SQS with IAM-role credentials and Australian region pinning (no stored AWS keys). |
| **Bring in Google Cloud security findings (SCC, Admin Activity)** | [GCP security sources](../deployment/gcp.md) | Uses Pub/Sub with ADC / Workload Identity Federation (key files are refused). |
| **Run a serverless collector on Azure Functions (or accept logs from anywhere / 3rd parties via APIM)** | [Azure Functions collector](../deployment/azure-function.md) · [APIM & third-party ingest](../deployment/azure-function.md#hosting-behind-azure-api-management-send-from-anywhere--external-third-parties) | Entra-authenticated Flex Consumption; put Azure API Management in front for public/partner mTLS + per-partner scopes. No local durable queue (tracked in issue #137). |
| **Collect from a segmented or restricted network** | [Relay networks](../deployment/relay.md) | Mutual TLS, explicit collector allow-list and management tunnel. |
| **Ship a secondary copy to Amazon S3 or Splunk HEC** | [Amazon S3 output](../deployment/s3-output.md) · [Splunk HEC / NDJSON output](../deployment/http-splunk-hec-output.md) | Extra sinks only; never replace Sentinel delivery verification. |

## Planned deployment paths

Kubernetes container sources, full WEC/GPO rollout and signed air-gapped bundle workflows are
still being developed. An offline installer does not mean the entire product supports
disconnected operation. Track [open work on GitHub](https://github.com/jusso-dev/Bower/issues)
and use the current deployment guides as the source of truth.

Infrastructure templates are plan-first. Review the plan, identities and cost before applying
it. [Cloud permission context](../deployment/cloud-permission-context.md) explains what each
credential is allowed to do.
