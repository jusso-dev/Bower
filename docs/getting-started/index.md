# Security events you can trust

Bower carries high-value security events from your applications, servers and cloud accounts
to Microsoft Sentinel. It keeps only the events your approved policy allows, removes or masks
sensitive details on the host before anything is stored, and lets you prove a test event
actually arrived in Sentinel.

You run Bower in your own infrastructure. The console belongs to your tenant.

## Start with what you're trying to do

| I'm trying to… | Start here | Time / prerequisites |
| --- | --- | --- |
| **Send high-value security logs from my application** (C#, Node/Next.js, Python, Go, Rails, Laravel, Spring Boot, or HTTP) | [Send high-value security logs from your app](send-app-logs.md) | ~5 min locally; no Azure tenant needed to test. |
| **See concrete examples of what a good security log looks like** | [High-value security log examples](../developer-integration/high-value-examples.md) | Copy-paste JSON & code examples, plus what not to send. |
| **Prove an event actually arrived in Microsoft Sentinel** | [Your first verified event](first-event.md) | Requires a deployed console, collector, Sentinel workspace and Entra roles. |
| **Collect SSH, `sudo` and account logs from Linux servers** | [Transform Linux syslog](../deployment/linux-syslog-transformation.md) | Managed Identity (`local-msi`) or offline/package install. |
| **Decide how to deploy Bower in my environment** (Linux, Windows, containers, AWS, GCP, AMA, relays) | [Choose a deployment](deployment.md) | Maps your environment to the right deployment guide. |
| **Compare Bower against AMA, Cribl or Elastic** | [Why Bower (over AMA, Cribl, and Elastic)](why-bower.md) | Decision guide and boundaries (including when not to use Bower). |
| **Align with ACSC ISM, Essential Eight or OWASP ASVS 5.0** | [ACSC and Microsoft logging best practices](../security/logging-best-practices.md) · [ASVS pack](../security/asvs-logging-pack.md) | Control mappings and verified standard IDs. |
| **Find my way around the management console or guides** | [All guides](../guides/index.md) · [Console tour](../guides/console-tour.mdx) | Role-based dashboard tour and task guides. |
| **Diagnose a collector, queue or Sentinel delivery issue** | [Operations guides](../operations/index.md) | Runbooks, `bower doctor`, `bower tap` and recovery steps. |
| **Run Bower locally to contribute or test outputs** | [Local development with Aspire](aspire.md) | Local collectors + stand-in destinations (does not prove Sentinel delivery). |

## How Bower handles every event

1. **Collect.** An application, server source or cloud forwarder sends a security event (such as a failed sign-in or role change) to a collector you run.
2. **Select.** An approved, versioned policy decides whether to keep it. Unknown event types are denied by default and explained.
3. **Arrange.** Bower structures the event and redacts sensitive fields (Australian identifiers, cards, secrets, tokens) **before persistence**.
4. **Deliver.** A durable, hash-chained SQLite queue handles retries, dead letters and acknowledged delivery.
5. **Prove.** For a canary, a Sentinel query looks for the exact test event and records the observed result in an evidence bundle (signed when a signing key is configured; otherwise unsigned).

:::info[Acceptance is not proof]

A collector accepting an event (`HTTP 202`) or an API returning `2xx` is one step along the
path. Only finding the exact test event in Microsoft Sentinel proves delivery. A simulated
run is labelled **simulated** and does not prove arrival.

:::

## What Bower is (and is not)

Bower is a **self-hosted security telemetry bridge and privacy gateway**. It is **not** a
general log shipper, a SIEM, an application performance monitor (APM) or a replacement for
Azure Monitor Agent's infrastructure monitoring.

Keep your existing logger or APM for debug traces and metrics; send Bower the security
decisions your SOC needs to detect and investigate incidents.
