# Guides

**Find a task-oriented guide based on what you are trying to do.**

## I'm trying to send security logs from an application

| I'm trying to… | Open this guide |
| --- | --- |
| Send my first high-value app event in 5 minutes (local test) | [Send high-value security logs from your app](../getting-started/send-app-logs.md) |
| See concrete JSON and code examples of high-value events (and what not to send) | [High-value security log examples](../developer-integration/high-value-examples.md) |
| Instrument an ASP.NET Core / .NET app with the typed SDK | [ASP.NET Core instrumentation](../developer-integration/aspnetcore.md) |
| Instrument Next.js, Node.js, Python, Go, Rails, Laravel or Spring Boot | [Security events from web frameworks](../developer-integration/asvs-logging-frameworks.md) |
| Map an existing custom log format (JSON, CSV, key=value, regex) | [Custom log parser generator](../developer-integration/custom-log-parser.md) and [Transform language](../developer-integration/transform-language.md) |

## I'm trying to install Bower or connect a host or cloud source

| I'm trying to… | Open this guide |
| --- | --- |
| Pick the right deployment model for my environment | [Choose a deployment](../getting-started/deployment.md) |
| Transform Linux `sshd`, `sudo` and account syslog into Sentinel | [Transform Linux syslog](../deployment/linux-syslog-transformation.md) |
| Install deb, rpm or MSI packages, offline bundles or Ansible | [Linux and Windows packages](../deployment/installers.md) |
| Collect Windows Event Logs or Windows Event Forwarding | [Windows Event Log](../deployment/windows-event-log-source.md) · [WEF](../deployment/windows-event-forwarding.md) |
| Tail allow-listed local files or systemd journald | [Local files](../deployment/file-tail-source.md) · [systemd journald](../deployment/journald-source.md) |
| Run Bower in containers or tail opted-in Docker containers | [Container images](../deployment/container-images.md) · [Docker sidecar](../deployment/docker-sidecar.md) |
| Collect AWS or Google Cloud security findings | [AWS](../deployment/aws.md) · [Google Cloud](../deployment/gcp.md) |
| Pull Microsoft Intune audit and device compliance events | [Microsoft cloud sources](../deployment/microsoft-cloud-sources.md) |
| Forward events across a segmented network | [Relay networks](../deployment/relay.md) |

## I'm trying to protect sensitive data or manage packs

| I'm trying to… | Open this guide |
| --- | --- |
| Understand built-in Australian PII and secret redaction | [Privacy & Secret Protection Engine](../privacy/privacy-secret-engine.md) |
| Add custom redaction rules for our own identifiers | [Custom redaction rules](../privacy/custom-redaction-rules.md) |
| Version, review and roll out privacy profiles from the console | [Managed privacy profiles](../privacy/managed-privacy-profiles.md) · [Privacy editor](../operations/console-privacy-editor.md) |
| Build, test and sign a `.bowerpack` bundle | [Signed packs](../deployment/packs.md) |

## I'm trying to use the management console

The Bower console explains what your machines are doing and what needs attention. Start in
the simple view; open technical pages when you need more detail.

![Bower reports with synthetic preview data](../images/bower-management-viewer-reports.png)

| I'm trying to… | Open this guide |
| --- | --- |
| Take a visual tour of every console page | [Console tour](console-tour.mdx) |
| Finish first-time setup | [Setup wizard](../operations/console-onboarding.md) |
| See whether data is flowing | [Home](../operations/console-home.md) |
| Understand the simple view and reports | [Simple view and Reports](../operations/console-simple-view.md) |
| Find a machine that needs attention | [Fleet and collector details](../operations/console-fleet.md) |
| Govern collector endpoints or onboard an app team | [Endpoint controls](../operations/console-controls.md) |
| Connect a new source with two-person review | [Guided source setup](../operations/console-sources.md) |
| Protect a field with the guided editor | [Privacy editor](../operations/console-privacy-editor.md) |
| Look up an unfamiliar term or checklist item | [Help and checklist](../operations/console-help.md) |

### Know who can make a change

Viewers can read status. Operators prepare configuration changes. Approvers review requests.
Administrators manage setup and lifecycle actions. Some actions require a different person
to approve them. The API enforces access even if someone opens a technical page directly.
Read [Roles and identity](../security/management-identity-and-rbac.md).
