# Endpoint controls and fleet operations

Open **Controls** (`/controls`) to govern collector endpoints, onboard development teams,
direct host and cloud agents, and run bounded bulk actions across an environment.
Every mutating action is protected by Entra app-role RBAC, enforces four-eyes approval
where changes affect trust boundaries, and writes an audit record in the same SQLite
transaction.

## Managed producer scopes and dev-team onboarding

Collectors default-deny ingest requests without an approved producer identity scope
([producer scopes](../security/producer-scopes.md)). Rather than editing JSON files by
hand on every host, operators can request scopes centrally and hand developers a
ready-to-use onboarding kit:

1. An operator (`Bower.Operator` or above) submits a scope request on
   **Controls → Producer Scopes** (`POST /api/producer-scopes`) naming the target
   environment (and optional collector ID), producer ID, `application.name`,
   `application.environment`, optional tenant/instance/source fields, pack ID, and reason.
2. A different person with `Bower.Approver` reviews and approves or rejects it
   (`POST /api/producer-scopes/{id}/approve` or `/reject`). Self-approval is refused by
   the API regardless of roles.
3. Click **Onboarding Kit** (`GET /api/producer-scopes/{id}/onboarding`) to generate
   copy-paste integration snippets for the dev team:
   - Producer scope JSON tuple
   - ASP.NET Core `AddBower(...)` setup snippet
   - Smoke-test `curl` command targeting `/v1/events`
   No ingest tokens or secrets are generated or stored by the management API.
4. Active collectors configured with `BOWER_MANAGEMENT_ENDPOINT` and
   `BOWER_MANAGEMENT_COMMAND_TRUSTED_KEYS` run the `managed-endpoint-controls` job every
   minute, fetching `GET /api/collectors/{id}/producer-scopes/deployment`. The response
   is an ECDSA P-256 signed document (`bower.producer-scopes/v1`) bound to that
   collector ID and environment. Verified scopes hot-merge into the collector's
   `ProducerAuthorizationHolder` without a restart.
5. An administrator (`Bower.Administrator`) can revoke an approved scope
   (`POST /api/producer-scopes/{id}/revoke`), removing it from subsequent signed
   deployments. Each verified deployment is valid for 24 hours. A disconnected collector
   falls back to its local startup scopes when its managed grant expires. A successful
   refresh renews the deadline even if the set is unchanged.

Collector registration binds the environment. A conflicting report is denied and audited
as `collector.environment-change-denied`. Machine details show the reported environment
until the collector registers with its bound value again. Before upgrading management, reconcile existing
active bindings against the approved inventory. Move a token-enrolled host with a new
collector-bound enrolment token for the target environment and a fresh approval. For
Entra enrolment, register a new collector ID and approve its environment.

## Collector output and AMA endpoint configuration

Use **Controls → Endpoint & AMA Config** to standardise output delivery and intake
guardrails across an environment or for a specific collector:

- Operators (`Bower.Operator`+) propose a configuration (`POST /api/endpoint-configs`)
  choosing the output mode (`ama-syslog`, `ama-spool`, `azure-logs-ingestion`, or
  `stdout`), AMA syslog facility (`local0`–`local7`) and max bytes, AMA spool directory,
  per-minute ingest rate limit, and whether intake starts paused.
- A different `Bower.Approver` approves or rejects it
  (`POST /api/endpoint-configs/{id}/approve` or `/reject`). Approving a config supersedes
  any prior approved config with the same environment/collector scope.
- Click **Preview `bower.env`** (`GET /api/endpoint-configs/{id}/env`) to export a
  ready-to-apply environment file for systemd, Ansible, or container deployments.
- Collectors also poll `GET /api/collectors/{id}/endpoint-config/deployment` (signed
  `bower.collector-endpoint-config/v1`). When the verified config sets `intakePaused`,
  the collector maintains a configured pause independently of command pauses. Both must be cleared for intake to resume.

## Agent endpoint registry and controls

Docker sidecars, AWS host agents, and cloud forwarders can register and heartbeat to
`POST /api/agents/heartbeat` using `Bower.Collector` authentication. Each agent is bound
to its first-seen principal object ID and starts in `Pending` (paused) until approved:

- **Approve / Pause / Resume / Revoke** (`POST /api/agents/{id}/approve`, `/pause`,
  `/resume`, `/revoke`): `Bower.Approver` approves; `Bower.Operator`+ pauses or resumes;
  `Bower.Administrator` revokes.
- **Reassign target collector** (`POST /api/agents/{id}/target`, `Bower.Administrator`):
  directs an agent to a new collector URL (strictly HTTPS or loopback HTTP, no embedded
  credentials or query parameters). The new `desiredCollectorUrl` and `paused` state are
  returned on the agent's next heartbeat.

## Signed collector intake, drain, and DLQ commands

In addition to `fetch-bundle`, `run-canary`, `reload`, and `rotate-credential`,
administrators (`Bower.Administrator`) can issue four signed runtime-control commands via
heartbeat v2 ([fleet controls](fleet-and-queue-integrity.md#commands)):

| Command | Collector behaviour |
|---|---|
| `pause-intake` | Opens the collector intake gate. `/v1/events` and `/v1/packs/*` return HTTP 503 with `Retry-After: 60`; `/v1/status` reports `"intakePaused": true`. Queued events continue delivering. |
| `resume-intake` | Closes the intake gate and resumes normal ingestion. |
| `drain-queue` | Pauses new intake so the collector can flush its durable queue cleanly before maintenance or decommissioning. |
| `replay-dead-letters` | Re-queues up to 500 oldest dead-lettered events back to `Queued` for retry. |

## Fleet and environment bulk actions

Use **Controls → Fleet Bulk Actions** to target every active collector in an environment
(or an explicit list of collector IDs, bounded to a maximum per request):

- **Bulk signed command** (`POST /api/fleet/bulk/command`): issues one signed command
  across matching active collectors (`Bower.Operator`+ for `fetch-bundle`/`run-canary`,
  `Bower.Administrator` for all other commands). Collectors that did not advertise the
  command capability are skipped with `unsupported-capability`.
- **Bulk policy assignment** (`POST /api/fleet/bulk/policy`, `Bower.Administrator`):
  updates `desiredPolicyHash` across matching collectors.
- **Bulk privacy profile assignment** (`POST /api/fleet/bulk/privacy-profile`,
  `Bower.Administrator`): assigns an approved privacy profile version across matching
  collectors.

Every bulk operation returns per-collector outcomes (`issued`/`assigned` vs `skipped`
with reason) and records a fleet-level audit entry alongside per-collector audit rows.
