# Fleet controls and queue integrity

## Per-producer ingest credentials

Instead of one shared token, give each producer its own revocable credential:

```bash
bower token generate --id sidecar-01      # token on stdout, tokens-file line on stderr
```

```text
# /etc/bower/ingest-tokens  (BOWER_INGEST_TOKENS_FILE)
sidecar-01 sha256:3f1c…
customer-portal sha256:9ab2…
```

The file holds SHA-256 hashes only. Remove a line to revoke that producer; the
collector reloads the file within seconds without a restart. Each accepted event
records its producer in `collector.sourceAdapter` (`local-http:sidecar-01`).
`BOWER_INGEST_TOKEN` still works and is producer `default`. Credentials must also
match [producer identity scopes](../security/producer-scopes.md). Ingest defaults
to deny without scopes; single-trust-domain compatibility requires explicit opt-in.

## Policy assignment and acknowledgement

Every heartbeat reports the collector's **policy bundle hash** (policies, packs,
privacy profile). An administrator sets the expected hash:

```http
POST /api/collectors/{id}/desired-policy
{ "policyHash": "sha256:…", "reason": "Roll out linux-ssh-gateway 1.1.0" }
```

The console shows each collector as *In sync*, *Drift* or *Unassigned*; drifted
collectors appear in fleet exceptions. The action is audited.

## Hot reload without restart

Policies (`BOWER_POLICY_DIRECTORY`), signed packs (`BOWER_PACKS` and
`BOWER_PACK_TRUSTED_KEYS`), pack parsers/detections and local privacy profiles
(`BOWER_PRIVACY_PROFILE`) can be reloaded in place without stopping the collector,
closing listener sockets, or interrupting queue delivery:

- **Unix `SIGHUP`:** triggers a serialised atomic reload.
- **`POST /v1/reload`:** authenticated operator endpoint (requires the shared
  `BOWER_INGEST_TOKEN` or a producer listed in `BOWER_TAP_PRODUCERS`, or loopback when
  ingest authentication is off). Returns metadata only (`outcome`, `trigger`, `policyHash`,
  `previousPolicyHash`, `ledgerSequence`, or `errorType` on HTTP 422).
- **Optional file watcher:** set `BOWER_POLICY_WATCH=true` (off by default) to watch
  the configured policy directory, privacy profile and pack files and coalesce rapid saves
  using `BOWER_POLICY_WATCH_DEBOUNCE_MS` (default `500`, range `100`–`30000`). The watcher
  also polls canonical symlink targets (including nested directory symlinks used by
  Kubernetes ConfigMap mounts) and automatically falls back to metadata polling with a
  metadata-only warning (`EventId 1706`) if operating-system watch limits or permissions
  prevent native directory watching.

Before swapping the active snapshot, the collector validates every policy, pack signature,
privacy profile, source route (syslog, Windows Event Log, file tail) and health-record
policy. If any check fails, the reload is rejected with a metadata-only error (`EventId 1702`)
and the previous bundle stays active untouched. Each applied reload records a hash-chained
entry in `queue_config_reloads` bound to the queue ledger head before swapping atomically;
each in-flight event captures one immutable `(redactor, policyEvaluator)` pair so no event
is ever split across two bundles. `/v1/status` exposes `reload` and the updated `policy.hash`,
and the next heartbeat reports the new hashes to management.

Listener addresses, output adapters, TLS server sockets and environment variables still
require a supervised restart (`reload` management command, exit code 75).

## Fleet overview: exceptions and source coverage

`GET /api/overview` is computed at query time from the 15-minute heartbeat
threshold the `collector-staleness` job uses, so its result does not depend on
whether the job has run. A collector is *eligible* when it is `Active` and its
last heartbeat is fresh.

- **Source coverage.** `sourcesReporting` counts `healthy` sources of eligible
  collectors only. `sourcesDegraded` counts every other source, so
  `sourcesReporting + sourcesDegraded` is always every known source and a
  collector that stops reporting cannot improve the score by disappearing.
  `sourcesUnknown` is the part of `sourcesDegraded` with no evidence either way:
  every source of a stale, pending, suspended or revoked collector, and `pending`
  sources (never seen but still inside their first allowance) of eligible
  collectors. `silent`, `never-seen` and any other status stay degraded. The
  console shows unknown as its own *Unknown* row. A fresh heartbeat from an
  authorised, active collector restores its sources.
- **Privacy profile drift.** An eligible collector whose heartbeat reports a
  privacy profile hash other than its assigned version's is a fleet exception and
  counts in `privacyProfileDrift`. `privacyProfileExceptions` lists up to 12 of
  them: the desired assignment (revision, time, version id, profile id, version
  and content hash) against the observed hash and the heartbeat time that
  reported it. `mismatchConfirmed` is true only when that heartbeat arrived at
  least two minutes after the assignment (the collector's heartbeat and
  deployment jobs each run every minute, independently); before that the console
  shows *Awaiting heartbeat* rather than *Not applied*. A collector whose latest
  assignment history row does not assign the version it holds (a concurrent
  change) is counted but not listed, never shown with an invented revision. Rows
  carry hashes and identifiers only, never profile content or key material.
  Unassigned collectors are unaffected; a matching hash clears it. The console
  shows "12 of N shown" when the list is truncated and links each row to the
  assigned version on the privacy profiles page.

## Heartbeat v2

Collectors send `schemaVersion: 2` heartbeats. v2 adds metadata to the v1 body:

- the heartbeat interval (60 s)
- the age of the oldest undelivered event
- the last successful delivery (the last output acknowledgement since start-up;
  management keeps the last time it was told)
- the last canary result
- the command types the collector supports
- command results

Management works out the source health summary (`sourceSummary`) from the per-source
report. Sources that are `pending` (#81) get their own count and are neither healthy
nor degraded.

The design is in [heartbeat v2](../architecture/heartbeat-v2.md). Compatibility:

| Collector | Management | Result |
|---|---|---|
| v1 | v2 | Works as before. The response is the collector record and no commands are sent. |
| v2 | v1 | The extra fields are ignored. The response has no `schemaVersion: 2`, so the collector takes no commands and keeps its results. |
| v2 | v2 | The response holds signed commands and the result ids management recorded. |

### Connectivity

`GET /api/collectors`, `GET /api/collectors/{id}` and the overview exceptions carry a
query-time `connectivity` value:

| Value | Meaning |
|---|---|
| `online` | Heartbeating normally. |
| `stale` | No heartbeat for more than 2 intervals, so it shows within 2 minutes. Reported intervals are limited to 15–300 s, so `stale` always comes before `offline`. |
| `offline` | No heartbeat for 15 minutes (the `collector-staleness` threshold). |
| `unhealthy` | Heartbeating, but every heartbeat for at least 15 minutes reported a failing delivery status. |
| `pending`, `suspended`, `revoked` | The lifecycle state. |

This sits apart from the 30-day inactivity suspension below.

### Commands

Commands travel outbound only, inside the heartbeat response. Nothing connects in to a
collector. The set is closed:

| Command | Collector action | Role to issue |
|---|---|---|
| `fetch-bundle` | Fetches the signed privacy profile assignment now (`managed-privacy-profile` job). Management privacy mode only. | `Bower.Operator` |
| `run-canary` | Queues one synthetic `collector_canary` event through redaction and policy. `queued` means local admission, not Sentinel arrival. Use an evidence bundle for delivery proof. | `Bower.Operator` |
| `reload` | Graceful supervised restart (exit code 75), at most once every 10 minutes. Refused (`reload-validation-failed`, without using the 10-minute slot) when the restarted collector could not load a file its running configuration names: packs, trusted keys, privacy key, source configurations and routes, syslog TLS files, expectations, scopes, tokens or relay files. Changed environment variables need a supervisor restart. | `Bower.Administrator` |
| `rotate-credential` | Registers a new key-bound credential and switches to it; the old one stays valid until the new one is used. Token-enrolled collectors only: Entra collectors never advertise it, so it cannot be issued to them. Result `credential-rotated`, or `failed` with `rotation-refused`, `rotation-failed` or `not-enrolled`. | `Bower.Administrator` |
| `pause-intake` | Rejects new HTTP intake on `/v1/events` and `/v1/packs/*` with HTTP 503 (`Retry-After: 60`) while continuing to deliver already queued events. `/v1/status` reports `intakePaused: true`. | `Bower.Administrator` |
| `resume-intake` | Resumes HTTP intake after a pause or drain. | `Bower.Administrator` |
| `drain-queue` | Pauses new intake so existing queued events can flush cleanly before maintenance. | `Bower.Administrator` |
| `replay-dead-letters` | Re-queues up to 500 oldest dead-lettered events back into the delivery queue (`dead-letters-replayed` or `no-dead-letters`). | `Bower.Administrator` |

For fleet-wide bulk commands, managed producer scopes, AMA endpoint configs and agent controls, see [endpoint controls](console-controls.md).

```http
POST /api/collectors/{id}/commands
{ "command": "run-canary", "reason": "Check the pipeline after a firewall change", "expiresInMinutes": 15 }

GET /api/collectors/{id}/commands
```

Management signs each command once with `BOWER_MANAGEMENT_COMMAND_SIGNING_KEY_FILE`
(ECDSA P-256). It binds the command to the collector id, a random nonce and an expiry of
1–60 minutes (default 15). Without the key, issuing returns 503 and everything else
keeps working. A command can only be issued to an active collector that advertised it
on its last heartbeat. At most 16 can be outstanding per collector.

Collectors trust the PEM public keys in `BOWER_MANAGEMENT_COMMAND_TRUSTED_KEYS`. Without
them a collector advertises nothing and refuses every command. The collector:

1. Verifies the signature, collector id, closed set and validity window. It allows
   5 minutes of clock skew.
2. Records the command in a durable ledger (`management-commands/ledger.json` next to the
   queue).
3. Runs the command once, from a hosted worker rather than the heartbeat job.
4. Reports the result on the next heartbeat until management acknowledges it.

A replayed, forged, expired, unknown or unsupported command is refused with a code, as
listed in the design note. Only signature-verified documents are reported with their
command id.

Overdue commands are expired by the v2 heartbeat exchange and by the 5-minute
`collector-staleness` job. The job covers offline, suspended and v1 collectors. Reads
show them as `expired` straight away.

Management audits every step:

- `collector.command-issued:<command>`
- `collector.command-refused` (an unknown command at the API)
- `collector.command-forbidden:<command>` (the caller's role may not issue it)
- `collector.command-delivered`
- `collector.command-succeeded`, `-failed` and `-rejected`
- `collector.command-expired`
- `collector.command-result-unknown` (a result for a command management never issued)

### Token enrolment and credential rotation

Collectors without an Azure identity set `BOWER_MANAGEMENT_AUTH=enrolment` and enrol
with a one-time token from the console's **Enrolment** page
([identity and RBAC](../security/management-identity-and-rbac.md#token-enrolment-for-collectors-without-an-azure-identity),
[design](../architecture/collector-enrolment.md)). The `management-heartbeat` job:

1. Exchanges a token it has not used or seen refused (`BOWER_MANAGEMENT_ENROLMENT_TOKEN_FILE`),
   once. A refused token is not retried; supply a new one. With
   `BOWER_MANAGEMENT_ENROLMENT_TOKEN_REMOVE_AFTER_USE=true` (set by the
   [native installers](../deployment/installers.md)) it then deletes the token file.
2. Reports nothing until it holds an unexpired credential.
3. Registers and heartbeats with a 5-minute assertion signed by its key.
4. Rotates the credential when 10 of its 30 days remain. A failed rotation keeps the
   current credential and is retried on the next run.

An administrator revokes a token or credential on the Enrolment page, or with
`POST /api/enrolment-tokens/{id}/revoke` and
`POST /api/collectors/{id}/credentials/{credentialId}/revoke`. A revoked credential is
refused on the next heartbeat. To recover a collector whose credential expired (offline
for 30 days) or was revoked, give it a new token; it returns to `Pending`. A suspended
collector must be reinstated first.

### Proxies and TLS inspection

The management channel honours the standard `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`
variables. To use one proxy for management only, or to keep credentials out of the
environment, set:

```text
BOWER_MANAGEMENT_PROXY=http://proxy.corp.example:3128
BOWER_MANAGEMENT_PROXY_USERNAME=bower-collector
BOWER_MANAGEMENT_PROXY_PASSWORD_FILE=/run/secrets/proxy-password
BOWER_MANAGEMENT_CA_BUNDLE=/etc/bower/tls-inspection-ca.pem
```

The proxy URL must not contain credentials. The collector refuses to start if it does,
and the error never repeats the value. The password is read once at start-up and is
never logged, hashed or reported.

`BOWER_MANAGEMENT_CA_BUNDLE` adds roots to the platform roots, for a TLS-inspection
proxy that re-signs traffic. Certificate and host name verification are never turned
off. The configuration hash includes the proxy scheme, host and port, whether
credentials are set, and the CA bundle path.

These settings cover the heartbeat, commands and managed privacy profile requests. The
Entra token and Logs Ingestion clients follow the standard proxy variables.

Note for macOS hosts: Apple's verifier refuses TLS leaf certificates valid for more than
825 days, including ones issued by a CA in the bundle.

### Collectors behind a relay

A collector with no route to Azure can send its events and its management traffic through
a [relay](../deployment/relay.md). Set `BOWER_MANAGEMENT_VIA_RELAY=true` with token
enrolment: enrolment, heartbeats, commands, credential rotation and managed privacy
profiles go through the relay's tunnel with TLS to management end to end, so the
collector record, approvals and connectivity states work exactly as for a directly
connected collector. The relay is its own collector record.

## Inactive collectors

The `collector-inactivity` job (daily, 02:00 UTC) suspends approved or active
collectors that have not reported for `BOWER_COLLECTOR_INACTIVE_DAYS` (default 30).
A suspended collector's heartbeats are refused until an administrator reinstates it:

```http
POST /api/collectors/{id}/reinstate
{ "reason": "Host returned from maintenance" }
```

## Holding area and replay

Events that can never be delivered (4xx, preflight failures, attempt limit) are
dead-lettered, never deleted. Inspect and replay them with metadata only:

```bash
bower queue dead-letters --database /var/lib/bower/queue.db
bower queue replay --database /var/lib/bower/queue.db --code preflight-   # or --event <id>
```

Replay resets the attempt count and returns events to the queue. Heartbeats report
the dead-letter count, `oldestDeadLetterAgeSeconds` and `recovery` state, which the
console shows per collector and fleet-wide. Automatic dead-letter expiry is disabled by
default; when `BOWER_DEAD_LETTER_RETENTION_DAYS` is opted into, every purge writes a
hash-chained evidence entry in `queue_dead_letter_purges` before removing expired rows.

## Tamper-evident queue ledger

Every accepted event gets an entry in an append-only hash chain: each entry commits
to the previous entry, the event id, a SHA-256 of the stored (already redacted)
payload and the receive time. Retention marks entries as purged in the same
transaction. Queue schema v5 folds each contiguous purged run into a hash-bound
checkpoint, including runs behind unresolved events. Verification binds each live
row to its enqueue sequence, so a later replay of the same event ID is a separate
incarnation. See [queue v5 migration and limits](queue-v5-durability.md).

```bash
bower queue verify --database /var/lib/bower/queue.db [--expect-head 902114:<hash>]
```

Verification reports modified payloads, rows deleted outside retention, injected
events, rewritten entries and sequence gaps.

Back up and restore a queue (online, metadata-only manifest, refuses to overwrite) with
`bower queue backup --database FILE --output BACKUP` and
`bower queue restore --backup BACKUP --database FILE`; see
[Upgrades, backup and recovery](../production-readiness/04-upgrade-backup-recovery.md).

**External witness.** Each heartbeat sends the ledger head to management, which keeps
the last one per collector. A later head with a lower sequence, or the same sequence
with a different hash, marks the collector `ledger-regression` and writes a
`collector.ledger-regression` audit row. Someone with write access to the collector's
database can rewrite its local chain, but cannot rewrite what management already
witnessed. This supports ISM expectations that logs are protected from unauthorised
modification, including by service providers.
