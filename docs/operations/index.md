# Keep your security signal healthy

**I'm trying to monitor, troubleshoot or recover a running Bower deployment.**

Start with the suggested fix in the console. Use these guides when you need to investigate a
specific part of the path.

| I'm trying to… | Start here |
| --- | --- |
| Respond to an operational alert | [Alert runbooks](alert-runbooks.md) |
| Investigate a collector or source that has gone silent | [Fleet view](console-fleet.md) and [Source silence](suppression-archive-and-source-silence.md) |
| Issue ingest tokens, set producer scopes or onboard a dev team | [Endpoint controls](console-controls.md) |
| Diagnose events backing up in the queue or set aside (dead-lettered) | [Fleet and queue integrity](fleet-and-queue-integrity.md) and [Queue durability](queue-v5-durability.md) |
| Find out why a test event did not arrive in Sentinel | [Doctor and DCR checks](doctor-and-dcr.md), then [Prove delivery](evidence-bundles.md) |
| Watch live redacted events flowing through a collector | [Live pipeline inspection (tap & top)](tap-and-top.md) |
| Recover from HTTP `409` duplicate-ID conflicts | [Event identity conflicts](event-identity-conflicts.md) |
| Check a failing maintenance or retention job | [Background jobs](background-jobs.md) |
| Automate collector management or deployments with PowerShell | [PowerShell](powershell.md) |

## Preserve the evidence

Do not delete queue files to clear a warning. Keep acknowledgement and cursor state intact.
Follow the recovery guidance in [Queue durability](queue-v5-durability.md) and
[Fleet and queue integrity](fleet-and-queue-integrity.md).

Console screenshots in these guides use synthetic preview data. A screenshot is not evidence
that your deployment has delivered an event.
