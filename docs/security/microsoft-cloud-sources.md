# Microsoft cloud sources: security

This page covers the Microsoft cloud pull source (`Bower.Source.MicrosoftCloud`,
`BOWER_MICROSOFT_CONFIG`): what it may access, how tokens and checkpoints are handled, what
personal information each event type carries, and how to switch a source off. Setup is in
[Microsoft cloud sources](../deployment/microsoft-cloud-sources.md).

## Trust boundary

The collector makes outbound HTTPS requests to Microsoft APIs with a bearer token for one
tenant. This is an outbound trust boundary: API responses are untrusted input, and the token
must never reach anything other than the API it was issued for.

| Control | How |
|---|---|
| Token destination | Each source kind allow-lists exactly one host: `graph.microsoft.com` (`intune-audit`, `intune-device-compliance`, `entra-provisioning`), the configured `https://<env>.crm*.dynamics.com` host (`dataverse-audit`), or `manage.office.com` (`power-platform-activity`). Requests, `@odata.nextLink`, `NextPageUri`, content blob `contentUri`s and stored page links must be HTTPS on that host at the default port with no user info, or the poll fails with `mscloud-host-refused` before any request is sent. A refused link is never stored in the cursor. |
| Redirects | Never followed. A 3xx fails the poll (`mscloud-redirect-refused`). |
| Response size | 16 MiB per response and JSON depth 32; larger fails with `mscloud-response-too-large`. |
| Record size | Values clipped to the envelope limit of the field they map to (128 for actions, target types and Power Platform flow/app names, 256 for labels and identities), with a per-record budget that keeps the escaped record below the pack parser's 32 KiB limit. IP addresses are canonicalised (a `:port` is stripped) or left out, so an odd address never drops the event. |
| Failure reporting | Status, logs and exceptions carry a stable code and the HTTP status only. Response bodies, URLs with queries and tokens are never logged or shown. |
| Default deny | A record becomes an event only through a signed pack parser's match filter, then the Privacy & Secret Protection Engine and default-deny policy. Out-of-scope workloads (for example non-Power-Platform `Audit.General` records or compliant Intune devices) are dropped in memory before any parser. |

## Permissions

Application permissions, read-only, admin consent required. Use a dedicated app registration
(or the collector's managed identity) for Bower, not one shared with other tools.

| Source kind | Permission / role | Licence |
|---|---|---|
| `intune-audit` | Graph `DeviceManagementApps.Read.All` | Intune |
| `intune-device-compliance` | Graph `DeviceManagementManagedDevices.Read.All` | Intune |
| `dataverse-audit` | Dataverse application user with custom role granting only `prvReadAuditSummary` | Power Platform / Dataverse |
| `power-platform-activity` | Office 365 Management APIs `ActivityFeed.Read` | Microsoft 365 / Power Platform |
| `entra-provisioning` | Graph `AuditLog.Read.All` and `Directory.Read.All` | Entra ID P1 or P2 |

`DeviceManagementApps.Read.All` is the permission Microsoft documents as least privileged
for `deviceManagement/auditEvents`. `DeviceManagementManagedDevices.Read.All` allows reading
full device inventory; Bower requests only the compliance fields with `$select` and never
asks for device name, IMEI, serial number, phone number, MAC addresses, email address or
hardware details. For Dataverse, `$select` never requests `changedata` or `attributemask`.
For Entra provisioning, `errorInformation.reason` and `modifiedProperties` are never read.

## Tokens and credentials

- Tokens come from exactly one credential per input: the collector's
  `BOWER_AZURE_CREDENTIAL` (managed identity preferred), or an input's certificate app
  registration. Azure.Identity caches tokens in memory only. Nothing is written to disk,
  the cursor or status.
- Client secrets are refused in configuration. A certificate file stays on disk with the
  collector account's permissions (mode 0600); rotate it in Entra and replace the file,
  then restart.
- A 401 drops the cached credential and acquires one new token, once per request; the
  retries after it reuse that token. A second 401 fails the poll with
  `mscloud-unauthorised`.

## Checkpoints

- One cursor row per input (`mscloud:<id>`) in the queue database's `source_cursors`
  table, with the same file permissions as the queue. It holds times, the source kind and,
  while a window is open, the next page link (and for `power-platform-activity`, remaining
  validated `contentUri`s and the current blob item offset). No credentials are stored.
- The cursor moves past a page or content blob only after every record in it is durably
  queued or definitively dropped. A crash re-reads at most one page or remaining blob tail;
  deterministic event ids make copies queue duplicates.
- A damaged cursor or one written for another source kind fails closed
  (`mscloud-cursor-invalid`): the input stops instead of re-reading an unbounded window.
  To reset an input deliberately, stop the collector and delete its `mscloud:<id>` row.
- Audit APIs keep at most seven days (Activity Feed strictly seven days). A collector
  stopped longer resumes at the seven day floor and counts a gap; that data is not
  recoverable from the API.

## Personal information by event type

Values after the `deploy/privacy/microsoft-cloud.yaml` profile. The profile sets the email
detector to `hmac`: value detectors run before field rules, and the default mask
(`m***@domain`) would otherwise make every user with the same initial and domain share one
pseudonym. Without the profile, the default Australian redaction still masks email
addresses.

| Event type | Personal or sensitive fields kept | Treatment | Never collected |
|---|---|---|---|
| `intune_audit` | Actor UPN or service principal name, actor object id, actor IP address, resource display name | UPN, object id and resource name are HMAC pseudonyms; IP address kept for detections | Modified property old and new values, actor permissions list |
| `intune_device_compliance` | Primary UPN and object id, OS and version, ownership, encryption and jailbreak state | UPN and object id are HMAC pseudonyms; Entra and Intune device ids identify the device | Device name, IMEI, MEID, serial number, phone number, Wi-Fi/Ethernet MACs, email address, hardware inventory, compliant devices |
| `dataverse_audit` | User id, calling user id, target table and record GUID | User id and calling user id are HMAC pseudonyms | `changedata`, `attributemask`, business row values (row CRUD is disabled by default and opt-in per table) |
| `power_platform_activity` | Actor UPN and user key, client IP address, truncated flow/app/policy display name | UPN, user key and display name are HMAC pseudonyms (names truncated to 128 chars before redaction); client IP kept for detections | Non-Power-Platform `Audit.General` workloads (Exchange, SharePoint, Teams, Entra) are dropped in memory before redaction and persistence |
| `entra_provisioning` | Service principal/initiator name and id, target identity type, id and display name, source/target system names, error code and category | Initiator and identity display names are HMAC pseudonyms | `errorInformation.reason` (echoes raw attribute values), `modifiedProperties` values, Entra sign-in and audit logs |

IP addresses are personal information under the Privacy Act 1988 when they can identify a
person. They are kept because sign-in and admin anomaly detection depend on them. If your
policy does not allow that, add `- path: source.ipAddress` with `action: hmac` (or
`remove`) to your privacy profile.

## Switch a source off

1. Remove the input from `BOWER_MICROSOFT_CONFIG` (or unset the variable) and restart the
   collector. The cursor row is kept, so turning it back on resumes within the seven day
   floor.
2. To revoke access at once, remove the API permission, Dataverse role, admin consent or
   app registration in Entra. The input reports `mscloud-permission-denied` and reads
   nothing.
3. To remove the data already delivered, purge it in Log Analytics; Bower keeps queue rows
   only for the delivered retention period (`BOWER_QUEUE_RETENTION_HOURS`).

## Residual risks

- A compromised collector host can use the collector's credential to read what the
  permissions above allow. Keep the identity dedicated and the permissions to this list.
- `ActivityFeed.Read` and `AuditLog.Read.All` allow reading broader workloads than Bower
  requests; Bower enforces its allow-list in memory and rejects non-Power-Platform record
  types at configuration load.
- Audit records written more than the overlap (10 minutes by default) after their activity
  time (or up to 90 minutes for the Office 365 Activity Feed) can be missed unless
  `settleDelaySeconds` and `overlapSeconds` are sized for that latency.
