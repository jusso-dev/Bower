# Pack runtime event catalogue

`linux-syslog-security` 1.0.0 exposes three signed JSON parsers for RFC 5424 and RFC 3164
syslog records from the [syslog source](../deployment/syslog-source.md) (`BOWER_SYSLOG_CONFIG`,
RELP + mTLS or TLS; see [Transforming Linux syslog](../deployment/linux-syslog-transformation.md)):

- **Parser 0 (`00-sshd-syslog`):** transforms `sshd` and `sshd-session` messages using an
  exact whole-line grammar (preventing username or key-ID IP spoofing, stripping IPv6
  interface scopes) for both failed (`password`, `publickey`, `keyboard-interactive/pam`,
  `none`, `gssapi-with-mic`) and accepted (`password`, `publickey`,
  `keyboard-interactive/pam`, `gssapi-with-mic`) authentication. Produces
  `linux_ssh_authentication`, category `authentication`, action `authentication.attempt`,
  result `success` or `failure`, application `linux-syslog`, with `labels.authMethod` and
  `labels.senderHost`. Policy `BWR-PACK-LINUX-SYSLOG-SSH` 1.0.0 selects; local rule
  `bower-pack-linux-syslog-ssh-failure-001` tags failures (`T1110`).
- **Parser 1 (`01-sudo-syslog`):** transforms `sudo` messages for both privileged command
  execution (`sudo.command`, result `success`) and denials (`sudo.denied`, result `denied`,
  matching `user NOT in sudoers`, `command not allowed`, `authentication failure`, and
  incorrect password attempts). Produces `linux_privilege_escalation`, category
  `privileged-access`, application `linux-syslog`, with `target.name` (run-as user),
  `labels.sudoCommand` (redacted before persistence), `labels.sudoTty` and
  `labels.senderHost`. Policy `BWR-PACK-LINUX-SYSLOG-SUDO` 1.0.0 selects; local rule
  `bower-pack-linux-syslog-sudo-denied-001` tags denials (`T1548.003`).
- **Parser 2 (`02-account-syslog`):** transforms `useradd`, `userdel`, `usermod`,
  `gpasswd`, `groupadd` and `groupdel` messages into `linux_account_management`, category
  `account-management`, actions `account.create`, `account.delete`, `group.create`,
  `group.delete`, `group.member_add` and `group.member_remove`, application `linux-syslog`,
  with `target.type`, `target.name`, optional `target.id`, `labels.accountTool`,
  `labels.targetGroup`, optional `labels.invokingUser` and `labels.senderHost`. Duplicate
  `usermod` shadow-group lines are not selected. Policy `BWR-PACK-LINUX-SYSLOG-ACCOUNT`
  1.0.0 selects; local rule `bower-pack-linux-syslog-priv-group-001` tags additions to
  `sudo`, `wheel`, `root`, `admin`, `docker` or `lxd` (`T1098`).

The pack privacy profile (`linux-syslog-security-privacy` 1.0.0) runs default Australian
redaction (including scrubbing accidental secrets or TFNs inside `sudoCommand`) and
pseudonymises `actor.username` with HMAC before persistence. Unmatched syslog messages
and raw `message` fields are never forwarded.

`linux-ssh-gateway` 1.1.0 exposes one signed JSON parser (index 0). The source
contract is normalized SSH/PAM JSON, with stable original ID, offset timestamp,
username, source IP and exact result `failure`. It produces only
`authentication_failure`, action `authentication.attempt`, result `failure`,
application `ssh-gateway`, environment `production`. Unknown actions stay denied.

Existing `BWR-PACK-SSH-AUTH` 1.0.0 selects eligible events. The pack privacy profile
pseudonymises usernames before persistence. Local rule
`bower-pack-ssh-auth-failure-001` 1.0.0 attaches stable rule hash/version and T1110
metadata to the accepted semantic row. It does not assert an observed password
spray aggregate; matching is per event. Unmapped raw fields are discarded.
Selected events with ambiguous or over-limit detection fields are quarantined
with `pack-detection-failed` before source persistence; they cannot bypass local
detections by adding unrelated labels or attributes. Producer evidence is removed
before evaluation and replaced only by locally computed `bowerDetections`.

`linux-journald-ssh` 1.0.1 exposes one signed JSON parser (index 0) for systemd
journal JSON export records (`journalctl -o json`). Its transform program extracts
account, source address and method from an sshd `MESSAGE` with a bounded regex, keeps
only `SYSLOG_IDENTIFIER` `sshd`, maps the method through a static table to the outcome
reason and converts `__REALTIME_TIMESTAMP` (microseconds) to UTC. It produces only
`authentication_failure`, action `authentication.attempt`, result `failure`,
application `linux-sshd`, environment `production`, original ID `__CURSOR`. Policy
`BWR-PACK-JOURNALD-SSH-AUTH` 1.0.0 selects; usernames are pseudonymised. `MESSAGE`,
host name and other journal fields are never forwarded. A binary (array) `MESSAGE` is
quarantined with `transform-type-error`. Version 1.0.1 only adds `expectFields`
assertions to its samples; parser, policy and privacy profile are unchanged.

`linux-authlog-ssh` 1.3.0 exposes one signed JSON parser (index 0) for plain-text sshd
`auth.log` lines from the [file tail source](../deployment/file-tail-source.md). Its
transform program matches the whole line with an exact grammar: an RFC 3339 or classic
syslog time (impossible dates refused), the `sshd[pid]` or `sshd-session[pid]` tag, and
`Failed <method> for [invalid user ]<user> from <ip> port <n> ssh2`. `password`,
`keyboard-interactive/pam`, `none` and `gssapi-with-mic` must end there; `publickey` must end
with exactly a key (optionally a certificate with its key ID, serial and CA key), except
that an invalid user's public key failure may end without one. The address may carry an
IPv6 scope of at most 15 safe characters, which is not reported. The username and the
certificate key ID, the two client-controlled fields, may not contain spaces, so neither can
move the reported source address. Not selected: `hostbased` (its trailer carries a
client-chosen user and host) and any other method, usernames or key IDs with spaces, key
suffixes on keyless methods, a valid user's keyless public key failure, `message repeated`,
`Invalid user`, `Connection closed`, `Disconnected`, `maximum authentication attempts`,
pam_unix and `Accepted` lines, other programs and lines without a parseable time. It maps
the method through a static table to the outcome reason and converts the time to UTC
(classic times are read as UTC in the evaluation year); the read time is never
substituted. It produces only `authentication_failure`, action `authentication.attempt`,
result `failure`, application `linux-sshd`, environment `production`, original ID the file
source's `file-` id. Policy `BWR-PACK-AUTHLOG-SSH-AUTH` 1.0.0 selects; usernames are
pseudonymised. The line, host name and file path are never forwarded. Version 1.3.0 adds the
keyless `none`, `gssapi-with-mic` and invalid-user public key forms and scoped IPv6
addresses; 1.2.0 replaced 1.1.0's end-anchored match with the exact grammar. The policy and
privacy profile are unchanged.

`windows-security-logon` 1.0.2 exposes one signed JSON parser (index 0) for records from
the [Windows Event Log source](../deployment/windows-event-log-source.md), subscribed
to Security event 4625 only. Its transform program explicitly requires the `Security`
channel even if a subscription binds the pack to another channel, and keeps only provider
`Microsoft-Windows-Security-Auditing` events with `data.LogonType` equal to `3` (network)
and a source address (`data.IpAddress`
must be an address; local console failures with `-` are not selected) and maps the
NTSTATUS `data.SubStatus`, then `data.Status`, through a static table to the outcome
reason (`InvalidCredentials`, `UnknownAccount`, `AccountLockedOut`, `AccountDisabled`,
`AccountExpired`, `PasswordExpired`, `PasswordChangeRequired`, `OutsideLogonHours`,
`WorkstationRestricted`, `LogonTypeNotGranted`, `ClockSkew`, `AuthenticationFirewall`,
otherwise `OtherFailure`). It produces only `authentication_failure`, action
`authentication.attempt`, result `failure`, application `windows-security`, environment
`production`, original ID the source's `winevt-` id. Policy
`BWR-PACK-WIN-LOGON-FAILURE` 1.0.0 selects; usernames (`data.TargetUserName`) are
pseudonymised. Workstation, domain, logon process, computer and the rest of
`EventData` are never forwarded.

Version 1.0.2 narrows selection from 1.0.1: interactive logons and other logon types,
including a missing type, are no longer selected even if they carry a valid source
address. The failure policy and privacy profile are unchanged. Rejection samples cover
interactive loopback logons and missing logon types.

`owasp-asvs-app-logging` 1.0.0 has no parsers. It selects semantic application events sent
to `/v1/events` with twelve `BWR-PACK-ASVS-*` 1.0.0 policies (see the
[ASVS logging pack](asvs-logging-pack.md)), and its privacy profile pseudonymises usernames
and session ids, removes authentication material and raw input by field name, and replaces
CR and LF in every value. Local rules `bower-pack-asvs-mfa-factor-removed-001`,
`bower-pack-asvs-authz-stale-grant-001` and `bower-pack-asvs-backend-tls-failure-001`
(1.0.0) tag matching events per event. `database_audit` events need a separate signed
parser for each audit format; none ships yet.

Other parser configurations without a signed runtime mapping are preview-only.
Cloud packs use their existing semantic agent paths and local detections; no new
cloud raw parser is activated here. DCR templates remain packaged-only.

See [activation, limits, failure codes and Sigma subset](../deployment/packs.md#local-parser-and-detection-activation).
All host demonstrations are local and synthetic. Destination delivery requires a
separate authorised query; no Sentinel delivery or all-software coverage is claimed.

`microsoft-intune` 1.1.0 exposes two signed JSON parsers for records from the
[Microsoft cloud source](../deployment/microsoft-cloud-sources.md). Parser 0 maps
`intune-audit` records (Graph `deviceManagement/auditEvents`): it requires source kind
`intune-audit` and an activity time, maps the activity to the action, the Intune result
through a static table to `success` or `failure` (else `unknown`), the actor to the user
principal name, service principal name or application name in that order, the actor IP
address (canonicalised by the source, or absent) to the source address, and the first
resource to the target. It produces `intune_audit`, category `administrative-activity`,
application `microsoft-intune`, with labels for the audit event id, category, component,
operation type and the names of modified properties. Parser 1 maps
`intune-device-compliance` records (daily `deviceManagement/managedDevices` snapshot): it
requires that source kind and a state other than `compliant`, and produces
`intune_device_compliance`, category `application-security`, action
`device.compliance.<state>`, target the Entra device id, with Intune device id, snapshot
day, operating system, version, ownership, encryption and jailbreak labels. Device names,
modified property values and hardware identifiers are never read by the source. Policies
`BWR-PACK-INTUNE-AUDIT` 1.0.0 and `BWR-PACK-INTUNE-COMPLIANCE` 1.0.0 select. The pack ships
no privacy profile; use `deploy/privacy/microsoft-cloud.yaml` to pseudonymise people,
email addresses and resource names. Local rules: `bower-pack-intune-device-wipe-001`,
`bower-pack-intune-rbac-change-001` 1.1.0 (role changes only, never reads),
`bower-pack-intune-policy-deleted-001` and `bower-pack-intune-jailbroken-001`. Version
1.1.0 adds the audit event id, Intune device id and snapshot day labels, drops the outcome
reason (it repeated the result) and the last sync and grace period labels (parser mapping
limit), and limits the RBAC rule to changes.

`microsoft-power-platform` 1.0.0 exposes two signed JSON parsers for records from the
[Microsoft cloud source](../deployment/microsoft-cloud-sources.md). Parser 0 maps
`dataverse-audit` records (Dataverse `/api/data/v9.2/audits` without `changedata` or
`attributemask`) to `dataverse_audit`, category `administrative-activity`, application
`microsoft-power-platform`, with labels for the Dataverse audit id, environment host,
action code, operation name and calling user id. Parser 1 maps `power-platform-activity`
records (Office 365 Management Activity API `Audit.General` filtered in memory to Power
Platform record types `256`, `30`, `45`, `79`, `187`) to `power_platform_activity`,
category `administrative-activity`, application `microsoft-power-platform`, with labels for
the activity id, record type, record type name, workload and environment id. Policies
`BWR-PACK-DATAVERSE-AUDIT` 1.0.0 and `BWR-PACK-POWER-PLATFORM-ACTIVITY` 1.0.0 select. The
pack ships no privacy profile; use `deploy/privacy/microsoft-cloud.yaml`. Local rules:
`bower-pack-power-platform-dlp-policy-deleted-001`,
`bower-pack-power-platform-environment-deleted-001`,
`bower-pack-dataverse-audit-disabled-001` and
`bower-pack-dataverse-role-privilege-changed-001`.

`microsoft-entra-provisioning` 1.0.0 exposes one signed JSON parser for `entra-provisioning`
records (Graph `/v1.0/auditLogs/provisioning` without `errorInformation.reason` or
`modifiedProperties`). It produces `entra_provisioning`, category `identity-management`,
application `microsoft-entra-provisioning`, with labels for the provisioning id, job id,
error code, error category, source system and target system. Policy
`BWR-PACK-ENTRA-PROVISIONING` 1.0.0 selects. The pack ships no privacy profile; use
`deploy/privacy/microsoft-cloud.yaml` to pseudonymise identity display names. Local rules:
`bower-pack-entra-provisioning-failure-001` and
`bower-pack-entra-provisioning-deprovision-001`.
