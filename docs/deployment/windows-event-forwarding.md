# Windows Event Forwarding to a Bower WEC host

Use this when many Windows hosts need to send a short list of security events and you don't
want an agent on each one. The hosts forward with built-in Windows Event Forwarding (WEF) to
one Windows Server running the Windows Event Collector (WEC) service and the Bower collector.
The collector reads `ForwardedEvents` with the [Windows Event Log
source](windows-event-log-source.md). Why this design: [decision record](../architecture/windows-event-forwarding-decision.md).

```text
member servers ──WinRM HTTPS 5986──▶ WEC host: ForwardedEvents ──▶ Bower collector ──▶ Sentinel
 (GPO: subscription manager)          (source-initiated subscription)   allow-list, pack parser,
                                                                        redact, policy, queue
```

## 1. Write the collector subscription and the WEF subscription from one allow-list

Write the collector's `BOWER_WINDOWS_EVENTLOG_CONFIG` with a subscription on
`ForwardedEvents` (see [configure](windows-event-log-source.md#configure)), for example:

```json
{
  "apiVersion": "bower.security/v1",
  "kind": "WindowsEventLogSource",
  "subscriptions": [
    {
      "id": "security-logon",
      "channel": "ForwardedEvents",
      "eventIds": [4625],
      "providers": ["Microsoft-Windows-Security-Auditing"],
      "pack": "windows-security-logon",
      "parser": 0
    }
  ]
}
```

The forwarders need to read the source channel (`Security`), not `ForwardedEvents`, so keep a
second file with the same subscription and `"channel": "Security"`, and generate the WEF
subscription from it:

```bash
bower wec subscription generate --config wef-sources.json --subscription security-logon --out security-logon.xml
```

The output is a source-initiated subscription with:

- one `Select` built from the validated event IDs and providers: the same XPath the collector
  uses, without a record position. There is no free-text query and no collect-all form;
- `TransportName` `HTTPS`, so forwarders use WinRM on 5986;
- `ContentFormat` `Events` (no rendered message strings travel; the collector renders them
  only when its subscription sets `includeMessage`);
- `ConfigurationMode` `MinLatency` (about 30-second batches), `LogFile` `ForwardedEvents`,
  `ReadExistingEvents` `false`;
- `AllowedSourceDomainComputers` `O:NSG:NSD:(A;;GA;;;DC)` (Domain Computers).

| Option | Use |
|---|---|
| `--mode Normal` or `MinBandwidth` | Batching of about 15 minutes or 6 hours, for low-priority channels |
| `--mode Custom --max-items N --max-latency-seconds N` | Explicit batching |
| `--heartbeat-seconds N` | Forwarder heartbeat, default 900 (60 to 86400) |
| `--issuer-ca THUMBPRINT` | Accept certificate-authenticated forwarders whose client certificate this CA issued (repeat for up to 16 CAs) |
| `--allowed-domain-computers SDDL` | Narrow which domain computers may forward, for example a security group SID |
| `--read-existing` | Forward events already in the channel when a host first subscribes |

Then on the WEC host:

```powershell
wecutil qc /q
wecutil cs .\security-logon.xml
wecutil gs bower-security-logon
```

## 2. Point the forwarders at the WEC host

Group Policy: *Computer Configuration > Administrative Templates > Windows Components > Event
Forwarding > Configure target Subscription Manager*, enabled, with:

```text
Server=https://wec01.corp.example:5986/wsman/SubscriptionManager/WEC,Refresh=600
```

Add `,IssuerCA=<thumbprint of the CA that issued the WEC server certificate>` for
certificate-authenticated forwarders. Scope the GPO by OU or security group to spread
forwarders across WEC hosts.

To forward the Security log, the forwarder's Network Service account needs read access:
add `NETWORK SERVICE` to *Event Log Readers* on the forwarders, or set the Security channel
access string through Group Policy to include `(A;;0x1;;;S-1-5-20)`.

## 3. WinRM over HTTPS on the WEC host

- A server authentication certificate whose subject is the WEC host's FQDN, in the local
  machine Personal store, and an HTTPS listener for it:
  `winrm create winrm/config/Listener?Address=*+Transport=HTTPS '@{Hostname="<fqdn>";CertificateThumbprint="<thumbprint>"}'`
- Open TCP 5986 to the forwarder networks only. Don't open 5985.
- **Domain-joined forwarders** authenticate with Kerberos.
- **Workgroup and DMZ forwarders** use a client authentication certificate (subject = the
  host's FQDN) from an internal CA. On the WEC host, enable certificate auth
  (`winrm set winrm/config/service/auth '@{Certificate="true"}'`) and map the issuing CA
  (`winrm create winrm/config/service/certmapping?Issuer=<CA thumbprint>+Subject=*+URI=*`).
  On each forwarder, grant `NETWORK SERVICE` read on the client certificate's private key.
  Generate the subscription with `--issuer-ca <CA thumbprint>`. Rotate client certificates
  before expiry, and revoke a lost host's certificate at the CA (the WEC host checks
  revocation).

## 4. Size and protect `ForwardedEvents`

- Size it so the longest planned Bower outage doesn't wrap the log: 1 to 4 GB is typical.
  `wevtutil sl ForwardedEvents /ms:4294967296`. See [WEC sizing](windows-event-log-source.md#throughput-cpu-and-wec-sizing).
- `ForwardedEvents` holds **unredacted** events until Bower reads them. Restrict its channel
  access to administrators, the event log service and the collector account, and keep the
  WEC host hardened.
- Run the collector as a least-privilege account in *Event Log Readers*
  ([least privilege](windows-event-log-source.md#run-with-least-privilege)).

## 5. Check it

Run `bower doctor` on the WEC host to verify the service, subscription state, active
clients, `ForwardedEvents` sizing and fill, and the WinRM HTTPS 5986 listener and
certificate expiry in one pass:

```powershell
bower doctor --wec-subscription bower-security-logon --wec-channel ForwardedEvents
```

Add `"wecSubscriptionName": "bower-security-logon"` and `"maxSilentSeconds": 900` to the
subscription in `BOWER_WINDOWS_EVENTLOG_CONFIG` so the collector polls `wecutil gr` on a
1-minute schedule, reports per-client runtime counts in `/v1/status` (`wecRuntime`) and
the management heartbeat, and degrades `/health` if the subscription goes silent past the
threshold.

| Check | How |
|---|---|
| Subscription present and enabled | `wecutil gs bower-security-logon` |
| Forwarders connected | `wecutil gr bower-security-logon` lists each source with its state and last heartbeat |
| Bower is reading | `GET /v1/status`: `windowsEventLog[]` for the subscription is `running`, `lastPollAt` moves |
| Listener and certificate | `winrm e winrm/config/listener`, and the certificate's expiry date |
| Events arrive | `bower tap --stage redacted --source <pack application>` while a test event is raised on a forwarder |

## Opt-in native mutual-TLS WEF listener (preview, #213)

For Linux or cross-platform collectors accepting certificate-authenticated forwarders without a
Windows Server WEC host, Bower includes an opt-in mutual-TLS WEF listener serving
`POST /wsman` and `POST /wsman/SubscriptionManager/WEC`:

| Environment variable | Purpose |
|---|---|
| `BOWER_WEF_LISTEN_URL` | Absolute `https://` origin with an explicit port (for example `https://0.0.0.0:5986`) |
| `BOWER_WEF_CERTIFICATE_FILE` | PEM server certificate for the WEF HTTPS listener |
| `BOWER_WEF_KEY_FILE` | PEM private key for the WEF HTTPS listener (never logged) |
| `BOWER_WEF_CLIENT_CA_BUNDLE` | PEM CA bundle trusted to issue forwarder client authentication certificates |
| `BOWER_WEF_CONFIG` | Validated `WindowsEventLogSource` allow-list JSON naming subscriptions and signed pack parsers |

Every presented client certificate must chain to `BOWER_WEF_CLIENT_CA_BUNDLE`, allow Client
Authentication, and carry a non-wildcard DNS SAN or Subject CN matching the SOAP `MachineID`.
Per-client bookmarks are stored durably in the SQLite queue database (`source_cursors`) and
advance only after atomic group commit. Metadata-only per-client counts appear under
`wefEndpoint` in `GET /v1/status`.

## Not done yet

These parts of #91 and #213 need the Windows lab (#136) or follow-on network work, and are not claimed here:

- An end-to-end GPO plus Kerberos run, and a certificate-authenticated workgroup run against live Windows forwarders.
- Kerberos/SPNEGO authentication on the native WEF listener (#213). The opt-in listener currently authenticates forwarders with mutual TLS client certificates only.
