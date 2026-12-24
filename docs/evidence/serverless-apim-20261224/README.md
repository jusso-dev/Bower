# Live qualification: turnkey serverless stack behind API Management (24 December 2026)

**Result: passed for the scope below, after fixing faults that this run found.** Both versions of
`deploy/azure-serverless` were deployed to Australia East with the repository's own scripts and tested from an
external client through API Management to `BowerSecurity_CL`. This is the first live deployment of the private
version (API Management Standard v2, Service Bus Premium, private endpoints).

All events were synthetic. Tenant, subscription, application, address and event identifiers are replaced with
placeholders. Resource names belong to resource groups created for this run.

## Results

| Test | Simple (Basic v2) | Private (Standard v2) |
| --- | --- | --- |
| Gateway, identity, privacy, idempotency, bypass and rate-limit checks | 44 of 44 ([results](simple-functional.json)) | 41 of 41 ([results](private-functional.json)) |
| One-minute load through API Management, target 50 events a second | 3,000 of 3,000 accepted at 49.9 a second, no retries ([results](simple-load.json)) | 3,000 of 3,000 accepted, 2 after one retry; 39.0 a second including the retry wait ([results](private-load.json)) |
| Functional events found in Sentinel by a separate read-only identity | 34 of 34, 0 duplicate rows ([results](simple-sentinel.json)) | 33 of 33, 0 duplicate rows ([results](private-sentinel.json)) |
| Load events found in Sentinel | 3,000 of 3,000, 0 duplicate rows | 3,000 of 3,000, 0 duplicate rows |
| Raw sensitive values in `BowerSecurity_CL` | 0 rows for 17 values from 16 cases | 0 rows for 17 values from 16 cases |
| The same values, partner key and bearer tokens in **every** workspace table | 0 rows ([results](simple-all-tables-privacy.json)) | 0 rows ([results](private-all-tables-privacy.json)) |
| Posture check (`verify.sh`) | 10 of 10 ([output](simple-verify.txt)) | 10 of 10 with `--private` ([output](private-verify.txt)) |
| Function called directly from the internet with a valid producer token | **Accepted (`202`)** | Refused (`403`) |
| Destination outage and dead-letter replay | 81 of 81 recovered ([results](simple-outage.json)) | Not run |

### Outage and recovery (simple version)

The data collection endpoint refused traffic from 00:08:28 to 00:13:04 UTC while the client kept sending. Azure took
about 12 more minutes to accept traffic again. Every request was accepted throughout. 37 events exhausted their
delivery attempts and were dead-lettered; one call to `POST /v1/dead-letters/replay` recovered all 37. All 81 accepted
events reached Sentinel once each.

The new dead-letter alert fired at 00:15:50, about four minutes after the first dead letter was seen, and resolved at
00:34:50, about nine minutes after the replay ([alert](simple-alert.json)). It was attached to an action group with no
receivers, so notification delivery was not tested.

### Time to reach Sentinel

Measured as `ingestion_time() - TimeGenerated`.

| Condition | p50 | p95 | p99 |
| --- | --- | --- | --- |
| Simple, warm, functional events | 3.9 s | 6.8 s | 6.8 s |
| Simple, one-minute load | 14.3 s | 26.4 s | 28.8 s |
| Private, warm, functional events | 7.4 s | 12.8 s | 13.7 s |
| Private, one-minute load minutes after the first deployment | 126.2 s | 166.4 s | 168.8 s |

The first events into each new table were slower: a median of 368 s on the simple stack and 195 s on the private one.

## Captures

These images are renderings of live Azure CLI output, taken before teardown. They are not Azure portal screenshots. Each
has a text copy with the same name in [`captures`](captures/).

**One event from the internet through API Management to Sentinel.** The tax file number was masked before storage.

![Request without a token refused with 401, the same request with a token accepted with 202, and the masked row in Sentinel](captures/04-private-end-to-end.png)

**The Function and its services refuse the public internet.**

![Public access disabled on the Function, Service Bus, Storage and Key Vault, five approved private endpoints, and a direct call refused with 403](captures/02-private-no-public-access.png)

**API Management exposes only the ingest and status routes.**

![Standard v2 gateway with two APIs, each with one GET status and one POST events operation](captures/03-private-gateway.png)

**What Sentinel stored for events that contained identifiers and secrets.** Default masking keeps the last four digits of
Australian identifiers. Card numbers and secrets are removed.

![Stored values for 15 redaction cases, with identifiers masked and secrets removed](captures/05-private-redaction.png)

**Gateway request log and load.** 274 log rows have no status or API name. All of them fall within 11 seconds, soon after
the new workspace first received gateway logs. The cause was not determined. All 3,000 load events reached Sentinel.

![Gateway requests by API and status, and 3,000 distinct load events in Sentinel](captures/06-private-gateway-log-and-load.png)

**Outage and recovery on the simple version.**

![Dead letters rising to 37 and returning to zero after replay, the alert firing and resolving, and 81 distinct events in Sentinel](captures/07-simple-outage-recovery.png)

**Deployed resources.**

![List of the resources deployed for the private version](captures/01-private-resources.png)

## Faults found and fixed

1. **The private version could not be deployed.** Azure refused API Management with `NetworkSecurityGroupNotFound`,
   because its subnet had no network security group. Compilation, `what-if` and unit tests all passed. Fixed in
   `main.bicep`, with a regression test.
2. **The private Function could not be published.** `--publish-function` returned `403`, because the publish endpoint
   is private too. `deploy.sh` now has Azure Resource Manager pull the package (`--package-storage`).
3. **Scripts used the Azure CLI default subscription without showing it.** On the test machine that was a different
   tenant. `--apply` and `--confirm` now require `--subscription`, and the target is printed first.
4. **`az functionapp deployment source config-zip` ignores `--subscription`** when it requests its token, so publishing
   returned an unexplained `403` when the CLI default was another tenant. The scripts now call the publish endpoint with
   a token for the named subscription.
5. **`Deploy-BowerServerless.ps1` built a broken package on macOS and Linux.** `Compress-Archive` skips the hidden
   `.azurefunctions` folder.
6. **Nothing reported undelivered events.** The stack now creates dead-letter and backlog alerts, and `verify.sh`
   checks them.
7. **`main` could not be built.** The vulnerability audit rejects YamlDotNet 18.1.1 (GHSA-r5w3-c3gf-w53h). This run used
   the 18.1.2 update from pull request 393.
8. **The guide omitted three things clients need:** the operator registration for dead letters, the direct route around
   API Management in the simple version, and the event ID rule below.

## Failed attempts, kept

- **Loads 1 and 2 refused 67 of 3,000 and 14 of 2,250 events** ([first](simple-load-attempt1.json),
  [second](simple-load-attempt2.json)). The test client sent short made-up event IDs. Some passed an identity-number
  checksum by chance and were quarantined as `event-id-redacted`, which is a
  [documented limit](../../privacy/privacy-secret-engine.md#uuids-and-dashless-guids). The client now sends bare UUIDs, as
  producers should. The refusal reason was recorded only in the second load.
- **The first functional run passed 43 of 44** ([results](simple-functional-attempt1.json)). `/health` returned `404` once
  while instances switched to the new package. A later probe returned `200` for 60 of 60 requests. `deploy.sh` now waits
  for three healthy replies in a row.
- **The first posture check failed** because the package had not been published ([output](simple-verify-before-publish.txt)).

## Limits

- Load ran for one minute per stack. This is not a soak and does not establish maximum throughput. The
  [7 December run](../functions-apim-20261207-092054/README.md) covers 30 minutes on the simple topology.
- Outage recovery was not repeated on the private version, whose operator routes are reachable only from inside the
  VNet. No host inside the VNet was tested.
- Not tested: Key Vault-backed API Management values, custom domains, Azure Monitor Private Link Scope
  (`enablePrivateLinkScope`), direct mode without Service Bus, multiple regions, and `Deploy-BowerServerless.ps1` against
  Azure (its guards and packaging fix were tested locally).
- The tested package was built from the pull request 393 commit. Script, template and documentation changes followed; the
  collector's code did not change.

## Repeat this run

See [`lab/azure/serverless-apim`](https://github.com/jusso-dev/Bower/tree/main/lab/azure/serverless-apim).
