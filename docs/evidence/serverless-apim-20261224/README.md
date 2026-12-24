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
| Destination outage and dead-letter replay | 81 of 81 recovered ([results](simple-outage.json)) | 192 of 192 recovered from a private operator host ([results](private-operations/private-outage.json)) |

### Outage and recovery (simple version)

The data collection endpoint refused traffic from 00:08:28 to 00:13:04 UTC while the client kept sending. Azure took
about 12 more minutes to accept traffic again. Every request was accepted throughout. 37 events exhausted their
delivery attempts and were dead-lettered; one call to `POST /v1/dead-letters/replay` recovered all 37. All 81 accepted
events reached Sentinel once each.

The new dead-letter alert fired at 00:15:50, about four minutes after the first dead letter was seen, and resolved at
00:34:50, about nine minutes after the replay ([alert](simple-alert.json)). It was attached to an action group with no
receivers. Notification was tested on the second private stack, below.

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
has a text copy with the same name in the `captures` folder.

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

## Operating the private version

A second private stack was deployed the same day to test what an operator does after go-live. All 41 checks passed on it
first ([results](private-operations/private-functional.json)).

| Test | Result |
| --- | --- |
| Operator access from a separate, peered network | Refused with the original template. Allowed after `operatorSourceAddressPrefixes` was added ([before](private-operations/private-operator-before.json), [after](private-operations/private-operator.json)) |
| Redeploy with a new package under 10 events a second | 2,944 of 2,944 accepted and in Sentinel once each. 96 needed a retry over about 10 seconds of `503`; longest wait 13.2 s ([results](private-operations/private-update.json)) |
| 40-second bursts, no client retries | No errors up to 800 a second. At a target of 1,200 the client fell behind at 1,047 a second, with 464 failed connections and 24 `503` ([results](private-operations/private-limit.json)) |
| 400 a second for 5 minutes, no client retries | 119,997 of 120,000 accepted, 3 `503`. The queue levelled off near 20,000 and emptied 63 s after the end. Time to Sentinel: p50 45.8 s, p95 50.7 s ([results](private-operations/private-sustain.json)) |
| Outage recovery through the operator host | 17 dead letters listed and replayed; 192 of 192 events in Sentinel once each ([results](private-operations/private-outage.json)) |
| Alert notification | Both alerts fired and resolved ([alerts](private-operations/private-alert.json)). The recipient confirmed the action group's welcome email and an alert email |

The number of rows and of distinct events in Sentinel equalled the number accepted in every test, 230,645 in all. These
tests compared totals, not the identity of each event. That matters for the 1,200 and the held 400 a second tests, where
491 requests had no clear acceptance and could in principle have hidden a loss. The re-run below closes that gap. The
gateway's default limit of 6,000 requests a minute for each producer identity was raised for the capacity tests.

The outage did not follow its plan. Azure took about 15 minutes to apply the block, so it took effect only after the
request to lift it. A restart of the test machine then stopped the client after the replay, and the final counts were
taken with a separate query.

![Network rules with the operator rule, a refused connection before it and HTTP 200 after it](private-operations/captures/01-operator-network.png)

![2,944 events sent, accepted and stored during a redeploy](private-operations/captures/02-live-update.png)

![Results for each request rate, the queue depth over five minutes, and matching Sentinel counts](private-operations/captures/03-capacity.png)

![Dead letters rising to 17 and returning to zero after the replay, both alerts resolved, 192 events in Sentinel](private-operations/captures/04-outage-recovery.png)

## Re-run with every event matched by identity

Code review found that the test client compared totals and that `deploy.sh` could misread a successful private publish.
After both were fixed, a third private stack was deployed with the corrected script and the tests were repeated. Each
acknowledged event was matched to its own row in Sentinel by event ID.

| Test | Accepted | In Sentinel | Missing or duplicated |
| --- | --- | --- | --- |
| Functional events, including rate-limit probes ([results](identity-rerun/private-sentinel.json)) | 59 | 59 | 0 |
| One-minute load | 3,000 | 3,000 | 0 |
| Redeploy under traffic, 101 events retried ([results](identity-rerun/private-update.json)) | 3,575 | 3,575 | 0 |
| Bursts at 100, 200 and 400 a second ([results](identity-rerun/private-limit.json)) | 27,996 | 27,996 | 0 |
| 400 a second for 5 minutes ([results](identity-rerun/private-sustain.json)) | 119,998 | 119,998 | 0 |
| Outage, 47 replayed by the operator host ([results](identity-rerun/private-outage.json)) | 139 | 139 | 0 |

That is 154,767 events. All 41 functional checks passed. In the load, redeploy, burst
and held-rate tests, no event was stored without having been acknowledged. Rejected functional probes were not searched for.

**Capacity was lower than in the earlier run.** The 400 a second burst had 4 `503` replies in 16,000 requests, and its
slowest 5% took more than 2.1 s, so the ramp stopped there. The earlier run had no errors up to 800 a second. The cause was
not determined; both bursts began while the platform was adding instances. The recorded result says the test client could
not keep up, but it fell behind because replies slowed, so the wording has since been changed.

![Bursts to 400 a second and a held 400 a second, with matching Sentinel counts](identity-rerun/captures/03-capacity.png)

![Dead letters rising to 47 and returning to zero after the operator replay, with 139 events in Sentinel](identity-rerun/captures/04-outage-recovery.png)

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

9. **Operators could not reach a private Function to recover events.** The network security group admitted only the
   Function and API Management, so a jump host or VPN was refused. Added `operatorSourceAddressPrefixes`.

10. **A successful private publish could be reported as a failure.** `deploy.sh` found the deployment ID only when Azure
    appended an error page to its reply, which kept the reply compact. A clean reply is printed indented and was not
    recognised. Found in review and fixed before release.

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

- The longest load was 5 minutes at 400 a second. The [7 December run](../functions-apim-20261207-092054/README.md) covers
  30 minutes at 50 a second on the simple topology. Neither is a soak, and the maximum rate was not found because the test
  client was the limit.
- Distinct counts for the two one-minute loads used KQL `dcount`, which is an estimate. Their row counts are exact and equal
  the accepted counts. The tests of the second private stack used exact distinct counts.
- One operator host with a managed identity was tested. VPN and ExpressRoute paths were not.
- Not tested: Key Vault-backed API Management values, custom domains, Azure Monitor Private Link Scope
  (`enablePrivateLinkScope`), direct mode without Service Bus, multiple regions, and `Deploy-BowerServerless.ps1` against
  Azure (its guards and packaging fix were tested locally).
- The tested package was built from the pull request 393 commit. Script, template and documentation changes followed; the
  collector's code did not change.

## Cleanup

Every resource group and application registration from all three runs was deleted, and no API Management service remains
soft-deleted ([first run](cleanup.json), [second run](private-operations/cleanup.json), [re-run](identity-rerun/cleanup.json)). A separate search of the subscription
found no resource with the lab's tag. Four Key Vaults stay soft-deleted for up to 90 days because the stack requires purge
protection. They hold no secrets.

Azure refused to delete one resource group for over an hour, because it still listed a hosting plan that its own service no
longer had. Recreating the empty plan and deleting it again cleared the group. `cleanup.py` now does this itself.

## Repeat this run

See [`lab/azure/serverless-apim`](https://github.com/jusso-dev/Bower/tree/main/lab/azure/serverless-apim).
