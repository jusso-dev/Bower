# Live tenant qualification — Azure Functions collector behind APIM Basic v2 (7 December 2026)

**Strict result: passed within the tested APIM Basic v2 scope, with deployment defects caught and fixed during the run and honest limits recorded.**

`Bower.Functions.Collector` (`.NET 11`, Flex Consumption, durable Service Bus Standard mode) was deployed in **Australia East** behind **Azure API Management Basic v2** with live Microsoft Sentinel (`deploy/sentinel/deploy-to-azure.bicep`, `BowerSecurity_CL`, DCE, DCR, replay-safe analytics, and OWASP ASVS 5.0 starter rules). Every acceptance scenario was verified against live Sentinel rows using a separate read-only Entra verifier identity (`Log Analytics Reader` on the workspace only).

All earlier failures — a live ARM rejection of `bower-asvs-log-silence`, an unsupported `DateTime.ToUniversalTime()` APIM policy expression, two functional harness contract mismatches, a 16-minute Azure Monitor DCR RBAC-cache non-outage, a DCE `PATCH` no-op, a 12-minute DCE re-enable propagation delay, one transient HTTP `503` during the outage, and a coarse substring false positive in the initial redaction scan — are preserved in this folder and documented below.

## What ran

- **Commits tested:**
  - Application binary & APIM Bicep: `8bdf3339820b665a411b208aef566b9ed820bd63` ([`function-package.sha256`](function-package.sha256): `71c09065d48f3977a0cb7974e98e84393b149bc38fb1e94e8e489d3f88a7439a  bower-function.zip`).
  - Sentinel ARM fix applied during live deploy: `5bb7e9a` (`bower-asvs-log-silence` `queryFrequency: PT1H` for `P7D` period).
  - APIM policy fix applied during live deploy: `a3ac176` (removed unsupported `DateTime.ToUniversalTime()` in `deploy/azure-function/apim.bicep`).
- **Tenant & subscription:** Azure subscription `<subscription>` in tenant `<tenant>`, region `australiaeast`, run ID `functions-apim-20261207-092054` (identifiers `<subscription>`, `<tenant>`, `<publisher-email>`, and `<operator-egress-ip>` are replaced by placeholders in committed JSONs; all deployments, queries, and cleanup checks ran against the real values).
- **Resource group & tagging:** `rg-bower-fnapim-20261207-092054`, with all resources tagged `Project=bower-qualification`, `RunId=functions-apim-20261207-092054`, `Purpose=functions-apim-live-test`, `Owner=justin`.
- **Deployed stack (all via Bicep after `az deployment group what-if`):**
  - **Sentinel & Azure Monitor:** Log Analytics workspace `law-bower-fnapim-092054` (`PerGB2018`) + Microsoft Sentinel onboarding + [`deploy/sentinel/deploy-to-azure.bicep`](../../../deploy/sentinel/deploy-to-azure.bicep) (`BowerSecurity_CL`, DCE `bwfnapim-dce`, DCR `bwfnapim-dcr`, replay-safe analytics, 5 OWASP ASVS rules, monitoring rules, workbook; [`whatif-sentinel.json`](whatif-sentinel.json)).
  - **Serverless collector:** [`deploy/azure-function/main.bicep`](../../../deploy/azure-function/main.bicep) in durable Service Bus mode (`enableDurableQueue=true`, `serviceBusSku=Standard`, Flex Consumption `bwfnapim-fn-rdfwgxi4gid72`, Service Bus `bwfnapim-sb-rdfwgxi4gid72` queue `bower-events` `maxDeliveryCount=5`, ZRS Storage `bwfnapimfnrdfwgxi4gid72` with `BowerEventIdentities` table, Application Insights `bwfnapim-fn-ai-rdfwgxi4gid72`; [`whatif-function.json`](whatif-function.json)).
  - **API Management:** [`deploy/azure-function/apim.bicep`](../../../deploy/azure-function/apim.bicep) on **`BasicV2`** (`bwfnapim-apim-rdfwgxi4gid72`, `enableClientCertificate: true`) exposing Pattern A (`/v1/events`, `/v1/status`) and Pattern B (`/partner/v1/events`, `/partner/v1/status`) while intentionally excluding operator dead-letter routes ([`whatif-apim.json`](whatif-apim.json), [`whatif-apim-retry.json`](whatif-apim-retry.json)).
  - **Identities (all ephemeral and permanently purged on teardown):** 2 per-partner User-Assigned Managed Identities (`uami-bower-partner-a`, `uami-bower-partner-b` assigned `Bower.Producer` on the ingest API) and 5 Entra ID app registrations (`ingest-api`, `operator-api`, `internal-producer` with `Bower.Producer`, `operator-client` with `Bower.Operator`, and `verifier` with `Log Analytics Reader` on `law-bower-fnapim-092054` only).

### APIM Basic v2 vs Standard v2 finding

- **Basic v2 (`BasicV2`) works for Pattern A and Pattern B gateway controls:** `enableClientCertificate: true` (mTLS on default `*.azure-api.net`), `validate-azure-ad-token` pass-through, `authentication-managed-identity` with per-partner UAMI `client-id`, `ip-filter`, subscription keys, and `rate-limit-by-key` all deployed and functioned on `BasicV2`.
- **Basic v2 does not support outbound VNet integration:** disabling `publicNetworkAccess` on the Function App and routing over Private Endpoints requires **`StandardV2`** with `vnetSubnetResourceId` (plus `serviceBusSku = 'Premium'` and `enablePrivateEndpoints = true` on `main.bicep`). `deploy/azure-function/apim.bicep` supports both `BasicV2` and `StandardV2` and fails closed if VNet integration is requested on `BasicV2`.
- **APIM v2 client certificate verification:** APIM v2 tiers do not support uploading private CA root certificates into APIM's CA store, so `context.Request.Certificate.Verify()` fails for private/self-signed partner certificates. `apim.bicep` pins each partner's SHA-1 thumbprint and checks `cert.NotBefore <= DateTime.UtcNow && cert.NotAfter >= DateTime.UtcNow`.

## Commands run (secrets redacted)

```bash
# 1. Publish Function ZIP
dotnet publish src/Bower.Functions.Collector/Bower.Functions.Collector.csproj -c Release -o "$OUT"
(cd "$OUT" && zip -qr bower-function.zip .)

# 2. What-if & deploy Sentinel content
az deployment group what-if --subscription "<subscription>" -g rg-bower-fnapim-20261207-092054 \
  -f deploy/sentinel/deploy-to-azure.bicep -p workspaceName=law-bower-fnapim-092054 ...
az deployment group create  --subscription "<subscription>" -g rg-bower-fnapim-20261207-092054 \
  -f deploy/sentinel/deploy-to-azure.bicep -p workspaceName=law-bower-fnapim-092054 ...

# 3. What-if & deploy durable Function App + ZIP deploy
az deployment group what-if --subscription "<subscription>" -g rg-bower-fnapim-20261207-092054 \
  -f deploy/azure-function/main.bicep -p enableDurableQueue=true serviceBusSku=Standard ...
az deployment group create  --subscription "<subscription>" -g rg-bower-fnapim-20261207-092054 \
  -f deploy/azure-function/main.bicep -p enableDurableQueue=true serviceBusSku=Standard ...
az functionapp deployment source config-zip --subscription "<subscription>" \
  -g rg-bower-fnapim-20261207-092054 -n bwfnapim-fn-rdfwgxi4gid72 --src bower-function.zip

# 4. What-if & deploy APIM Basic v2 (Patterns A & B)
az deployment group what-if --subscription "<subscription>" -g rg-bower-fnapim-20261207-092054 \
  -f deploy/azure-function/apim.bicep -p apimSku=BasicV2 ...
az deployment group create  --subscription "<subscription>" -g rg-bower-fnapim-20261207-092054 \
  -f deploy/azure-function/apim.bicep -p apimSku=BasicV2 ...

# 5. Live tests: functional suite, DCE outage + Bower.Management.Api audited DLQ replay, 30-min 50 EPS load
# 6. Read-only verifier KQL queries against api.loganalytics.io/v1/workspaces/<wsId>/query
# 7. Cost Management query + full teardown (workspace --force, RG delete, APIM purge, Entra delete+purge)
```

## Results

| # | Test | What was run | Measured result | Status |
| --- | --- | --- | --- | --- |
| 1 | Canaries & end-to-end latency (Pattern A + Pattern B) | 15 Pattern A events (Entra `Bower.Producer` pass-through) + 15 Pattern B events (mTLS cert + sub key + IP filter + Partner A UAMI) ([`functional-results.json`](functional-results.json), [`sentinel-verification.json`](sentinel-verification.json)) | **30/30** accepted `202`, **30/30** verified in `BowerSecurity_CL` by separate read-only verifier; exact `sourceAdapter` attribution (`azure-function:a94daf5b-…` for Pattern A, `azure-function:1fda8e3e-…` for Pattern B). Cold-table first-write latency (`ingestion_time() - EventTime`): Pattern A p50 **175.0 s**, p95 **175.7 s**, p99 **175.8 s**; Pattern B p50 **144.3 s**, p95 **173.8 s**, p99 **174.2 s** (combined p50 **173.9 s**, p95 **175.6 s**, p99 **175.7 s**). Warm steady-state latency (from 90,000-event load run): p50 **19.3 s**, p95 **41.5 s**, p99 **54.0 s** (post-replay all 90,000: p50 **19.3 s**, p95 **41.6 s**, p99 **55.5 s**). | **Pass** |
| 2 | Seeded redaction & December pentest bypasses | 18 seeded events: standard TFN, Medicare, IHI, Visa PAN, Entra JWT, GitHub PAT + 12 December pentest bypass forms (dot/space/ZWJ/URL/slash separators, fullwidth digits, exponent TFN & card, split PAN array, non-standard JWT, credential assignment) ([`sentinel-verification-final.json`](sentinel-verification-final.json)) | **18/18** arrived redacted in `BowerSecurity_CL`, **0** raw markers found on all 18 seeded & privacy rows (and **0** matches for all 18 full-length markers across all 96,047 Sentinel rows), **18/18** `sensitive_data_detected` alert events raised (`au.tfn`, `au.medicare`, `au.ihi`, `fin.credit-card:Visa`, `secret.entra`, `secret.jwt`, `secret.api-key:GitHub`, `secret.env-var`). | **Pass** |
| 3 | Spoofing & role separation | 6 attempts: Partner A as Partner B, Partner A as internal app, Partner A as unknown app, internal producer as Partner A, producer token on `GET /v1/dead-letters` and `POST /v1/dead-letters/replay` ([`functional-results.json`](functional-results.json)) | **6/6** refused: all 4 cross-scope attempts returned **403**; both producer-token DLQ requests returned **401**; operator token on `GET /v1/dead-letters` returned **200**. | **Pass** |
| 4 | Bypass & access separation | 7 bypass attempts (direct Function no token / invalid token, APIM internal no token, Partner A no cert / wrong cert / no subscription key, Partner B disallowed IP) + 2 RBAC separation checks (verifier -> DCR, producer -> LAW) ([`functional-results.json`](functional-results.json)) | **7/7** bypass attempts refused (**401** for missing/invalid tokens and missing sub key; **403** for missing/wrong client cert and disallowed IP) and **2/2** access separation checks refused (**403**). | **Pass** |
| 5 | APIM rate limit | Burst on Partner A (`/partner/v1/events`, policy `30 calls / 60s` per subscription) after 15 canaries + 1 status call ([`functional-results.json`](functional-results.json)) | Returned **HTTP 429** with **`Retry-After: 2`** on request #17 of the burst (`[202×16, 429]`). | **Pass** |
| 6 | 15+ minute outage & audited DLQ replay | DCE `networkAcls.publicNetworkAccess = Disabled` via `PUT` for **966.0 s** control-plane interval (`dceBlockedAtUtc: 10:21:10.200Z` to `dceRestoredAtUtc: 10:37:16.189Z`), sending 1 event every ~6 s across a **932.9 s** sending window (`10:21:40.344Z–10:37:13.277Z`, stored as `actualOutageSeconds` by the harness; effective delivery outage shifted by ~86 s block propagation and ~12 min re-enable propagation); re-enabled DCE; replayed DLQ through `Bower.Management.Api` (`POST /api/durable-ingest/dead-letters/replay`) backed by SQLite audit log ([`outage-results.json`](outage-results.json), [`outage-replay-recovery.json`](outage-replay-recovery.json), [`sentinel-verification.json`](sentinel-verification.json)) | **152** attempted: **151** accepted `202` (**1** transient HTTP `503` on `seq: 101` at `10:32:00Z`, unretried by harness). Of the 151 accepted events, **8** delivered before the DCE block took effect and **143** dead-lettered with `delivery-attempts-exhausted:destination-azure-http-403`. After DCE re-enable propagated (~12 min), `Bower.Management.Api` replayed all **5,036** DLQ messages (143 outage + 4,893 from an early load start caught by DCE propagation) across **27** batches with **54** SQLite audit rows (`durable-ingest.dlq.replay-attempt` / `durable-ingest.dlq.replay`), draining to `queueDepth=0, deadLetterCount=0`. Verifier confirmed **151/151** accepted outage events in Sentinel (**0** missing, **0** duplicates). | **Pass** |
| 7 | 30-minute `50 EPS` load run | Clean run `qual-load-7ad08a` via APIM Pattern A (`10:56:30Z–11:26:29Z`, **1,799.17 s**) ([`load-results.json`](load-results.json), [`sentinel-verification.json`](sentinel-verification.json), [`sentinel-verification-final.json`](sentinel-verification-final.json)) | **90,000 / 90,000** HTTP `202` accepted, **0** HTTP errors, achieved **50.02 EPS**. APIM+Function HTTP intake latency: p50 **104.5 ms**, p95 **186.7 ms**, p99 **1,216.6 ms**, max **4,496.3 ms**. Pre-replay Sentinel check: **89,934 / 90,000** delivered in steady state (p50 **19.3 s**, p95 **41.5 s**, p99 **54.0 s**, max **98.2 s**) + **66** safely dead-lettered at `10:56:38Z` (trailing DCE re-enable regional cache). After audited replay of those 66 messages: **90,000 / 90,000** distinct events in Sentinel, **0** missing, **0** duplicates (overall p50 **19.3 s**, p95 **41.6 s**, p99 **55.5 s**, max **2,082.5 s** including the 66 replayed rows). | **Pass** |
| 8 | OWASP ASVS 5.0 starter analytics (live KQL) | Deployed all 5 rules in `deploy/sentinel/analytics/asvs.bicep` and executed each rule's KQL against live `BowerSecurity_CL` (`96,047` rows) ([`sentinel-verification-final.json`](sentinel-verification-final.json)) | **5/5** deployed and executed with `status: ok` (`admin-after-hours`, `log-silence` [1 row], `mass-export`, `password-spray`, `privilege-change`) after fixing `bower-asvs-log-silence` (`5bb7e9a`). | **Pass** (compile & query) |

## Failures, operational discoveries, and fixes (preserved)

1. **Live ARM deployment rejected `bower-asvs-log-silence` (`deploy/sentinel/analytics/asvs.bicep`):** Azure Sentinel returned `Invalid Properties for Scheduled alert rule: When 'queryPeriod' greater than or equal to 2 days, the 'queryFrequency' should be greater than or equal to 1 hour.` Fixed in commit `5bb7e9a` (`PT15M -> PT1H`, regenerated `azuredeploy.json` and `mainTemplate.json`, updated `AsvsAnalyticsContentTests`). Re-deploy succeeded.
2. **Live APIM deployment rejected `DateTime.ToUniversalTime()`:** APIM returned `Usage of member 'ToUniversalTime()' of type 'System.DateTime' is not supported within expressions` ([`whatif-apim.json`](whatif-apim.json) succeeded because what-if does not compile policy expressions; `create` failed). Fixed in commit `a3ac176` by comparing `DateTime.UtcNow` directly against `cert.NotBefore` / `cert.NotAfter`. Re-deploy succeeded ([`whatif-apim-retry.json`](whatif-apim-retry.json)).
3. **Functional harness Attempt 1 (`403` on canaries, [`functional-results-attempt1.json`](functional-results-attempt1.json)):** `ProducerAuthorization` enforces exact-tuple matching on `application` and `source`; scopes omitted `source` while test payloads included `source.ipAddress`. Preserved failure; moved client IP into `labels` and documented this behaviour in [`docs/deployment/azure-function.md`](../../deployment/azure-function.md).
4. **Functional harness Attempt 2 (`400 schema-invalid`, [`functional-results-attempt2.json`](functional-results-attempt2.json)):** Test payload set `actor.type: "user"`, which is not a valid `ActorType` enum value. Preserved failure; omitted optional `actor.type`. Attempt 3 ([`functional-results.json`](functional-results.json)) passed all checks.
5. **Outage Attempt 1 — DCR RBAC revocation did not stop ingestion within 16 minutes ([`outage-attempt1-rbac-cache.json`](outage-attempt1-rbac-cache.json)):** Deleting `Monitoring Metrics Publisher` on `bwfnapim-dcr` left all 157 events flowing into Sentinel over 960 s because Azure Monitor caches RBAC decisions beyond 16 minutes. Recorded honestly; switched Attempt 2 to DCE `networkAcls.publicNetworkAccess = Disabled`.
6. **Outage Attempt 2 — DCE `PATCH` no-op & propagation timing:** Azure Monitor DCE ignored `PATCH` on `networkAcls`; `PUT` with full resource body enforced `Disabled` within ~86 s (8 events delivered during propagation, 143 dead-lettered). Re-enabling `publicNetworkAccess = Enabled` took ~12 minutes to propagate (`10:37:15Z -> 10:49:10Z`), with a trailing regional cache node still returning `403` for 66 messages at `10:56:38Z` (~19 min post-enable). An early load run started before propagation completed dead-lettered 4,893 events, which were aborted and cleanly replayed with the 143 outage events before running the clean 30-minute load test. Zero accepted events were lost across both episodes.
7. **Transient HTTP `503` during outage (`seq: 101`):** One of 152 outage-window requests (`qual-outage3-0101-07074611` at `10:32:00.418Z`) received HTTP `503` and was not retried by the test script; all 151 events that received HTTP `202` were delivered durably (`151/151`). Producers must retry non-2xx responses (with the same `eventId` for idempotency) as documented.
8. **Coarse redaction substring false positive in first verifier pass ([`sentinel-verification.json`](sentinel-verification.json)):** Searching all 96,047 rows with `pack_all()` for the 4-digit split-card substrings `"0151"` and `"1283"` matched 346 and 64 random GUID/timestamp substrings in unrelated load rows (`rawMarkerMatchesInSentinel: 410`). Re-verified per-marker across all 20 markers and inspected every single `qual-redact-*` row directly in [`sentinel-verification-final.json`](sentinel-verification-final.json): **0** raw markers in any of the 18 seeded/privacy rows and **0** matches for all 18 full-length markers across all 96,047 rows.
9. **Transient Log Analytics query timeout on 5th ASVS rule:** In [`sentinel-verification.json`](sentinel-verification.json), `privilege-change.kql` hit a 60 s read timeout on `api.loganalytics.io`; re-running all 5 ASVS queries in [`sentinel-verification-final.json`](sentinel-verification-final.json) returned `status: ok` on 5/5.

## Cost

- **Azure Cost Management API query ([`azure-cost-query.json`](azure-cost-query.json)):** Queried `Microsoft.CostManagement/query` (`ActualCost`) for `rg-bower-fnapim-20261207-092054` at `11:33Z` (~2.2 hours after deployment). Returned `rows: []` due to normal Azure Cost Management billing-pipeline lag.
- **Metered Australia East PAYG estimate (for ~2.2 hours active + total ingestion):**
  - `BowerSecurity_CL` billable volume measured via `_BilledSize`: **96,047 rows / 174,882,514 bytes (166.781 MiB)** → ~AUD 1.50 (Log Analytics + Sentinel PAYG combined ~AUD 9.00/GB in Australia East).
  - APIM Basic v2 (~AUD 0.30/hr × 2.2 hr): ~AUD 0.66.
  - Service Bus Standard (~AUD 0.02/hr + ~105k operations): ~AUD 0.06.
  - Azure Functions Flex Consumption (~95k executions, ~2.2 hr active) + ZRS Storage + App Insights (<1 MiB): ~AUD 0.25.
  - **Estimated total:** **~AUD 2.50–3.00** (well below the AUD 100 budget). Workspace was force-deleted (`--force`), so no ongoing retention charges accrue.

## Honest limits

- **Public Function backend (Basic v2):** Tested with `APIM Basic v2` over `*.azure-api.net` and Function App `publicNetworkAccess: Enabled` (protected by Entra JWT validation + `Bower.Producer` app role + exact-tuple producer scopes). VNet-isolated Private Endpoint routing (`StandardV2` APIM + Service Bus Premium + `publicNetworkAccess: Disabled`) is implemented in Bicep (`deploy/azure-function/apim.bicep` + `main.bicep`) and covered by unit tests, **not** yet live-tenant-tested.
- **Duration & rate:** Load test ran 30 minutes at `50 EPS` (90,000 events) through Pattern A; it is not a multi-day soak and did not exercise 50 EPS simultaneously across Pattern B mTLS.
- **OWASP ASVS 5.0 rules:** Verified ARM deployment and live KQL execution against `BowerSecurity_CL`, not a multi-hour scheduled alert-firing soak with synthetic ASVS attack fixtures.
- **Private CA chains on APIM v2:** APIM v2 does not support custom CA root uploads; partner mTLS relies on pinned certificate thumbprints + validity window (`NotBefore`/`NotAfter`) rotated via deployment/Key Vault rather than chain validation against a private CA.

## Cleanup

[`cleanup.json`](cleanup.json) records strict post-teardown verification at `2026-12-07T11:37:25Z`: **7/7 checks `true` (`allClean: true`)** — resource group absent, 0 tagged resources remaining, Log Analytics workspace force-deleted with 0 soft-deleted workspaces remaining, APIM purged with 0 soft-deleted APIM services remaining, 0 active Entra apps remaining, 0 deleted Entra apps remaining (permanently purged), and all local certificates and secret files wiped.
