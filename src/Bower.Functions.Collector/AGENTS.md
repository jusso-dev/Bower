# Bower.Functions.Collector instructions

Serverless Bower collector on Azure Functions (isolated worker, .NET 11, Flex
Consumption). Same `/v1/events` contract as `Bower.Collector`, with durable Azure
Service Bus ingest when `BOWER_SERVICEBUS_NAMESPACE` is configured (default in
`deploy/azure-function/main.bicep`) or synchronous direct delivery when unset.

- `CollectorFunctions` is a thin HTTP and Service Bus trigger adapter; intake logic lives
  in `FunctionCollector` and batch delivery lives in `ServiceBusDeliveryProcessor`, both
  framework-free so tests run without the Functions host.
- Auth is Entra only, validated in code (`EntraProducerAuthenticator` for `Bower.Producer`
  on ingest/status, and `EntraOperatorAuthenticator` for `Bower.Viewer`/`Bower.Operator`/
  `Bower.Administrator` on `/v1/dead-letters` and `/v1/dead-letters/replay`): v2 issuer and
  `tid`, exact audience, RS256 signature from OIDC metadata, lifetime, role checks.
  `Bower.Producer` tokens are always refused on dead-letter routes. Function keys stay unused
  (`AuthorizationLevel.Anonymous`). Never weaken `FunctionSettings.Validate`; the
  development bypass is refused outside `AZURE_FUNCTIONS_ENVIRONMENT=Development` and must
  never appear in the Bicep.
- Producer scopes reuse `Bower.Core.ProducerAuthorization` unchanged; missing scope denies
  before redaction, policy or enqueue/delivery.
- Processing reuses `SecurityEventProcessor`, `PolicyBundle` and `PackDetectionRedactor`
  unchanged. Do not fork redaction, validation or policy logic here.
- Durable Service Bus mode (#137):
  - Pre-check encoded envelope size against tier ceiling (`Standard`: 240 KiB, `Premium`:
    960 KiB) and answer permanent 413 (`servicebus-message-size-limit-exceeded`) before
    touching the identity store or Service Bus.
  - Check `IEventIdentityStore` (`TableEventIdentityStore`, OAuth-only, hashes only — no
    raw `eventId` or event bodies) before Service Bus send and answer 409
    `event-identity-conflict` on conflicting envelopes. Fail closed with 503 on store outage.
  - Derive Service Bus `MessageId` strictly from `EventIdentity` (`QueuedEvent.Fingerprint`),
    never redacted payload bytes, so retries stay deduplicated across HMAC key rotations.
  - Answer 202 (or 200 on idempotent duplicate) only after Service Bus confirms enqueue;
    enqueue failure returns 503/429 with `Retry-After`.
  - `ServiceBusDeliveryProcessor` uses `ConcurrencyScope.Output` (`AzureLogsIngestionOutput`),
    renews outstanding message locks concurrently during delivery/backoff, dead-letters
    malformed (`payload-invalid-json`) and non-retryable 4xx immediately with the Bower reason
    code, schedules deferred retries for long `Retry-After` (> 30 s) or `destination-azure-paused`
    pauses without consuming ordinary delivery attempts (capped at 24 deferred rounds, after which
    counted attempts resume), and dead-letters short retryable errors with
    `delivery-attempts-exhausted:<code>` at `ServiceBusMaxDeliveryCount`.
  - Dead-letter inspection returns metadata only (never payloads). Replay resubmits with a
    fresh replay `MessageId` and completes the DLQ message only after active-queue send succeeds.
- Direct mode (no Service Bus configured): `RequestEventBuffer` lives for one request only;
  answer 202 only after Logs Ingestion acknowledges every staged record.
- Never persist, cache or log unredacted payloads, tokens or exception text.
- Managed identity everywhere (system-assigned unless `BOWER_AZURE_CLIENT_ID` names a
  user-assigned identity for Logs Ingestion). No connection strings, SAS keys or secrets.
- Bound every input: 1 MiB body, 16 KiB token, enqueue/delivery timeouts, SDK retries.
- Build SDK: `Azure.Functions.Sdk` (pinned under `msbuild-sdks` in `global.json`; .NET 11
  needs 1.0.1 or later) replaces `Microsoft.Azure.Functions.Worker.Sdk`. Keep the explicit
  `Microsoft.Azure.Functions.Worker` reference. Its post-restore hook generates the host
  extension project; `Directory.Solution.targets` runs it for `dotnet restore Bower.sln`
  (AZFW0108). Keep the Bicep `dotnet-isolated` version equal to the target framework.
