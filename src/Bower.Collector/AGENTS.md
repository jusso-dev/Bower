# Bower.Collector instructions

Local HTTP collector host. Composition lives in `CollectorApplication`; `Program`
stays a thin entry point so integration tests can host the app in-process.

- Ingest is authenticated with a shared bearer token whenever the listener is not
  loopback. Never weaken `CollectorSettings.Validate` or log the token.
- Every request passes the rate limiter and the 1 MiB body limit before parsing.
- `/health` returns status only. Queue and job metadata stay behind the token.
- `/v1/tap` (`TapEndpoints`) shows final outcomes after redaction only: content for
  accepted events (the queued payload), metadata for everything else. Keep its caps,
  operator-only access and session audit; `EventTap.Publish` must never block ingest.
- Event delivery stays in `QueueDeliveryWorker` (low latency, lease based). The `Bower.Jobs`
  scheduler runs only idempotent maintenance and reporting jobs (`Jobs/`).
- The delivery loop must never exit on storage or adapter errors. Every leased event
  is settled exactly once: delivered, retrying or dead-lettered.
- Azure credentials come from one explicit source (`BOWER_AZURE_CREDENTIAL`).
- Relay role (`Relay/`): a second Kestrel listener, always mutual TLS with pinned client
  certificates. Intake stores downstream payloads byte for byte after default-deny
  envelope checks and answers only after the queue commit. The management tunnel reaches
  only this collector's own management endpoint and never terminates the inner TLS. Never
  log batch bodies, certificate material or tunnel bytes.
- Native WEF listener (`Wef/`): an opt-in Kestrel mutual-TLS listener (`BOWER_WEF_LISTEN_URL`)
  that validates client certificates against `BOWER_WEF_CLIENT_CA_BUNDLE`, binds per-client
  bookmarks to the authenticated certificate identity, enforces the allow-list and pack
  parser before redaction and queueing, and never logs SOAP payloads, event XML or
  certificate material.
