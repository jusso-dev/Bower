# Kafka source (HTTP bridge pattern)

Some estates already centralise application security events on Apache Kafka.
Bower connects to Kafka through a narrow **Kafka-to-HTTP bridge** (a custom
consumer sidecar such as `examples/kafka-bridge/bridge.py`, or Kafka Connect
HTTP sink) that posts events to the collector's `POST /v1/events` endpoint and
commits consumer offsets only after collector acceptance (`202 Accepted` newly
queued or `200 OK` exact idempotent duplicate in a custom bridge; Confluent's
HTTP Sink treats any `2xx` as success, so connect directly to `/v1/events`
without a proxy that synthesises other `2xx` codes).

## Architecture decision

Bower intentionally keeps Kafka consumer groups **outside** the collector binary
rather than embedding native `librdkafka` (`Confluent.Kafka`, roughly 10 MiB per
platform RID):

- **Same at-least-once durability:** the collector answers HTTP `202` only after
  validation, redaction, policy selection and the SQLite enqueue transaction
  complete. Committing the Kafka offset after `202` preserves at-least-once
  delivery without losing events on a crash between consume and enqueue.
- **Same deduplication:** deriving a deterministic `eventId` from
  `(topic, topic_id, partition, offset)` (using Kafka's KIP-516 topic UUID or
  incarnation identifier so a deleted and recreated topic never collides with
  an earlier incarnation) lets Bower's durable queue deduplicate crash replays
  while the collector retains the acknowledged event (`BOWER_QUEUE_RETENTION_HOURS`,
  or earlier under storage pressure).
- **Default-deny stays enforced:** connecting a topic never accepts its events.
  Every record still passes schema validation, producer scopes, pre-persistence
  redaction and default-deny policy evaluation.
- **Zero new native collector dependencies:** the collector keeps a small,
  auditable AOT footprint and does not produce back to Kafka.

A native `src/Bower.Source.Kafka` adapter remains a future option only if an
estate requires in-process consumer-group management without Kafka Connect or a
sidecar.

## Contract requirements

Any bridge feeding `/v1/events` from Kafka must hold these five properties:

1. **Explicit topic allow-list:** enumerate security topics explicitly
   (`security.auth.events,security.admin.events`). Never configure `topics.regex`
   or wildcard subscriptions.
2. **Deterministic event IDs with topic incarnation:** compute `eventId`
   deterministically from `(topic, topic_id, partition, offset)` — for example
   `kafka-<first-32-hex-chars-of-SHA256(topic + NUL + topic_id + NUL + partition + NUL + offset)>`
   where `topic_id` distinguishes recreated topics — and record the coordinates
   in `labels.kafka.topic`, `labels.kafka.topicId`, `labels.kafka.partition`
   and `labels.kafka.offset`.
3. **In-order offset commit only after collector acceptance:** disable Kafka
   auto-commit (`enable.auto.commit=false`), refuse HTTP redirects so bearer
   tokens are never forwarded or downgraded to `GET`, commit offsets only after
   Bower answers `202` (newly durably queued) or `200` (exact idempotent
   duplicate replay), halt the partition on any unaccepted record so a later
   offset cannot commit past it, retry on `429` and `503` (honouring
   `Retry-After`), and fail closed (`behavior.on.error=fail`,
   `errors.tolerance=none`) on unrecoverable errors (`400`, `401`, `403`, `409`,
   `413`, `422`) instead of silently dropping events.
4. **TLS and file-backed credentials:** require `SASL_SSL` (SCRAM-SHA-512 or
   OAUTHBEARER) to Kafka and HTTPS to Bower, loading broker credentials and the
   Bower ingest bearer token from secret files (never inline config, CLI
   arguments or logs). Disable raw payload logging in Connect
   (`errors.log.include.messages=false`).
5. **Least-privilege producer scope:** assign the bridge a dedicated
   [producer scope](../security/producer-scopes.md) limited to the applications,
   environments and event types its allow-listed topics emit.

## Reference sample and tests

The repository ships a hardened Kafka Connect HTTP sink template and an
executable reference bridge contract under
[`examples/kafka-bridge/`](../../examples/kafka-bridge/README.md):

- [`kafka-connect-http-sink.json`](../../examples/kafka-bridge/kafka-connect-http-sink.json):
  explicit `topics` allow-list, `SASL_SSL`, file-based secret provider
  `${file:/etc/bower/kafka-secrets.properties:...}`, `enable.auto.commit=false`,
  `batch.max.size=1`, `request.body.format=json`, `batch.json.as.array=false`,
  `behavior.on.error=fail` and raw-message error logging disabled. Confluent's
  HTTP Sink treats any `2xx` response as success (Bower `/v1/events` returns
  only `202` or `200` for accepted events; do not put an intermediary in front
  of `/v1/events` that synthesises other `2xx` codes). Because a Kafka producer
  cannot know a record's final offset before sending, a sink-side Single
  Message Transform (SMT) or another post-consumption step with access to the
  record coordinates and topic ID must populate the deterministic `eventId` and
  `labels.kafka.*` fields before delivery.
- [`bridge.py`](../../examples/kafka-bridge/bridge.py) and
  [`test_bridge.py`](../../examples/kafka-bridge/test_bridge.py): stdlib-only
  reference contract exercising allow-list enforcement, deterministic
  `(topic, topic_id, partition, offset)` IDs across recreated topics, HTTP
  redirect refusal, `Retry-After` preservation, in-order partition halting, and
  crash-between-enqueue-and-commit replay.

Run both the Python contract tests and the .NET collector integration tests
(`KafkaBridgeContractTests`):

```bash
python3 -m unittest discover -s examples/kafka-bridge -p 'test_*.py' -v
dotnet test --project tests/Bower.UnitTests --configuration Release \
  --filter-class "Bower.UnitTests.KafkaBridgeContractTests"
```

## Security and privacy

- **Pre-persistence redaction:** any sensitive field or secret arriving from a
  Kafka topic is redacted or removed before the collector writes to SQLite.
  Quarantine or operational error responses never echo raw record payloads.
- **No write-back to Kafka:** the bridge consumer principal should hold `READ`
  on the allow-listed topics and `READ` on its consumer group only — never
  `WRITE` or topic-creation rights.
- **Trust boundary:** see the Kafka-to-HTTP bridge entry in the
  [threat model](../security/threat-model.md).
