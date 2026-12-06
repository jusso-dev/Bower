# Kafka source (HTTP bridge pattern)

Some estates already centralise application security events on Apache Kafka.
Bower connects to Kafka through a narrow **Kafka-to-HTTP bridge** (such as Kafka
Connect HTTP sink or a small consumer sidecar) that posts events to the
collector's `POST /v1/events` endpoint and commits consumer offsets **only on
HTTP `202 Accepted` (newly queued) or `200 OK` (exact idempotent duplicate)**.

## Architecture decision

Bower intentionally keeps Kafka consumer groups **outside** the collector binary
rather than embedding native `librdkafka` (`Confluent.Kafka`, roughly 10 MiB per
platform RID):

- **Same at-least-once durability:** the collector answers HTTP `202` only after
  validation, redaction, policy selection and the SQLite enqueue transaction
  complete. Committing the Kafka offset after `202` preserves at-least-once
  delivery without losing events on a crash between consume and enqueue.
- **Same deduplication:** deriving a deterministic `eventId` from
  `(topic, partition, offset)` lets Bower's durable queue deduplicate replays
  when a bridge crashes after `202` and before the Kafka offset commit.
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
2. **Deterministic event IDs:** compute `eventId` deterministically from
   `(topic, partition, offset)` — for example
   `kafka-<first-32-hex-chars-of-SHA256(topic + NUL + partition + NUL + offset)>`
   — and record the coordinates in `labels.kafka.topic`,
   `labels.kafka.partition` and `labels.kafka.offset`.
3. **Commit offsets only on HTTP `202` / `200`:** disable Kafka auto-commit
   (`enable.auto.commit=false`), accept `202` (newly durably queued) and `200`
   (exact idempotent duplicate replay), retry on `429` and `503` (honouring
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
  `expected.status.codes=200,202`, `behavior.on.error=fail` and raw-message error
  logging disabled.
- [`bridge.py`](../../examples/kafka-bridge/bridge.py) and
  [`test_bridge.py`](../../examples/kafka-bridge/test_bridge.py): stdlib-only
  reference contract exercising allow-list enforcement, deterministic
  `(topic, partition, offset)` IDs, crash-between-enqueue-and-commit replay,
  and backpressure handling.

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
