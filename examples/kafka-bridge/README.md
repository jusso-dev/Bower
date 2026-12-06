# Kafka-to-HTTP bridge sample for Bower

This folder holds the reference configuration and contract tests for connecting
Apache Kafka topics to a Bower collector over `POST /v1/events` without adding
native `librdkafka` to the collector binary (see
[`docs/deployment/kafka-source.md`](../../docs/deployment/kafka-source.md)).

## Files

- `kafka-connect-http-sink.json`: hardened Kafka Connect HTTP sink template using
  an explicit topic allow-list (no `topics.regex`), `SASL_SSL`, file-backed
  secrets (`${file:...}`), `enable.auto.commit=false`, `batch.max.size=1`,
  `request.body.format=json`, `batch.json.as.array=false`, and
  `behavior.on.error=fail`. Confluent's HTTP sink treats any `2xx` response as
  success (Bower `/v1/events` returns `202` newly queued or `200` exact
  duplicate); do not place a proxy in front of `/v1/events` that synthesises
  other `2xx` responses. Because a Kafka producer cannot know a record's final
  offset before sending and this template declares no Single Message Transform,
  a sink-side SMT or another post-consumption step with access to the record
  coordinates and topic ID must populate the deterministic `eventId` and
  `labels.kafka.*` fields before HTTP delivery.
- `bridge.py`: stdlib-only Python reference implementation of the bridge contract:
  explicit topic allow-list validation, deterministic `eventId` derivation from
  `(topic, topic_id, partition, offset)`, secret-file bearer token loading,
  automatic HTTP redirect refusal, `Retry-After` preservation, in-order
  partition halting so later offsets never commit past an unaccepted record,
  and offset commit strictly after HTTP `202 Accepted` or `200 OK`.
- `test_bridge.py`: offline unit and crash-replay contract tests.

## Run the tests

```bash
python3 -m unittest discover -s examples/kafka-bridge -p 'test_*.py' -v
```
