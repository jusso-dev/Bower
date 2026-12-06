# Kafka-to-HTTP bridge sample for Bower

This folder holds the reference configuration and contract tests for connecting
Apache Kafka topics to a Bower collector over `POST /v1/events` without adding
native `librdkafka` to the collector binary (see
[`docs/deployment/kafka-source.md`](../../docs/deployment/kafka-source.md)).

## Files

- `kafka-connect-http-sink.json`: hardened Kafka Connect HTTP sink template using
  an explicit topic allow-list (no `topics.regex`), `SASL_SSL`, file-backed
  secrets (`${file:...}`), `enable.auto.commit=false`, `expected.status.codes=200,202`,
  and `behavior.on.error=fail`.
- `bridge.py`: stdlib-only Python reference implementation of the bridge contract:
  explicit topic allow-list validation, deterministic `eventId` derivation from
  `(topic, partition, offset)`, secret-file bearer token loading, and offset
  commit strictly after HTTP `202 Accepted` (or `200 OK` on an exact duplicate replay).
- `test_bridge.py`: offline unit and crash-replay contract tests.

## Run the tests

```bash
python3 -m unittest discover -s examples/kafka-bridge -p 'test_*.py' -v
```
