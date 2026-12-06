import json
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError

from bridge import (
    KafkaHttpBridge,
    KafkaRecord,
    deterministic_event_id,
    validate_collector_url,
    validate_topic_allowlist,
)

HERE = Path(__file__).resolve().parent


class _FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status

    def getcode(self) -> int:
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _sample_record(topic="security.auth.events", partition=0, offset=42):
    return KafkaRecord(
        topic=topic,
        partition=partition,
        offset=offset,
        payload={
            "schemaVersion": "1.0.0",
            "timeGenerated": "2026-12-06T00:00:00Z",
            "eventCategory": "authentication",
            "eventType": "authentication_failure",
            "eventAction": "authentication.login",
            "eventResult": "failure",
            "eventSeverity": "medium",
            "application": {
                "name": "auth-gateway",
                "environment": "production",
                "tenantId": "tenant-example",
                "instance": "auth-01",
            },
            "actor": {"type": "user", "username": "alice@example.gov.au"},
            "source": {"ipAddress": "192.0.2.25"},
            "request": {"correlationId": "corr-kafka-42"},
        },
    )


class KafkaBridgeContractTests(unittest.TestCase):
    def test_topic_allowlist_rejects_wildcards_and_empty_lists(self):
        with self.assertRaises(ValueError):
            validate_topic_allowlist([])
        for bad in ("*", "security.*", "auth-?", "bad topic", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_topic_allowlist([bad])
        self.assertEqual(
            validate_topic_allowlist(["security.auth.events", "security.admin.events"]),
            frozenset({"security.auth.events", "security.admin.events"}),
        )

    def test_collector_url_requires_https_outside_loopback(self):
        self.assertEqual(
            validate_collector_url("https://collector.example.gov.au:4319/v1/events"),
            "https://collector.example.gov.au:4319/v1/events",
        )
        self.assertEqual(
            validate_collector_url("http://127.0.0.1:4319/v1/events"),
            "http://127.0.0.1:4319/v1/events",
        )
        with self.assertRaises(ValueError):
            validate_collector_url("http://collector.example.gov.au:4319/v1/events")

    def test_deterministic_event_ids_are_stable_and_unique(self):
        first = deterministic_event_id("security.auth.events", 2, 100)
        second = deterministic_event_id("security.auth.events", 2, 100)
        other_offset = deterministic_event_id("security.auth.events", 2, 101)
        other_partition = deterministic_event_id("security.auth.events", 3, 100)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other_offset)
        self.assertNotEqual(first, other_partition)
        self.assertTrue(first.startswith("kafka-"))
        self.assertLessEqual(len(first), 128)

    def test_crash_between_enqueue_and_commit_replays_identical_id_and_deduplicates(self):
        stored_by_id: dict[str, dict] = {}
        committed: dict[tuple[str, int], int] = {}

        def collector_opener(req, timeout=15.0):
            payload = json.loads(req.data.decode("utf-8"))
            event_id = payload["eventId"]
            if event_id in stored_by_id:
                # Identical replay returns 200 OK without creating a duplicate row.
                if stored_by_id[event_id] != payload:
                    raise HTTPError(req.full_url, 409, "Conflict", {}, None)
                return _FakeResponse(200)
            stored_by_id[event_id] = payload
            return _FakeResponse(202)

        def crashing_commit(topic, partition, next_offset):
            raise RuntimeError("simulated worker crash before Kafka offset commit")

        def healthy_commit(topic, partition, next_offset):
            committed[(topic, partition)] = next_offset

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")
            bridge = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=collector_opener,
            )
            record = _sample_record()

            # 1. Collector durably enqueues (202), then bridge crashes before offset commit.
            with self.assertRaisesRegex(RuntimeError, "simulated worker crash"):
                bridge.process_record(record, crashing_commit)
            self.assertEqual(len(stored_by_id), 1)
            self.assertEqual(committed, {})

            # 2. Restarted consumer re-reads the uncommitted offset; identical deterministic ID deduplicates (200 OK).
            result = bridge.process_record(record, healthy_commit)
            self.assertEqual(result.status, "committed")
            self.assertEqual(result.http_status, 200)
            self.assertEqual(len(stored_by_id), 1)
            self.assertEqual(committed, {("security.auth.events", 0): 43})

    def test_unlisted_topic_and_backpressure_never_commit_offsets(self):
        committed: list[tuple[str, int, int]] = []

        def backpressure_opener(req, timeout=15.0):
            raise HTTPError(req.full_url, 503, "Service Unavailable", {}, None)

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")
            bridge = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=backpressure_opener,
            )

            skipped = bridge.process_record(
                _sample_record(topic="unlisted.debug.logs"),
                lambda t, p, o: committed.append((t, p, o)),
            )
            self.assertEqual(skipped.status, "skipped_unlisted")

            retryable = bridge.process_record(
                _sample_record(topic="security.auth.events"),
                lambda t, p, o: committed.append((t, p, o)),
            )
            self.assertEqual(retryable.status, "retryable")
            self.assertEqual(retryable.http_status, 503)
            self.assertEqual(committed, [])

    def test_kafka_connect_sample_enforces_hardened_contract(self):
        config = json.loads((HERE / "kafka-connect-http-sink.json").read_text(encoding="utf-8"))["config"]
        self.assertIn("topics", config)
        self.assertNotIn("topics.regex", config)
        validate_topic_allowlist(config["topics"].split(","))
        self.assertEqual(config["consumer.override.security.protocol"], "SASL_SSL")
        self.assertEqual(config["consumer.override.enable.auto.commit"], "false")
        self.assertTrue(config["http.api.url"].startswith("https://"))
        self.assertEqual(config["expected.status.codes"], "200,202")
        self.assertEqual(config["behavior.on.error"], "fail")
        self.assertEqual(config["errors.tolerance"], "none")
        self.assertEqual(config["errors.log.include.messages"], "false")
        self.assertIn("${file:", config["headers"])
        self.assertIn("${file:", config["consumer.override.sasl.jaas.config"])


if __name__ == "__main__":
    unittest.main()
