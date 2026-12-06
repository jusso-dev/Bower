from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request

from bridge import (
    KafkaHttpBridge,
    KafkaRecord,
    _NoRedirectHandler,
    deterministic_event_id,
    parse_retry_after,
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


def _sample_record(topic="security.auth.events", partition=0, offset=42, topic_id="topic-uuid-1", ip="192.0.2.25"):
    return KafkaRecord(
        topic=topic,
        partition=partition,
        offset=offset,
        topic_id=topic_id,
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
            "source": {"ipAddress": ip},
            "request": {"correlationId": f"corr-kafka-{offset}"},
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

    def test_deterministic_event_ids_distinguish_recreated_topic_incarnations(self):
        first = deterministic_event_id("security.auth.events", 2, 0, topic_id="incarnation-a")
        replay = deterministic_event_id("security.auth.events", 2, 0, topic_id="incarnation-a")
        recreated = deterministic_event_id("security.auth.events", 2, 0, topic_id="incarnation-b")
        other_offset = deterministic_event_id("security.auth.events", 2, 1, topic_id="incarnation-a")
        other_partition = deterministic_event_id("security.auth.events", 3, 0, topic_id="incarnation-a")
        self.assertEqual(first, replay)
        self.assertNotEqual(first, recreated)
        self.assertNotEqual(first, other_offset)
        self.assertNotEqual(first, other_partition)
        self.assertTrue(first.startswith("kafka-"))
        self.assertLessEqual(len(first), 128)

    def test_recreated_topic_same_coordinates_different_content_does_not_conflict(self):
        stored_by_id: dict[str, dict] = {}
        committed: list[tuple[str, int, int]] = []

        def collector_opener(req, timeout=15.0):
            payload = json.loads(req.data.decode("utf-8"))
            event_id = payload["eventId"]
            if event_id in stored_by_id:
                if stored_by_id[event_id] != payload:
                    raise HTTPError(req.full_url, 409, "Conflict", {}, None)
                return _FakeResponse(200)
            stored_by_id[event_id] = payload
            return _FakeResponse(202)

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")
            bridge = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=collector_opener,
            )

            first = _sample_record(offset=0, topic_id="topic-uuid-old", ip="192.0.2.10")
            r1 = bridge.process_record(first, lambda t, p, o: committed.append((t, p, o)))
            self.assertEqual((r1.status, r1.http_status), ("committed", 202))

            # Exact replay of old incarnation returns 200 OK and deduplicates.
            r_replay = bridge.process_record(first, lambda t, p, o: committed.append((t, p, o)))
            self.assertEqual((r_replay.status, r_replay.http_status), ("committed", 200))

            # Topic deleted and recreated with new topic_id restarting at offset 0 with new content.
            recreated = _sample_record(offset=0, topic_id="topic-uuid-new", ip="192.0.2.99")
            r2 = bridge.process_record(recreated, lambda t, p, o: committed.append((t, p, o)))
            self.assertEqual((r2.status, r2.http_status), ("committed", 202))
            self.assertNotEqual(r1.event_id, r2.event_id)
            self.assertEqual(len(stored_by_id), 2)

    def test_crash_between_enqueue_and_commit_replays_identical_id_and_deduplicates(self):
        stored_by_id: dict[str, dict] = {}
        committed: dict[tuple[str, int], int] = {}

        def collector_opener(req, timeout=15.0):
            payload = json.loads(req.data.decode("utf-8"))
            event_id = payload["eventId"]
            if event_id in stored_by_id:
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

            with self.assertRaisesRegex(RuntimeError, "simulated worker crash"):
                bridge.process_record(record, crashing_commit)
            self.assertEqual(len(stored_by_id), 1)
            self.assertEqual(committed, {})

            result = bridge.process_record(record, healthy_commit)
            self.assertEqual(result.status, "committed")
            self.assertEqual(result.http_status, 200)
            self.assertEqual(len(stored_by_id), 1)
            self.assertEqual(committed, {("security.auth.events", 0): 43})

    def test_later_offset_cannot_commit_past_unaccepted_record_and_retry_after_is_preserved(self):
        committed: dict[tuple[str, int], int] = {}
        fail_42 = True

        def flaky_opener(req, timeout=15.0):
            payload = json.loads(req.data.decode("utf-8"))
            if payload["labels"]["kafka.offset"] == "42" and fail_42:
                raise HTTPError(req.full_url, 503, "Service Unavailable", {"Retry-After": "60"}, None)
            return _FakeResponse(202)

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")
            bridge = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=flaky_opener,
            )

            # Offset 42 hits 503 with Retry-After: 60 -> uncommitted, Retry-After preserved.
            r42 = bridge.process_record(_sample_record(offset=42), lambda t, p, o: committed.update({(t, p): o}))
            self.assertEqual(r42.status, "retryable")
            self.assertEqual(r42.http_status, 503)
            self.assertEqual(r42.retry_after_seconds, 60.0)
            self.assertEqual(committed, {})

            # Offset 43 on the same partition must NOT advance the commit past unaccepted offset 42.
            r43_blocked = bridge.process_record(
                _sample_record(offset=43),
                lambda t, p, o: committed.update({(t, p): o}),
            )
            self.assertEqual(r43_blocked.status, "partition_halted")
            self.assertEqual(committed, {})

            # Once offset 42 recovers and commits, offset 43 can proceed cleanly.
            fail_42 = False
            r42_ok = bridge.process_record(_sample_record(offset=42), lambda t, p, o: committed.update({(t, p): o}))
            self.assertEqual(r42_ok.status, "committed")
            self.assertEqual(committed, {("security.auth.events", 0): 43})

            r43_ok = bridge.process_record(_sample_record(offset=43), lambda t, p, o: committed.update({(t, p): o}))
            self.assertEqual(r43_ok.status, "committed")
            self.assertEqual(committed, {("security.auth.events", 0): 44})

    def test_local_validation_failure_and_concurrent_in_flight_record_halt_later_offsets(self):
        committed: dict[tuple[str, int], int] = {}
        in_flight = threading.Event()
        release_42 = threading.Event()

        def blocking_opener(req, timeout=15.0):
            payload = json.loads(req.data.decode("utf-8"))
            if payload["labels"]["kafka.offset"] == "42":
                in_flight.set()
                release_42.wait(timeout=5.0)
                raise HTTPError(req.full_url, 503, "Service Unavailable", {}, None)
            return _FakeResponse(202)

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")

            # 1. Local envelope validation failure halts partition so offset 43 cannot skip offset 42.
            bridge_val = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=lambda req, timeout=15.0: _FakeResponse(202),
            )
            bad = KafkaRecord(topic="security.auth.events", partition=0, offset=42, payload=["not-an-object"])  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                bridge_val.process_record(bad, lambda t, p, o: committed.update({(t, p): o}))
            blocked = bridge_val.process_record(
                _sample_record(offset=43),
                lambda t, p, o: committed.update({(t, p): o}),
            )
            self.assertEqual(blocked.status, "partition_halted")
            self.assertEqual(committed, {})

            # 2. Concurrent offset 43 waits on per-partition lock while offset 42 is in flight; when 42 fails, 43 is halted.
            bridge_conc = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=blocking_opener,
            )
            results: dict[int, object] = {}

            def run(offset: int):
                results[offset] = bridge_conc.process_record(
                    _sample_record(offset=offset),
                    lambda t, p, o: committed.update({(t, p): o}),
                )

            t42 = threading.Thread(target=run, args=(42,))
            t43 = threading.Thread(target=run, args=(43,))
            t42.start()
            self.assertTrue(in_flight.wait(timeout=5.0))
            t43.start()
            release_42.set()
            t42.join(timeout=5.0)
            t43.join(timeout=5.0)
            self.assertEqual(results[42].status, "retryable")
            self.assertEqual(results[43].status, "partition_halted")
            self.assertEqual(committed, {})

    def test_later_offset_acquiring_lock_first_cannot_skip_known_partition_position(self):
        committed: dict[tuple[str, int], int] = {}

        def fail_42_opener(req, timeout=15.0):
            payload = json.loads(req.data.decode("utf-8"))
            if payload["labels"]["kafka.offset"] == "42":
                raise HTTPError(req.full_url, 503, "Service Unavailable", {}, None)
            return _FakeResponse(202)

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")
            bridge = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                initial_offsets={("security.auth.events", 0): 42},
                opener=fail_42_opener,
            )

            # Offset 43 arrives and acquires the lock before offset 42 -> rejected as out_of_order, nothing committed.
            r43 = bridge.process_record(_sample_record(offset=43), lambda t, p, o: committed.update({(t, p): o}))
            self.assertEqual(r43.status, "out_of_order")
            self.assertEqual(committed, {})

            # Offset 42 then arrives and fails with 503 -> partition halts, offset 42 is never lost.
            r42 = bridge.process_record(_sample_record(offset=42), lambda t, p, o: committed.update({(t, p): o}))
            self.assertEqual(r42.status, "retryable")
            self.assertEqual(committed, {})

    def test_redirects_are_refused_and_never_commit_offsets(self):
        handler = _NoRedirectHandler()
        req = Request("https://collector.example.gov.au:4319/v1/events", method="POST")
        with self.assertRaises(HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "http://untrusted.example/steal")
        self.assertEqual(ctx.exception.code, 302)
        ctx.exception.close()

        committed: list[tuple[str, int, int]] = []

        def redirect_opener(request, timeout=15.0):
            raise HTTPError(request.full_url, 302, "Redirect refused", {}, None)

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")
            bridge = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=redirect_opener,
            )
            result = bridge.process_record(_sample_record(), lambda t, p, o: committed.append((t, p, o)))
            self.assertEqual(result.status, "rejected")
            self.assertEqual(result.http_status, 302)
            self.assertEqual(committed, [])

    def test_parse_retry_after_supports_http_date(self):
        now = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)
        header_date = format_datetime(now + timedelta(seconds=45), usegmt=True)
        self.assertEqual(parse_retry_after({"Retry-After": header_date}, now=now), 45.0)

    def test_unlisted_topic_never_commits_offsets(self):
        committed: list[tuple[str, int, int]] = []
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "ingest.token"
            token_file.write_text("synthetic-test-token\n", encoding="utf-8")
            bridge = KafkaHttpBridge(
                collector_url="https://collector.example.gov.au:4319/v1/events",
                token_file=token_file,
                allowed_topics=["security.auth.events"],
                opener=lambda req, timeout=15.0: _FakeResponse(202),
            )
            skipped = bridge.process_record(
                _sample_record(topic="unlisted.debug.logs"),
                lambda t, p, o: committed.append((t, p, o)),
            )
            self.assertEqual(skipped.status, "skipped_unlisted")
            self.assertEqual(committed, [])

    def test_kafka_connect_sample_enforces_hardened_contract(self):
        config = json.loads((HERE / "kafka-connect-http-sink.json").read_text(encoding="utf-8"))["config"]
        self.assertIn("topics", config)
        self.assertNotIn("topics.regex", config)
        self.assertNotIn("expected.status.codes", config)
        validate_topic_allowlist(config["topics"].split(","))
        self.assertEqual(config["consumer.override.security.protocol"], "SASL_SSL")
        self.assertEqual(config["consumer.override.enable.auto.commit"], "false")
        self.assertTrue(config["http.api.url"].startswith("https://"))
        self.assertEqual(config["batch.max.size"], "1")
        self.assertEqual(config["request.body.format"], "json")
        self.assertEqual(config["batch.json.as.array"], "false")
        self.assertEqual(config["behavior.on.error"], "fail")
        self.assertEqual(config["errors.tolerance"], "none")
        self.assertEqual(config["errors.log.include.messages"], "false")
        self.assertIn("${file:", config["headers"])
        self.assertIn("${file:", config["consumer.override.sasl.jaas.config"])


if __name__ == "__main__":
    unittest.main()
