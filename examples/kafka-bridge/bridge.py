"""Reference Kafka-to-HTTP bridge contract for Bower (/v1/events).

Demonstrates Option (3) from issue #93 without adding native librdkafka to the
Bower collector:
  - Explicit topic allow-list (wildcards and regex patterns are rejected).
  - Deterministic event IDs derived from (topic, topic_id, partition, offset) so
    recreated topics never collide with an earlier topic incarnation while crash
    replays of the same record still deduplicate.
  - Secret-file bearer token loading (never logged or passed on argv).
  - Automatic HTTP redirects disabled so bearer tokens are never forwarded to
    another origin and 3xx responses never falsely advance offsets.
  - Strict in-order at-least-once offset commit: offsets commit ONLY after Bower
    answers HTTP 202 (newly queued) or HTTP 200 (exact duplicate), and a
    partition halts on any unaccepted offset so a later record cannot commit
    past an unaccepted earlier offset.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
from pathlib import Path
import re
import threading
from typing import Callable, Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

TOPIC_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,249}$")
TOPIC_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
PERMANENT_HTTP_STATUSES = frozenset({400, 401, 403, 409, 413, 422})


@dataclass(frozen=True)
class KafkaRecord:
    topic: str
    partition: int
    offset: int
    payload: dict
    topic_id: str = "default"


@dataclass(frozen=True)
class BridgeResult:
    # "committed", "retryable", "rejected", "skipped_unlisted", "partition_halted", "out_of_order"
    status: str
    http_status: int | None
    event_id: str | None
    retry_after_seconds: float | None = None


class _NoRedirectHandler(HTTPRedirectHandler):
    """Refuse all 3xx redirects so bearer credentials are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, f"Redirect refused ({msg})", headers, fp)


def make_no_redirect_opener():
    opener = build_opener(_NoRedirectHandler())

    def _open(req: Request, timeout: float = 15.0):
        return opener.open(req, timeout=timeout)

    return _open


def parse_retry_after(headers, *, now: datetime | None = None) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if not raw:
        return None
    value = raw.strip()
    if value.isdigit():
        return float(int(value))
    try:
        target = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return max(0.0, (target - current).total_seconds())


def validate_topic_allowlist(topics: Iterable[str]) -> frozenset[str]:
    allowed: set[str] = set()
    for raw in topics:
        topic = raw.strip()
        if not topic or "*" in topic or "?" in topic or not TOPIC_NAME_RE.match(topic):
            raise ValueError(f"Invalid Kafka topic in allow-list (explicit topic names only): {raw!r}")
        allowed.add(topic)
    if not allowed:
        raise ValueError("Kafka topic allow-list must contain at least one explicit topic.")
    return frozenset(allowed)


def deterministic_event_id(
    topic: str,
    partition: int,
    offset: int,
    *,
    topic_id: str = "default",
) -> str:
    """Derive a retry-stable Bower eventId from (topic, topic_id, partition, offset).

    `topic_id` distinguishes topic incarnations (for example Kafka KIP-516 topic UUID)
    so deleting and recreating a topic that restarts offsets at 0 never collides with
    an earlier incarnation's retained identity.
    """
    if not TOPIC_NAME_RE.match(topic):
        raise ValueError(f"Invalid Kafka topic name: {topic!r}")
    if not TOPIC_ID_RE.match(topic_id):
        raise ValueError(f"Invalid Kafka topic incarnation id: {topic_id!r}")
    if partition < 0 or offset < 0:
        raise ValueError("Kafka partition and offset must be non-negative integers.")
    raw = f"{topic}\0{topic_id}\0{partition}\0{offset}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:32]
    return f"kafka-{digest}"


def load_secret_file(path: Path) -> str:
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError(f"Secret file is empty: {path}")
    return token


def validate_collector_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme == "https" and parsed.hostname:
        return url
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return url
    raise ValueError(f"Collector URL must use HTTPS (or loopback HTTP for local testing): {url}")


def build_bower_envelope(record: KafkaRecord) -> dict:
    """Stamp deterministic eventId and Kafka coordinate labels without mutating the input."""
    envelope = json.loads(json.dumps(record.payload))
    if not isinstance(envelope, dict):
        raise ValueError("Kafka record payload must be a JSON object.")
    envelope["eventId"] = deterministic_event_id(
        record.topic,
        record.partition,
        record.offset,
        topic_id=record.topic_id,
    )
    labels = envelope.get("labels")
    if labels is None:
        labels = {}
    elif not isinstance(labels, dict):
        raise ValueError("Envelope labels must be a JSON object when present.")
    labels["kafka.topic"] = record.topic
    labels["kafka.topicId"] = record.topic_id
    labels["kafka.partition"] = str(record.partition)
    labels["kafka.offset"] = str(record.offset)
    envelope["labels"] = labels
    return envelope


class KafkaHttpBridge:
    """Forward allow-listed Kafka records to Bower /v1/events with in-order commit-after-accept.

    Callers should feed each `(topic, partition)` sequentially in ascending offset
    order from a single partition consumer loop and wait for each result before
    advancing. Supplying `initial_offsets` (the partition's committed starting
    offset) additionally enforces strict contiguous offset order even if records
    arrive out of order across threads.
    """

    def __init__(
        self,
        *,
        collector_url: str,
        token_file: Path,
        allowed_topics: Iterable[str],
        initial_offsets: dict[tuple[str, int], int] | None = None,
        timeout: float = 15.0,
        opener=None,
    ) -> None:
        self.collector_url = validate_collector_url(collector_url)
        self._token = load_secret_file(token_file)
        self.allowed_topics = validate_topic_allowlist(allowed_topics)
        self.timeout = timeout
        self._opener = opener if opener is not None else make_no_redirect_opener()
        self._locks_guard = threading.Lock()
        self._partition_locks: dict[tuple[str, int], threading.Lock] = {}
        # Maps (topic, partition) -> earliest unaccepted offset blocking later commits.
        self._halted_partitions: dict[tuple[str, int], int] = {}
        # Maps (topic, partition) -> next contiguous offset permitted to commit.
        self._expected_offsets: dict[tuple[str, int], int] = dict(initial_offsets or {})

    def _lock_for(self, key: tuple[str, int]) -> threading.Lock:
        with self._locks_guard:
            lock = self._partition_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._partition_locks[key] = lock
            return lock

    def _halt(self, key: tuple[str, int], offset: int) -> None:
        existing = self._halted_partitions.get(key)
        self._halted_partitions[key] = offset if existing is None else min(existing, offset)

    def process_record(
        self,
        record: KafkaRecord,
        commit_offset: Callable[[str, int, int], None],
    ) -> BridgeResult:
        if record.topic not in self.allowed_topics:
            return BridgeResult(status="skipped_unlisted", http_status=None, event_id=None)

        key = (record.topic, record.partition)
        with self._lock_for(key):
            blocked_offset = self._halted_partitions.get(key)
            if blocked_offset is not None and record.offset > blocked_offset:
                # Never allow a later offset to advance the partition commit past an unaccepted record.
                return BridgeResult(status="partition_halted", http_status=None, event_id=None)

            expected = self._expected_offsets.get(key)
            if expected is not None and record.offset > expected:
                # Reject out-of-order jumps past a known partition cursor.
                return BridgeResult(status="out_of_order", http_status=None, event_id=None)

            try:
                envelope = build_bower_envelope(record)
                event_id = envelope["eventId"]
                body = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            except (ValueError, TypeError):
                self._halt(key, record.offset)
                raise

            request = Request(
                self.collector_url,
                data=body,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self._token}",
                },
            )

            retry_after: float | None = None
            try:
                with self._opener(request, timeout=self.timeout) as response:
                    status = getattr(response, "status", response.getcode())
            except HTTPError as err:
                status = err.code
                retry_after = parse_retry_after(err.headers)
                err.close()
            except (URLError, TimeoutError, OSError):
                self._halt(key, record.offset)
                return BridgeResult(status="retryable", http_status=None, event_id=event_id)

            if status in (200, 202):
                # Commit ONLY after Bower durably queued the event (202 newly queued, 200 exact duplicate).
                commit_offset(record.topic, record.partition, record.offset + 1)
                if expected is not None:
                    self._expected_offsets[key] = max(expected, record.offset + 1)
                if blocked_offset is not None and record.offset == blocked_offset:
                    del self._halted_partitions[key]
                return BridgeResult(status="committed", http_status=status, event_id=event_id)

            self._halt(key, record.offset)
            if 300 <= status < 400:
                # Redirects are refused: never follow redirects or advance offsets.
                return BridgeResult(status="rejected", http_status=status, event_id=event_id)
            if status in RETRYABLE_HTTP_STATUSES:
                return BridgeResult(
                    status="retryable",
                    http_status=status,
                    event_id=event_id,
                    retry_after_seconds=retry_after,
                )
            if status in PERMANENT_HTTP_STATUSES:
                return BridgeResult(status="rejected", http_status=status, event_id=event_id)
            return BridgeResult(
                status="retryable",
                http_status=status,
                event_id=event_id,
                retry_after_seconds=retry_after,
            )
