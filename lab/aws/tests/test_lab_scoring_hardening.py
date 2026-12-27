"""Hardening tests for AWS lab load, storage summariser, and syslog report helpers (Refs #153, #136)."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load_module(name, filename, env=None):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    if env:
        with patch.dict(os.environ, env):
            spec.loader.exec_module(module)
    else:
        spec.loader.exec_module(module)
    return module


class LabScoringHardeningTests(unittest.TestCase):
    def test_load_send_returns_none_latency_on_connection_error(self):
        load_mod = load_module(
            "lab_load",
            "load.py",
            {
                "BOWER_LAB_RUN": "test-run",
                "BOWER_LAB_HOST": "Collector",
                "AWS_DEFAULT_REGION": "ap-southeast-2",
                "BOWER_LAB_BUCKET": "test-bucket",
            },
        )
        with patch.object(load_mod.http.client, "HTTPConnection", side_effect=OSError("refused")):
            identity, status, denied, latency = load_mod.send(("ev-1", b"{}", False))
        self.assertEqual("ev-1", identity)
        self.assertEqual(0, status)
        self.assertFalse(denied)
        self.assertIsNone(latency)

    def test_storage_summarise_ignores_booleans_and_non_finite_metrics(self):
        mod = load_module("lab_storage_summarise", "storage-summarise.py")
        summary = mod.summarise(
            {
                "events": [{"kind": "event", "event": "generating", "at": "2026-11-01T00:00:00Z"}],
                "samples": [
                    {
                        "at": "2026-11-01T00:01:00Z",
                        "pageUtilisation": True,
                        "undeliveredBytes": float("nan"),
                        "queueFileBytes": 2048,
                        "freeBytes": 4096,
                        "forwardedRecords": True,
                        "bookmarkRecordId": 0,
                    },
                    {
                        "at": "2026-11-01T00:02:00Z",
                        "pageUtilisation": 0.42,
                        "undeliveredBytes": 512,
                        "queueFileBytes": 4096,
                        "freeBytes": 2048,
                        "forwardedRecords": 100,
                        "bookmarkRecordId": 90,
                    },
                ],
            }
        )
        self.assertEqual(0.42, summary["maximumPageUtilisation"])
        self.assertEqual(512, summary["maximumUndeliveredBytes"])
        self.assertEqual(4096, summary["maximumQueueFileBytes"])
        self.assertEqual(2048, summary["minimumFreeBytes"])
        self.assertEqual(10, summary["maximumForwardedLag"])

    def test_syslog_report_marks_empty_measurements_as_failed(self):
        mod = load_module("lab_syslog_report", "syslog-report.py")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "empty.json").write_text(json.dumps({"measurements": {}}), encoding="utf-8")
            out = root / "summary.json"
            with patch.object(sys, "argv", ["syslog-report.py", str(root), "empty", "--json", str(out)]):
                mod.main()
            summary = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual([], summary["rows"])
        self.assertFalse(summary["passed"])

    def test_syslog_report_rejects_boolean_zero_counts_and_handles_utf8_bom(self):
        mod = load_module("lab_syslog_report", "syslog-report.py")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = {
                "measurements": {
                    "c1-steady": {
                        "listeners": {
                            "a13": {
                                "expected": 10,
                                "accepted": 10,
                                "missing": False,
                                "malformedKeys": 0,
                                "missingSample": [],
                            }
                        }
                    }
                }
            }
            (root / "bools.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(payload).encode("utf-8"))
            rows = mod.summarise(root / "bools.json")
        self.assertEqual(1, len(rows))
        self.assertFalse(rows[0]["passed"])

    def test_verify_consistency_requires_exact_boolean_integrity(self):
        verify_mod = load_module(
            "lab_verify_hardening",
            "verify.py",
            {
                "BOWER_LAB_RUN": "test-run",
                "BOWER_LAB_HOST": "Collector",
                "AWS_DEFAULT_REGION": "ap-southeast-2",
                "BOWER_LAB_BUCKET": "test-bucket",
            },
        )
        rows = [{"missing": 0, "duplicates": 0, "deniedInOutput": 0}]
        self.assertFalse(verify_mod.consistency_passed(rows, {"e1": 1}, "ok", {}))
        self.assertTrue(verify_mod.consistency_passed(rows, {"e1": 1}, True, {}))

    def test_query_firewall_read_json_rejects_non_finite_constants(self):
        spec = importlib.util.spec_from_file_location(
            "lab_query_firewall_hardening",
            Path(__file__).resolve().parents[1] / "monitoring" / "query-firewall.py",
        )
        qf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qf)
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "nan.json"
            bad.write_text('{"value": NaN}', encoding="utf-8")
            with self.assertRaises(ValueError):
                qf.read_json(bad)

    def test_storage_summarise_ignores_boolean_refusals_and_non_bool_drained_flag(self):
        mod = load_module("lab_storage_summarise_bool", "storage-summarise.py")
        summary = mod.summarise(
            {
                "events": [
                    {"kind": "event", "event": "generating", "at": "2026-11-01T00:00:00Z"},
                    {"kind": "event", "event": "drained", "at": "2026-11-01T00:05:00Z", "met": "false"},
                ],
                "samples": [
                    {"at": "2026-11-01T00:01:00Z", "listenerRetries": False},
                    {"at": "2026-11-01T00:02:00Z", "listenerRetries": True},
                ],
            }
        )
        self.assertIsNone(summary["firstRefusalAt"])
        self.assertIsNone(summary["refusals"])
        self.assertFalse(summary["drained"])

    def test_syslog_report_handles_non_integer_expected_or_accepted_without_crashing(self):
        mod = load_module("lab_syslog_report_non_int", "syslog-report.py")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = {
                "measurements": {
                    "c1-steady": {
                        "listeners": {
                            "a13": {
                                "expected": None,
                                "accepted": True,
                                "missing": 0,
                                "malformedKeys": 0,
                                "missingSample": [],
                            }
                        }
                    }
                }
            }
            (root / "bad.json").write_text(json.dumps(payload), encoding="utf-8")
            out = root / "out.json"
            with patch.object(sys, "argv", ["syslog-report.py", str(root), "bad", "--json", str(out)]):
                mod.main()
            summary = json.loads(out.read_text(encoding="utf-8"))
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["rows"][0]["passed"])


if __name__ == "__main__":
    unittest.main()
