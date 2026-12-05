import json
import tempfile
import unittest
from pathlib import Path

from evaluate_scorecard import evaluate, main, render_markdown


THRESHOLDS_PATH = Path(__file__).resolve().parent / "local-thresholds.json"


def passing_metrics() -> dict:
    return {
        "acknowledgedLoss": 0,
        "duplicateDeliveredEvents": 0,
        "redactionLeaksWire": 0,
        "redactionLeaksOnDisk": 0,
        "deniedEventsDelivered": 0,
        "identityConflictsRejected": True,
        "ledgerIntegrityIntact": True,
        "outageDrainSucceeded": True,
        "poisonIsolationSucceeded": True,
        "crashRecoverySucceeded": True,
        "deliveryP95Milliseconds": 145.5,
        "sustainedAdmittedEps": 820.0,
    }


class EvaluateScorecardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.thresholds = json.loads(THRESHOLDS_PATH.read_text(encoding="utf-8"))

    def test_all_passing_metrics_produce_pass_verdict(self) -> None:
        report = evaluate(self.thresholds, passing_metrics())
        self.assertEqual(report["verdict"], "passed")
        self.assertEqual(report["failedChecks"], [])
        self.assertEqual(report["sentinelVerification"], "simulated-local-sink")
        markdown = render_markdown(report)
        self.assertIn("PASSED", markdown)
        self.assertIn("simulated-local-sink", markdown)

    def test_redaction_leak_or_loss_fails_closed(self) -> None:
        for key in ("acknowledgedLoss", "duplicateDeliveredEvents", "redactionLeaksWire", "redactionLeaksOnDisk", "deniedEventsDelivered"):
            metrics = passing_metrics()
            metrics[key] = 1
            report = evaluate(self.thresholds, metrics)
            self.assertEqual(report["verdict"], "failed", msg=f"{key} breach must fail")
            self.assertIn(key, report["failedChecks"])

    def test_missing_metric_or_boolean_as_number_fails_closed(self) -> None:
        metrics = passing_metrics()
        del metrics["ledgerIntegrityIntact"]
        metrics["acknowledgedLoss"] = False
        report = evaluate(self.thresholds, metrics)
        self.assertEqual(report["verdict"], "failed")
        self.assertIn("ledgerIntegrityIntact", report["failedChecks"])
        self.assertIn("acknowledgedLoss", report["failedChecks"])

    def test_latency_and_throughput_bounds_enforced(self) -> None:
        slow = passing_metrics()
        slow["deliveryP95Milliseconds"] = 9000
        self.assertIn("deliveryP95Milliseconds", evaluate(self.thresholds, slow)["failedChecks"])

        under_eps = passing_metrics()
        under_eps["sustainedAdmittedEps"] = 10
        self.assertIn("sustainedAdmittedEps", evaluate(self.thresholds, under_eps)["failedChecks"])

    def test_cli_writes_json_and_markdown_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metrics_path = root / "metrics.json"
            json_out = root / "scorecard.json"
            md_out = root / "scorecard.md"
            metrics_path.write_text(json.dumps(passing_metrics()), encoding="utf-8")

            rc = main([
                "--thresholds", str(THRESHOLDS_PATH),
                "--metrics", str(metrics_path),
                "--json-out", str(json_out),
                "--markdown-out", str(md_out),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(json_out.read_text(encoding="utf-8"))["verdict"], "passed")
            self.assertIn("PASS", md_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
