#!/usr/bin/env python3
"""Evaluate a Bower local or AWS stress/chaos run against committed thresholds (#136).

Fails closed: missing required measurements, non-numeric bounds, or any breached
threshold yields verdict="failed" and exit code 1. Emits machine-readable JSON and
an optional Markdown scorecard. Uses Python standard library only.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


REQUIRED_ZERO_COUNTERS = (
    "acknowledgedLoss",
    "duplicateDeliveredEvents",
    "redactionLeaksWire",
    "redactionLeaksOnDisk",
    "deniedEventsDelivered",
)

REQUIRED_TRUE_BOOLEANS = (
    "identityConflictsRejected",
    "ledgerIntegrityIntact",
    "outageDrainSucceeded",
    "poisonIsolationSucceeded",
    "crashRecoverySucceeded",
)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def evaluate(thresholds: dict[str, Any], metrics: dict[str, Any]) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    for key in REQUIRED_ZERO_COUNTERS:
        limit = thresholds.get(key)
        actual = metrics.get(key)
        passed = _is_number(limit) and _is_number(actual) and actual <= limit and actual >= 0
        checks.append({
            "name": key,
            "expected": f"<= {limit}",
            "actual": actual,
            "passed": passed,
        })

    for key in REQUIRED_TRUE_BOOLEANS:
        expected = thresholds.get(key)
        actual = metrics.get(key)
        passed = isinstance(expected, bool) and isinstance(actual, bool) and (actual is expected)
        checks.append({
            "name": key,
            "expected": expected,
            "actual": actual,
            "passed": passed,
        })

    max_p95 = thresholds.get("maxDeliveryP95Milliseconds")
    actual_p95 = metrics.get("deliveryP95Milliseconds")
    checks.append({
        "name": "deliveryP95Milliseconds",
        "expected": f"<= {max_p95} ms",
        "actual": actual_p95,
        "passed": _is_number(max_p95) and _is_number(actual_p95) and 0 <= actual_p95 <= max_p95,
    })

    min_eps = thresholds.get("minSustainedAdmittedEps")
    actual_eps = metrics.get("sustainedAdmittedEps")
    checks.append({
        "name": "sustainedAdmittedEps",
        "expected": f">= {min_eps} EPS",
        "actual": actual_eps,
        "passed": _is_number(min_eps) and _is_number(actual_eps) and actual_eps >= min_eps,
    })

    all_passed = all(item["passed"] for item in checks)
    return {
        "schemaVersion": "1.0",
        "scope": thresholds.get("scope", ""),
        "sentinelVerification": thresholds.get("sentinelVerification", "simulated-local-sink"),
        "verdict": "passed" if all_passed else "failed",
        "failedChecks": [item["name"] for item in checks if not item["passed"]],
        "checks": checks,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# Bower stress & chaos scorecard — {report['verdict'].upper()}",
        "",
        f"- **Scope:** {report['scope']}",
        f"- **Sentinel verification:** `{report['sentinelVerification']}`",
        f"- **Verdict:** **{report['verdict']}**",
        "",
        "| Check | Threshold | Observed | Result |",
        "| --- | --- | --- | --- |",
    ]
    for check in report["checks"]:
        status = "PASS" if check["passed"] else "FAIL"
        lines.append(
            f"| `{check['name']}` | `{check['expected']}` | `{check['actual']}` | **{status}** |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Bower stress & chaos metrics against thresholds.")
    parser.add_argument("--thresholds", required=True, type=Path, help="Committed thresholds JSON file.")
    parser.add_argument("--metrics", required=True, type=Path, help="Observed run metrics JSON file.")
    parser.add_argument("--json-out", type=Path, help="Optional path for machine-readable scorecard JSON.")
    parser.add_argument("--markdown-out", type=Path, help="Optional path for Markdown scorecard.")
    args = parser.parse_args(argv)

    thresholds = json.loads(args.thresholds.read_text(encoding="utf-8"))
    metrics = json.loads(args.metrics.read_text(encoding="utf-8"))
    report = evaluate(thresholds, metrics)

    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.write_text(render_markdown(report), encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
