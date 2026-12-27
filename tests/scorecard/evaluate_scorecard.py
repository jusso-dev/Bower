#!/usr/bin/env python3
"""Evaluate a Bower local or AWS stress/chaos run against committed thresholds (#136).

Fails closed: missing required measurements, non-numeric bounds, or any breached
threshold yields verdict="failed" and exit code 1. Emits machine-readable JSON and
an optional Markdown scorecard. Uses Python standard library only.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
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


_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _md_text(value: Any) -> str:
    return _CONTROL_CHAR_RE.sub(" ", str(value)).strip()


def _md_cell(value: Any) -> str:
    return _md_text(value).replace("|", "\\|").replace("`", "'")


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON numeric literal is not allowed: {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key is not allowed: {key}")
        result[key] = value
    return result


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8-sig")
    parsed = json.loads(
        raw,
        parse_constant=_reject_non_finite,
        object_pairs_hook=_reject_duplicate_keys,
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"{label} must be a JSON object.")
    return parsed


def evaluate(thresholds: dict[str, Any], metrics: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(thresholds, dict) or not isinstance(metrics, dict):
        raise ValueError("Thresholds and metrics must be JSON objects.")

    checks: list[dict[str, Any]] = []

    for key in REQUIRED_ZERO_COUNTERS:
        limit = thresholds.get(key)
        actual = metrics.get(key)
        passed = _is_number(limit) and limit >= 0 and _is_number(actual) and 0 <= actual <= limit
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
        "passed": _is_number(max_p95) and max_p95 >= 0 and _is_number(actual_p95) and 0 <= actual_p95 <= max_p95,
    })

    min_eps = thresholds.get("minSustainedAdmittedEps")
    actual_eps = metrics.get("sustainedAdmittedEps")
    checks.append({
        "name": "sustainedAdmittedEps",
        "expected": f">= {min_eps} EPS",
        "actual": actual_eps,
        "passed": _is_number(min_eps) and min_eps >= 0 and _is_number(actual_eps) and actual_eps >= min_eps,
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
    verdict = _md_text(report["verdict"])
    lines = [
        f"# Bower stress & chaos scorecard - {verdict.upper()}",
        "",
        f"- **Scope:** {_md_text(report['scope'])}",
        f"- **Sentinel verification:** `{_md_cell(report['sentinelVerification'])}`",
        f"- **Verdict:** **{verdict}**",
        "",
        "| Check | Threshold | Observed | Result |",
        "| --- | --- | --- | --- |",
    ]
    for check in report["checks"]:
        status = "PASS" if check["passed"] else "FAIL"
        lines.append(
            f"| `{_md_cell(check['name'])}` | `{_md_cell(check['expected'])}` | `{_md_cell(check['actual'])}` | **{status}** |"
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

    try:
        thresholds = _load_json_object(args.thresholds, "Thresholds file")
        metrics = _load_json_object(args.metrics, "Metrics file")
        report = evaluate(thresholds, metrics)
        rendered_json = json.dumps(report, indent=2, allow_nan=False) + "\n"
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json_out:
        args.json_out.write_text(rendered_json, encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.write_text(render_markdown(report), encoding="utf-8")

    print(rendered_json, end="")
    return 0 if report["verdict"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
