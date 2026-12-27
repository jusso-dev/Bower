#!/usr/bin/env python3
"""Copy the results of a live run into docs/evidence with every tenant identifier removed.

Fails closed: files are prepared and scanned in a private temporary directory. If any GUID, IP address,
e-mail address or known secret from the run survives, or the tool is interrupted, nothing reaches the output.

Usage: evidence.py --state-dir <dir> --output docs/evidence/<run>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import sys
import tempfile

SOURCES = ("functional", "load", "operator", "update", "limit", "sustain", "outage", "sentinel", "alert", "all-tables-privacy")
GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
ADDRESS = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
# Documentation ranges, and the fixed private ranges of the stack template and the lab operator network.
DOCUMENTATION = ("203.0.113.", "192.0.2.", "198.51.100.", "10.65.", "10.66.")


def ordered_replacements(names: dict[str, str]) -> list[tuple[str, str]]:
    """Order non-empty replacements longest-first so shorter prefixes never split longer values."""
    return sorted(((k, v) for k, v in names.items() if k), key=lambda pair: len(pair[0]), reverse=True)


def export_evidence(state_dir: pathlib.Path, output: pathlib.Path) -> int:
    state = json.loads((state_dir / "state.json").read_text(encoding="utf-8-sig"))

    names = {state["subscriptionId"]: "<subscription>", state["tenantId"]: "<tenant>", state["egressIp"]: "<test-client-ip>"}
    secrets: list[str] = []
    for key, app in state["apps"].items():
        names[app["clientId"]], names[app["principalId"]], names[app["objectId"]] = f"<{key}-client>", f"<{key}-principal>", f"<{key}-object>"
        if app.get("secret"):
            secrets.append(app["secret"])
    for key, partner in state["partners"].items():
        names[partner["clientId"]], names[partner["principalId"]], names[partner["thumbprint"]] = f"<{key}-client>", f"<{key}-principal>", f"<{key}-thumbprint>"
    replacements = ordered_replacements(names)

    with tempfile.TemporaryDirectory(prefix="bower-evidence-") as staging_dir:
        staging_root = pathlib.Path(staging_dir)
        written: list[pathlib.Path] = []
        for variant in ("simple", "private"):
            for path in sorted(state_dir.glob(f"{variant}-*")):
                step = path.stem.removeprefix(f"{variant}-")
                if not (step.startswith(SOURCES) and path.suffix == ".json") and not (step.startswith("verify") and path.suffix == ".txt"):
                    continue
                text = path.read_text(encoding="utf-8-sig")
                for value, placeholder in replacements:
                    text = re.sub(re.escape(value), placeholder, text, flags=re.IGNORECASE)
                # Event ids are random and only meaningful inside the deleted workspace.
                text = GUID.sub(lambda match: "event-" + hashlib.sha256(match.group().lower().encode()).hexdigest()[:12], text)
                # The synthetic token has the shape of a real one, which secret scanners rightly flag.
                text = re.sub(r"ghp_\w+", "<synthetic-github-token>", text)
                target = staging_root / path.name
                target.write_text(text, encoding="utf-8")
                written.append(target)

        if not written:
            print("Refused; no matching evidence files found in state directory.", file=sys.stderr)
            return 1

        problems = []
        for target in written:
            text = target.read_text(encoding="utf-8")
            lowered = text.lower()
            problems += [f"{target.name}: GUID" for _ in GUID.findall(text)[:1]] + [f"{target.name}: e-mail" for _ in EMAIL.findall(text)[:1]]
            problems += [f"{target.name}: address {ip}" for ip in sorted(set(ADDRESS.findall(text))) if not ip.startswith(DOCUMENTATION)]
            problems += [f"{target.name}: secret" for secret in secrets if secret and secret.lower() in lowered]
        if problems:
            print("Refused; identifiers survived:\n  " + "\n  ".join(problems), file=sys.stderr)
            return 1
        output.mkdir(parents=True, exist_ok=True)
        for target in written:
            shutil.copyfile(target, output / target.name)
            print(f"{target.stat().st_size:>8}  {target.name}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state-dir", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    options = parser.parse_args()
    return export_evidence(options.state_dir.expanduser(), options.output)


if __name__ == "__main__":
    sys.exit(main())
