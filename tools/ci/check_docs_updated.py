"""Require a documentation update (or a 'documentation' label waiver) for user-facing PRs."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

WAIVER_LABELS = frozenset({"documentation", "dependencies"})

DOC_PREFIXES = ("docs/", "website/")
DOC_FILES = frozenset({"README.md"})

# User-facing CLI, API, configuration, schema, and console implementation paths.
TRIGGER_PREFIXES = (
    "src/Bower.Cli/",
    "src/Bower.Management.Api/",
    "src/Bower.Collector/",
    "src/Bower.Functions.Collector/",
    "schemas/",
    "ui/Bower.Management.Web/src/",
)

IGNORED_BASENAMES = frozenset({
    "packages.lock.json",
    "package-lock.json",
    "AGENTS.md",
})

IGNORED_SUFFIXES = (
    ".csproj",
    ".test.ts",
    ".test.tsx",
    ".spec.ts",
    ".spec.tsx",
)


def is_doc_path(path: str) -> bool:
    return path.startswith(DOC_PREFIXES) or path in DOC_FILES


def is_trigger_path(path: str) -> bool:
    if not path.startswith(TRIGGER_PREFIXES):
        return False
    name = Path(path).name
    if name in IGNORED_BASENAMES:
        return False
    if any(name.endswith(suffix) for suffix in IGNORED_SUFFIXES):
        return False
    return True


def evaluate(paths: list[str], labels: set[str] | frozenset[str] = frozenset()) -> tuple[bool, str]:
    normalised_labels = {label.strip().lower() for label in labels if label.strip()}
    triggers = sorted(path for path in paths if is_trigger_path(path))
    if not triggers:
        return True, "No user-facing CLI, API, configuration, schema or console files changed."

    docs = sorted(path for path in paths if is_doc_path(path))
    if docs:
        return True, f"Documentation updated ({len(docs)} file(s)) alongside {len(triggers)} user-facing change(s)."

    matched_waivers = sorted(normalised_labels & WAIVER_LABELS)
    if matched_waivers:
        return True, f"Documentation requirement waived by label: {', '.join(matched_waivers)}."

    sample = ", ".join(triggers[:5])
    extra = f" (+{len(triggers) - 5} more)" if len(triggers) > 5 else ""
    return (
        False,
        "User-facing CLI, API, configuration, schema or console files changed without a docs update "
        f"({sample}{extra}). Update docs/ (or README.md), or apply the 'documentation' label with a waiver note.",
    )


def changed_paths(base: str, head: str) -> list[str]:
    result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", f"{base}...{head}"],
        check=True,
        stdout=subprocess.PIPE,
    )
    return [path for path in os.fsdecode(result.stdout).split("\0") if path]


def load_event_labels(event_path: Path | None) -> set[str]:
    if event_path is None or not event_path.exists():
        return set()
    payload = json.loads(event_path.read_text(encoding="utf-8"))
    pr = payload.get("pull_request") or {}
    return {
        str(item.get("name", ""))
        for item in pr.get("labels", [])
        if isinstance(item, dict) and item.get("name")
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--event-path", type=Path, default=None)
    parser.add_argument("--label", action="append", default=[])
    args = parser.parse_args(argv)

    labels = load_event_labels(args.event_path) | set(args.label)
    paths = changed_paths(args.base, args.head)
    ok, message = evaluate(paths, labels)
    stream = sys.stdout if ok else sys.stderr
    print(message, file=stream)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
