"""Check Bower documentation prose for Australian English spelling using only the stdlib."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DOCS_DIR = ROOT / "docs"
DEFAULT_WORDLIST = Path(__file__).resolve().parent / "wordlist.txt"
EXCLUDED_DIR_NAMES = frozenset({"evidence"})

# Unambiguous US -> Australian English prose mappings.
US_TO_AU: dict[str, str] = {
    "behavior": "behaviour",
    "behaviors": "behaviours",
    "color": "colour",
    "colors": "colours",
    "colored": "coloured",
    "coloring": "colouring",
    "favor": "favour",
    "favors": "favours",
    "favored": "favoured",
    "favoring": "favouring",
    "favorite": "favourite",
    "favorites": "favourites",
    "honor": "honour",
    "honors": "honours",
    "honored": "honoured",
    "honoring": "honouring",
    "neighbor": "neighbour",
    "neighbors": "neighbours",
    "neighboring": "neighbouring",
    "authorize": "authorise",
    "authorized": "authorised",
    "authorizes": "authorises",
    "authorizing": "authorising",
    "authorization": "authorisation",
    "unauthorized": "unauthorised",
    "normalize": "normalise",
    "normalized": "normalised",
    "normalizes": "normalises",
    "normalizing": "normalising",
    "normalization": "normalisation",
    "analyze": "analyse",
    "analyzed": "analysed",
    "analyzes": "analyses",
    "analyzing": "analysing",
    "optimize": "optimise",
    "optimized": "optimised",
    "optimizes": "optimises",
    "optimizing": "optimising",
    "optimizer": "optimiser",
    "optimization": "optimisation",
    "centralize": "centralise",
    "centralized": "centralised",
    "centralizes": "centralises",
    "centralizing": "centralising",
    "customize": "customise",
    "customized": "customised",
    "customizes": "customises",
    "customizing": "customising",
    "customization": "customisation",
    "initialize": "initialise",
    "initialized": "initialised",
    "initializes": "initialises",
    "initializing": "initialising",
    "initialization": "initialisation",
    "finalize": "finalise",
    "finalized": "finalised",
    "finalizes": "finalises",
    "finalizing": "finalising",
    "summarize": "summarise",
    "summarized": "summarised",
    "summarizes": "summarises",
    "summarizing": "summarising",
    "recognize": "recognise",
    "recognized": "recognised",
    "recognizes": "recognises",
    "recognizing": "recognising",
    "unrecognized": "unrecognised",
    "minimize": "minimise",
    "minimized": "minimised",
    "minimizes": "minimises",
    "minimizing": "minimising",
    "maximize": "maximise",
    "maximized": "maximised",
    "maximizes": "maximises",
    "maximizing": "maximising",
    "synchronize": "synchronise",
    "synchronized": "synchronised",
    "synchronizes": "synchronises",
    "synchronizing": "synchronising",
    "synchronization": "synchronisation",
    "sanitize": "sanitise",
    "sanitized": "sanitised",
    "sanitizes": "sanitises",
    "sanitizing": "sanitising",
    "sanitization": "sanitisation",
    "prioritize": "prioritise",
    "prioritized": "prioritised",
    "prioritizes": "prioritises",
    "prioritizing": "prioritising",
    "anonymize": "anonymise",
    "anonymized": "anonymised",
    "anonymizes": "anonymises",
    "anonymizing": "anonymising",
    "anonymization": "anonymisation",
    "pseudonymize": "pseudonymise",
    "pseudonymized": "pseudonymised",
    "pseudonymizes": "pseudonymises",
    "pseudonymizing": "pseudonymising",
    "pseudonymization": "pseudonymisation",
    "materialize": "materialise",
    "materialized": "materialised",
    "materializes": "materialises",
    "materializing": "materialising",
    "serialize": "serialise",
    "serialized": "serialised",
    "serializes": "serialises",
    "serializing": "serialising",
    "serialization": "serialisation",
    "deserialize": "deserialise",
    "deserialized": "deserialised",
    "deserializes": "deserialises",
    "deserializing": "deserialising",
    "deserialization": "deserialisation",
    "organization": "organisation",
    "organizations": "organisations",
    "organizational": "organisational",
    "categorize": "categorise",
    "categorized": "categorised",
    "categorizes": "categorises",
    "standardize": "standardise",
    "standardized": "standardised",
    "standardizes": "standardises",
    "tokenization": "tokenisation",
    "utilize": "utilise",
    "utilized": "utilised",
    "utilizes": "utilises",
    "center": "centre",
    "centers": "centres",
    "centered": "centred",
    "canceled": "cancelled",
    "canceling": "cancelling",
    "labeled": "labelled",
    "labeling": "labelling",
    "unlabeled": "unlabelled",
    "modeled": "modelled",
    "modeling": "modelling",
    "signaled": "signalled",
    "signaling": "signalling",
    "enrollment": "enrolment",
    "enrollments": "enrolments",
    "catalog": "catalogue",
    "catalogs": "catalogues",
    "defense": "defence",
    "defenses": "defences",
    "offense": "offence",
    "offenses": "offences",
    "gray": "grey",
    "fulfill": "fulfil",
    "fulfills": "fulfils",
}

WORD_PATTERN = re.compile(r"\b(" + "|".join(sorted(US_TO_AU, key=len, reverse=True)) + r")\b", re.IGNORECASE)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
MARKDOWN_LINK_TARGET_RE = re.compile(r"\]\([^)]*\)")
REF_LINK_DEF_RE = re.compile(r"^(\s*\[[^\]]+\]:)\s*\S.*$")
HEADING_ID_RE = re.compile(r"\{#[^}\s]+\}")
URL_RE = re.compile(r"https?://\S+")
FENCE_OPEN_RE = re.compile(r"^(`{3,}|~{3,})")


def _strip_html_tags(line: str, in_tag: bool) -> tuple[str, bool]:
    out: list[str] = []
    idx = 0
    length = len(line)
    while idx < length:
        if in_tag:
            close = line.find(">", idx)
            if close == -1:
                return "".join(out), True
            in_tag = False
            idx = close + 1
        else:
            open_pos = line.find("<", idx)
            if open_pos == -1:
                out.append(line[idx:])
                break
            # Only treat `<` followed by a tag start character (`/`, `!`, `?`, or ASCII letter) as HTML/JSX.
            if open_pos + 1 < length and (line[open_pos + 1].isalpha() or line[open_pos + 1] in "/!?"):
                out.append(line[idx:open_pos])
                in_tag = True
                idx = open_pos + 1
            else:
                out.append(line[idx : open_pos + 1])
                idx = open_pos + 1
    return "".join(out), in_tag


def load_wordlist(path: Path) -> list[str]:
    if not path.exists():
        return []
    entries: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        entries.append(entry)
    return entries


def _mask_allowed(line: str, allow_patterns: list[re.Pattern[str]]) -> str:
    for pattern in allow_patterns:
        line = pattern.sub(lambda m: " " * len(m.group(0)), line)
    return line


def _compile_allow_patterns(wordlist: list[str]) -> list[re.Pattern[str]]:
    patterns: list[re.Pattern[str]] = []
    for entry in sorted(wordlist, key=len, reverse=True):
        patterns.append(re.compile(r"(?<!\w)" + re.escape(entry) + r"(?!\w)", re.IGNORECASE))
    return patterns


def check_text(text: str, *, allow_patterns: list[re.Pattern[str]]) -> list[tuple[int, str, str]]:
    findings: list[tuple[int, str, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    in_frontmatter = False
    in_tag = False

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if line_no == 1 and stripped == "---":
            in_frontmatter = True
            continue
        if in_frontmatter:
            if stripped == "---":
                in_frontmatter = False
            continue

        fence_match = FENCE_OPEN_RE.match(stripped)
        if fence_match:
            run = fence_match.group(1)
            char = run[0]
            if not in_fence:
                in_fence = True
                fence_char = char
                fence_len = len(run)
                continue
            if char == fence_char and len(run) >= fence_len and stripped[len(run):].strip() == "":
                in_fence = False
                fence_char = ""
                fence_len = 0
                continue
        if in_fence:
            continue

        cleaned = INLINE_CODE_RE.sub("", raw_line)
        cleaned = REF_LINK_DEF_RE.sub(r"\1", cleaned)
        cleaned = MARKDOWN_LINK_TARGET_RE.sub("]()", cleaned)
        cleaned = HEADING_ID_RE.sub("", cleaned)
        cleaned = URL_RE.sub("", cleaned)
        cleaned, in_tag = _strip_html_tags(cleaned, in_tag)
        cleaned = _mask_allowed(cleaned, allow_patterns)

        for match in WORD_PATTERN.finditer(cleaned):
            word = match.group(1)
            suggestion = US_TO_AU[word.lower()]
            findings.append((line_no, word, suggestion))
    return findings


def iter_doc_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if path.suffix not in (".md", ".mdx"):
            continue
        rel_parts = path.relative_to(target).parts
        if any(part in EXCLUDED_DIR_NAMES for part in rel_parts):
            continue
        files.append(path)
    return files


def check_paths(targets: list[Path], wordlist_path: Path = DEFAULT_WORDLIST) -> list[str]:
    allow_patterns = _compile_allow_patterns(load_wordlist(wordlist_path))
    errors: list[str] = []
    checked = 0
    for target in targets:
        for file_path in iter_doc_files(target):
            checked += 1
            text = file_path.read_text(encoding="utf-8")
            try:
                display = file_path.resolve().relative_to(ROOT).as_posix()
            except ValueError:
                display = file_path.as_posix()
            for line_no, word, suggestion in check_text(text, allow_patterns=allow_patterns):
                errors.append(f"{display}:{line_no}: use Australian English '{suggestion}' instead of '{word}'")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path, default=[DEFAULT_DOCS_DIR])
    parser.add_argument("--wordlist", type=Path, default=DEFAULT_WORDLIST)
    args = parser.parse_args(argv)

    errors = check_paths(args.paths, wordlist_path=args.wordlist)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        print(
            f"Found {len(errors)} US English spelling(s). Fix them or justify a proper noun/API quote in {args.wordlist}.",
            file=sys.stderr,
        )
        return 1
    files = sum(len(iter_doc_files(p)) for p in args.paths)
    print(f"Checked Australian English spelling in {files} documentation files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
