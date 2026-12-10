#!/usr/bin/env bash
# Builds Kelpie-branded PDF and Word (DOCX) editions for Bower hosting documentation sets
# defined in tools/docs/branded/documents.json.
#
# Usage:
#   bash tools/docs/branded/build.sh [--doc <id-or-name>] [--out-dir <dir>]
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
manifest="$here/documents.json"
out_dir="$repo/dist/docs"
doc_filter=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --doc) doc_filter="$2"; shift 2 ;;
    --out-dir) out_dir="$2"; shift 2 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ "$out_dir" != /* ]]; then
  out_dir="$repo/$out_dir"
fi

command -v pandoc >/dev/null || { echo "pandoc is required." >&2; exit 1; }
command -v weasyprint >/dev/null || { echo "weasyprint is required." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required." >&2; exit 1; }

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1796860800}"
mkdir -p "$out_dir"

meta_value() {
  local file="$1"
  local key="$2"
  sed -n "s/^${key}: *\"\{0,1\}\([^\"]*\)\"\{0,1\} *$/\1/p" "$file" | head -1
}

build_one() {
  local id="$1"
  local name="$2"
  local meta_rel="$3"
  shift 3
  local sources_rel=("$@")

  local meta="$repo/$meta_rel"
  local pdf="$out_dir/${name}.pdf"
  local docx="$out_dir/${name}.docx"
  local sources=()
  local resource_dirs="$here:$repo"
  local src_rel src_abs src_dir

  for src_rel in "${sources_rel[@]}"; do
    src_abs="$repo/$src_rel"
    [[ -f "$src_abs" ]] || { echo "Missing source file for ${id}: ${src_rel}" >&2; exit 1; }
    sources+=("$src_abs")
    src_dir="$(dirname "$src_abs")"
    if [[ ":$resource_dirs:" != *":$src_dir:"* ]]; then
      resource_dirs="$resource_dirs:$src_dir"
    fi
  done

  local html="$here/.build-${name}.html"
  local ref_dir
  ref_dir="$(mktemp -d)"
  trap 'rm -rf "${ref_dir:-}" "${html:-}"' RETURN

  # 1. PDF via Pandoc -> WeasyPrint (Kelpie brand palette)
  pandoc "${sources[@]}" \
    --from markdown+pipe_tables+raw_html+fenced_divs+bracketed_spans \
    --to html5 \
    --standalone \
    --embed-resources \
    --template "$here/template.html" \
    --metadata-file "$meta" \
    --number-sections \
    --columns=10000 \
    --toc \
    --toc-depth 2 \
    --no-highlight \
    --resource-path "$resource_dirs" \
    --output "$html"

  weasyprint --base-url "$here/" "$html" "$pdf"
  rm -f "$html"
  echo "Wrote $pdf"

  # 2. Word (DOCX) via deterministic reference.docx + docx.lua
  local reference="$ref_dir/reference.docx"
  BOWER_REFERENCE_OUT="$reference" \
    BOWER_DOC_TITLE="$(meta_value "$meta" running-title)" \
    BOWER_DOC_VERSION="$(meta_value "$meta" version)" \
    BOWER_DOC_DATE="$(meta_value "$meta" date)" \
    python3 "$here/make_reference_docx.py" >/dev/null

  (
    cd "$here"
    pandoc "${sources[@]}" \
      --from markdown+pipe_tables+fenced_divs+bracketed_spans \
      --to docx \
      --reference-doc "$reference" \
      --metadata-file "$meta" \
      --lua-filter "$here/docx.lua" \
      --number-sections \
      --resource-path "$resource_dirs" \
      --output "$docx"
  )
  rm -rf "$ref_dir"
  echo "Wrote $docx"
}

rows_file="$(mktemp)"
trap 'rm -f "$rows_file"' EXIT

python3 - "$manifest" "$doc_filter" >"$rows_file" <<'PY'
import json, sys

manifest_path, doc_filter = sys.argv[1], sys.argv[2]
with open(manifest_path, encoding="utf-8") as f:
    data = json.load(f)

docs = data.get("documents", [])
if doc_filter:
    docs = [d for d in docs if d["id"] == doc_filter or d["name"] == doc_filter]
    if not docs:
        sys.exit(f"No document matching '{doc_filter}' in {manifest_path}")

for d in docs:
    fields = [d["id"], d["name"], d["metadata"], *d["sources"]]
    print("\t".join(fields))
PY

while IFS=$'\t' read -r id name meta_rel rest; do
  IFS=$'\t' read -r -a sources_rel <<< "$rest"
  build_one "$id" "$name" "$meta_rel" "${sources_rel[@]}"
done <"$rows_file"
