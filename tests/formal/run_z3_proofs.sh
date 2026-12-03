#!/usr/bin/env bash
set -euo pipefail

Z3_BIN="${Z3_BIN:-$(command -v z3)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

passed=0
for file in "$SCRIPT_DIR"/*.smt2; do
  name="$(basename "$file")"
  output="$("$Z3_BIN" "$file")"
  if echo "$output" | grep -qE '(^sat$|error)'; then
    echo "FAIL $name:"
    echo "$output"
    exit 1
  fi
  obligations="$(echo "$output" | grep -c '^unsat$' || true)"
  if [[ "$obligations" -eq 0 ]]; then
    echo "FAIL $name: no unsat proof obligations checked"
    exit 1
  fi
  echo "PASS $name ($obligations obligation(s) proved unsat)"
  passed=$((passed + obligations))
done

echo "All $passed Z3 formal proof obligations proved unsat."
