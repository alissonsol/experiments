#!/usr/bin/env bash
# Requirements: DEV-005, DEV-006, APP-002, APP-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42882872-feae-4196-a47f-d3b068b5cb63
# Plain bash test runner (no bats) for build.sh, run.sh, the scripts/
# wrappers, check-tree.sh, the systemd/polkit/desktop packaging and
# libexec/vopnsense-install --dry-run (design 24.1).
#
#   scripts/tests/run-shell-tests.sh [NAME-REGEX]
#
# Every file scripts/tests/*_test.sh defines functions named test_*; each runs
# in its own subshell with `set -euo pipefail`, a fresh temporary directory in
# $TEST_TMP and the helpers of scripts/tests/lib.sh. Output is TAP; skipped
# tests are reported as "# SKIP <reason>", never as passed.
# Hermetic: no root, no network, nothing outside the temporary directories.
set -euo pipefail

TESTS_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export VOP_TEST_PROJECT_ROOT
VOP_TEST_PROJECT_ROOT="$(cd -- "$TESTS_DIR/../.." && pwd -P)"
filter="${1:-}"
export PATH="${HOME}/.local/bin:${PATH}"

total=0
failed=0
skipped=0
base_tmp="$(mktemp -d "${TMPDIR:-/tmp}/vop-shell-tests.XXXXXX")"
trap 'rm -rf -- "$base_tmp"' EXIT

for file in "$TESTS_DIR"/*_test.sh; do
  mapfile -t names < <(bash -c '. "$1"; declare -F' _ "$file" | awk '$3 ~ /^test_/ { print $3 }')
  for name in "${names[@]}"; do
    if [[ -n "$filter" && ! "$(basename -- "$file" .sh)::$name" =~ $filter ]]; then
      continue
    fi
    total=$((total + 1))
    tmp="$base_tmp/$total"
    mkdir -p "$tmp"
    set +e
    out="$(
      cd -- "$tmp" && TEST_TMP="$tmp" bash -c '
        set -euo pipefail
        . "$1/lib.sh"
        . "$2"
        "$3"
      ' _ "$TESTS_DIR" "$file" "$name" 2>&1
    )"
    rc=$?
    set -e
    label="$(basename -- "$file" .sh)::$name"
    if [[ $rc -eq 0 ]]; then
      printf 'ok %d - %s\n' "$total" "$label"
    elif [[ $rc -eq 200 ]]; then
      skipped=$((skipped + 1))
      printf 'ok %d - %s # SKIP %s\n' "$total" "$label" "$(printf '%s\n' "$out" | sed -n 's/^SKIP: //p' | tail -n1)"
    else
      failed=$((failed + 1))
      printf 'not ok %d - %s (exit %d)\n' "$total" "$label" "$rc"
      printf '%s\n' "$out" | sed 's/^/#   /' | tail -n 40
    fi
  done
done
printf '1..%d\n' "$total"
printf '# %d passed, %d failed, %d skipped\n' "$((total - failed - skipped))" "$failed" "$skipped"
[[ $total -gt 0 ]] || { printf '# no tests selected\n'; exit 1; }
[[ $failed -eq 0 ]]
