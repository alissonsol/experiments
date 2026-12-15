#!/usr/bin/env bash
# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4203fde3-f0fc-400b-8943-3196749058b0
# Checks the release file-mode split (bazel/rules/file_modes.bzl) on the
# fixture tree bazel/tests/testdata/modes:
#   file_modes_test.sh <executable files...> -- <non-executable files...>
set -euo pipefail

exec_files=()
data_files=()
seen_sep=0
for a in "$@"; do
  if [[ "$a" == -- ]]; then seen_sep=1; continue; fi
  if [[ $seen_sep -eq 0 ]]; then exec_files+=("${a##*/testdata/modes/}"); else data_files+=("${a##*/testdata/modes/}"); fi
done

got_exec="$(printf '%s\n' "${exec_files[@]}" | LC_ALL=C sort | tr '\n' ' ')"
got_data="$(printf '%s\n' "${data_files[@]}" | LC_ALL=C sort | tr '\n' ' ')"
want_exec='bin/tool rc.d/vop_guestd run.sh '
want_data='Client.ps1 README.md templates/conf.tmpl '

status=0
if [[ "$got_exec" != "$want_exec" ]]; then
  printf 'executable set: got [%s], want [%s]\n' "$got_exec" "$want_exec" >&2; status=1
fi
if [[ "$got_data" != "$want_data" ]]; then
  printf 'non-executable set: got [%s], want [%s]\n' "$got_data" "$want_data" >&2; status=1
fi
[[ $status -eq 0 ]] && printf 'file mode split ok\n'
exit "$status"
