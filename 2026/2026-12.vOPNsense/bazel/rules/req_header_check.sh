#!/usr/bin/env bash
# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42113145-4bfd-44b1-9242-bfe916c2b4d0
# Bazel test (//bazel/rules:req_header_check, instantiated per crate by
# vop_rust_crate): every Rust source file must start with a module doc comment
# line `//! Requirements: <spec IDs>` naming the requirements it implements.
set -euo pipefail

if [[ $# -eq 0 ]]; then
  printf '%s\n' 'req_header_check: no source files given' >&2
  exit 2
fi

status=0
checked=0
for f in "$@"; do
  [[ "$f" == *.rs ]] || continue
  checked=$((checked + 1))
  first=''
  IFS= read -r first < "$f" || true
  if [[ ! "$first" =~ ^//!\ Requirements:\ [A-Z]+-[0-9A-Za-z]+ ]]; then
    printf 'missing "//! Requirements: <IDs>" header on line 1: %s\n' "$f" >&2
    status=1
  fi
done
printf 'req_header_check: %d file(s) checked\n' "$checked"
exit "$status"
