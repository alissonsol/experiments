#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
case "${1:-}" in
  --skeleton)
    if [[ $# -ne 1 ]]; then printf '%s\n' 'Usage: build.sh --skeleton' >&2; exit 64; fi
    "$ROOT/scripts/dev/check-tree.sh"
    cd -- "$ROOT"
    if command -v bazelisk >/dev/null 2>&1; then
      bazelisk build //:skeleton
    elif command -v bazel >/dev/null 2>&1; then
      bazel build //:skeleton
    else
      printf '%s\n' 'Bazel/Bazelisk is not installed. Structural files passed validation, but Bazel was not run. No prerequisites were installed.' >&2
      exit 69
    fi
    printf '%s\n' 'Structural Bazel target built only; no appliance binary or qualification result was produced.'
    ;;
  -h|--help)
    printf '%s\n' 'Usage: build.sh --skeleton' 'Normal application build: not implemented. --skeleton validates and builds only structural filegroups.'
    ;;
  '')
    printf '%s\n' 'NOT IMPLEMENTED: complete application build (DEV-005). Use --skeleton to validate the repository scaffold.' >&2
    exit 78
    ;;
  *) printf '%s\n' 'Unknown option. Use build.sh --help.' >&2; exit 64 ;;
esac
