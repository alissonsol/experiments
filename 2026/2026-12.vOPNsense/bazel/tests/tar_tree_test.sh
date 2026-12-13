#!/usr/bin/env bash
# Requirements: DEV-005, GUI-001
# tar_tree (bazel/rules/tar_tree.bzl) unpacks a tar into a directory that
# compile-time consumers (Tauri frontendDist) can read.
#   tar_tree_test.sh DIR
set -euo pipefail
dir="${1:?usage: tar_tree_test.sh DIR}"
[[ -d "$dir" ]] || { printf 'not a directory: %s\n' "$dir" >&2; exit 1; }
[[ "$(cat -- "$dir/index.html")" == '<!doctype html>' ]] || { printf 'index.html missing or wrong\n' >&2; exit 1; }
[[ "$(cat -- "$dir/assets/bundle.js")" == 'x' ]] || { printf 'assets/bundle.js missing or wrong\n' >&2; exit 1; }
printf 'tar_tree ok\n'
