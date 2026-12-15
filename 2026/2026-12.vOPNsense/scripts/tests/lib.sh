#!/usr/bin/env bash
# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42d491ca-edec-452e-9aae-dec01c837bfe
# Assertion helpers for scripts/tests/*_test.sh (sourced by
# run-shell-tests.sh). A failing assertion prints a message and exits 1;
# skip exits 200.
# shellcheck shell=bash

PROJECT="${VOP_TEST_PROJECT_ROOT:?run through scripts/tests/run-shell-tests.sh}"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

skip() {
  printf 'SKIP: %s\n' "$*"
  exit 200
}

assert_eq() {
  [[ "$1" == "$2" ]] || fail "${3:-values differ}: expected [$2], got [$1]"
}

# assert_rc EXPECTED CMD...: runs CMD, captures stdout+stderr in $OUT.
OUT=""
assert_rc() {
  local want="$1" rc
  shift
  set +e
  OUT="$("$@" 2>&1)"
  rc=$?
  set -e
  [[ $rc -eq $want ]] || fail "expected exit $want, got $rc from: $* -- output: $OUT"
}

assert_contains() {
  [[ "$1" == *"$2"* ]] || fail "${3:-text} does not contain [$2]: $1"
}

assert_not_contains() {
  [[ "$1" != *"$2"* ]] || fail "${3:-text} unexpectedly contains [$2]"
}

assert_file() { [[ -f "$1" ]] || fail "missing file $1"; }
assert_no_path() { [[ ! -e "$1" && ! -L "$1" ]] || fail "path should not exist: $1"; }

assert_mode() {
  local got
  got="$(stat -c '%a' -- "$1")"
  assert_eq "$got" "$2" "mode of $1"
}

# assert_line FILE LINE: FILE contains exactly LINE.
assert_line() {
  grep -qxF -- "$2" "$1" || fail "$1 has no line [$2]"
}

# fake_cmd PATH [EXIT] : an executable that logs its argv (one line,
# space-separated) to PATH.log and exits EXIT (default 0).
fake_cmd() {
  local path="$1" code="${2:-0}"
  mkdir -p -- "$(dirname -- "$path")"
  cat > "$path" <<FAKE
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$path.log"
exit $code
FAKE
  chmod 0755 "$path"
}

# make_release DIR: a minimal, valid release (fake binaries, the real
# packaging files, BUILD_OK, SHA256SUMS) as build.sh assembles it.
make_release() {
  local dir="$1" b sub f
  mkdir -p "$dir/bin" "$dir/libexec" "$dir/packaging" "$dir/share/doc"
  for b in vopnsensed vopnsensectl vopnsense-privileged; do
    printf '#!/bin/sh\necho %s\n' "$b" > "$dir/bin/$b"
    chmod 0755 "$dir/bin/$b"
  done
  cp "$PROJECT/packaging/libexec/vopnsense-install" "$dir/libexec/"
  cp "$PROJECT/packaging/README.md" "$dir/packaging/"
  for sub in systemd authorization client; do
    mkdir -p "$dir/packaging/$sub"
    for f in "$PROJECT/packaging/$sub"/*; do
      case "$(basename -- "$f")" in BUILD.bazel|README.md) continue ;; *) ;; esac
      cp "$f" "$dir/packaging/$sub/"
    done
  done
  printf 'doc\n' > "$dir/share/doc/README.md"
  : > "$dir/BUILD_OK"
  (cd "$dir" && find . -type f ! -path ./SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort | xargs sha256sum --) > "$dir/SHA256SUMS"
}

# fake_tree DIR: a copy of the project's scripts/packaging/bazel rules and
# docs below DIR, so scripts that locate the project from BASH_SOURCE work on
# a scratch tree.
fake_tree() {
  local dir="$1"
  mkdir -p "$dir"
  cp -R "$PROJECT/scripts" "$PROJECT/packaging" "$dir/"
  mkdir -p "$dir/bazel/rules" "$dir/bazel/dependencies" "$dir/docs"
  cp "$PROJECT/bazel/rules/guest_bundle.sh" "$dir/bazel/rules/"
  cp "$PROJECT/bazel/dependencies/versions.bzl" "$dir/bazel/dependencies/"
  cp "$PROJECT/Cargo.toml" "$PROJECT/build.sh" "$PROJECT/run.sh" "$dir/"
  cp "$PROJECT/.bazelversion" "$dir/" 2>/dev/null || printf '9.0.0\n' > "$dir/.bazelversion"
  cp "$PROJECT/docs/vOPNsense.spec.md" "$PROJECT/docs/vOPNsense.spec.sha256" "$dir/docs/"
}
