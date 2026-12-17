#!/usr/bin/env bash
# Requirements: DEV-001, DEV-005, DEV-006, APP-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42db3a44-e20a-46ea-91fa-a0408d324252
# vOPNsense build entry point (design 3.3, 23, 24.1).
#
#   build.sh [--locked] [--skip-prereq] [--offline] [--skip-tests] [--no-native]
#            [--jobs N] [--bazel] [--skeleton] [--help]
#
# Checks (and, if authorized, installs) the build prerequisites, resolves the
# latest compatible stable dependencies (or, with --locked, uses exactly the
# recorded ones), checks formatting and lints, runs every automated test with
# coverage gates, builds every product (host binaries, FreeBSD guest binaries,
# browser and native GUIs), assembles a verified release with a SHA256SUMS
# manifest and atomically promotes it to dist/current. A failed build never
# replaces dist/current. Building never starts a VM, never touches networking
# and never installs the service.
#
# Exit codes: 0 success, 64 usage, 69 missing prerequisite, 70 build failure,
#             71 test failure, 75 lock mismatch in --locked mode.
set -euo pipefail

readonly EX_OK=0
readonly EX_USAGE=64
readonly EX_UNAVAILABLE=69
readonly EX_BUILD=70
readonly EX_TEST=71
readonly EX_LOCK=75

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly ROOT
readonly KEEP_RELEASES=3
readonly COVERAGE_MIN_LINES=90
# Files excluded from the Rust line-coverage gate: OS adapters (src/sys/),
# binary entry points, third-party and standard-library sources, and the
# Tauri application shell (exercised only with a display).
readonly COVERAGE_IGNORE_REGEX='(/sys/|/main\.rs$|/bin/|/\.cargo/registry/|/rustc/|ui/native/src/app\.rs)'
# Bootstrap pointer of the installed service (retention never deletes the
# release it names). Overridable for the shell tests only.
INSTALL_TOML="${VOP_INSTALL_TOML:-/etc/vopnsense/install.toml}"
readonly INSTALL_TOML
readonly FREEBSD_TARGET="x86_64-unknown-freebsd"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense"
readonly CACHE_DIR
# FreeBSD guest build helpers (sysroot stamp of the Cargo target directory,
# ABI note check).
# shellcheck source=SCRIPTDIR/bazel/toolchains/freebsd-guest-lib.sh
. "$ROOT/bazel/toolchains/freebsd-guest-lib.sh"

# User-scope toolchains installed by the prerequisite script.
export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

usage() {
  cat <<'EOF'
Usage: build.sh [--locked] [--skip-prereq] [--offline] [--skip-tests]
                [--no-native] [--jobs N] [--bazel] [--skeleton] [--help]

Builds and tests every vOPNsense component and, on success, promotes the
release to dist/current (dist/releases/<UTC>-<gitsha>/, also reachable as
dist/vopnsense-<version>).

  (default)      Resolve mode: update dependencies to the latest compatible
                 stable versions and record them (Cargo.lock, pnpm-lock.yaml,
                 rust-toolchain.toml, .bazelversion, bazel/dependencies/*,
                 MODULE.bazel.lock when Bazel is installed).
  --locked       Reproducible mode: build exactly the recorded versions. Fails
                 with exit 75 if any lock file would change.
  --skip-prereq  Do not install missing prerequisites (only check them).
  --offline      Do not download anything; every dependency must be cached.
  --skip-tests   Skip the test and coverage steps (cargo test, coverage, UI
                 tests, Pester, shell tests). Reported as SKIPPED and recorded
                 in BUILD_INFO; lints and the release build still run.
  --no-native    Do not build the native GUI (Tauri); reported as SKIPPED.
  --jobs N       Parallel build jobs (default: $CARGO_BUILD_JOBS, else nproc).
  --bazel        Use the Bazel pipeline (bazel build //:release,
                 bazel test //:all_tests) instead of the Cargo/pnpm pipeline.
  --skeleton     Validate the repository structure and build //:skeleton only.
  -h, --help     Show this help.

Default steps: prerequisites -> tree check -> resolve (or --locked) -> cargo fmt
-> clippy -D warnings -> cargo test -> coverage (>= 90% lines) -> UI (install,
typecheck, test, coverage, build) -> release build (host) -> FreeBSD sysroot +
guest build -> native GUI -> Pester -> shellcheck -> shell tests -> release
assembly (SHA256SUMS) -> promotion (last 3 releases kept). Every step is shown
in a final table as PASS, FAIL or SKIPPED (reason); SKIPPED is never PASS.

Environment:
  CARGO_TARGET_DIR      Cargo output directory (default: <project>/target).
  CARGO_BUILD_JOBS      Default for --jobs when it is not given.
  VOP_FREEBSD_SYSROOT   An extracted FreeBSD base.txz sysroot to use as is.
  VOP_FREEBSD_BASE_TXZ  A local FreeBSD base.txz; used only if its SHA-256
                        matches bazel/dependencies/versions.bzl.

Exit codes: 0 success, 64 usage, 69 missing prerequisite, 70 build failure,
            71 test failure, 75 lock mismatch (--locked).
Building never starts a VM, changes network settings or installs the service.
EOF
}

say() { printf '[build] %s\n' "$*" >&2; }
die() {
  local code="$1"
  shift
  say "ERROR: $*"
  exit "$code"
}

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
LOCKED=0
SKIP_PREREQ=0
OFFLINE=0
SKELETON=0
SKIP_TESTS=0
NO_NATIVE=0
USE_BAZEL=0
JOBS=""

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --locked) LOCKED=1 ;;
      --skip-prereq) SKIP_PREREQ=1 ;;
      --offline) OFFLINE=1 ;;
      --skeleton) SKELETON=1 ;;
      --skip-tests) SKIP_TESTS=1 ;;
      --no-native) NO_NATIVE=1 ;;
      --bazel) USE_BAZEL=1 ;;
      --jobs|-j)
        [[ $# -ge 2 ]] || { printf '%s needs a value. Use build.sh --help.\n' "$1" >&2; exit "$EX_USAGE"; }
        JOBS="$2"
        shift ;;
      --jobs=*) JOBS="${1#--jobs=}" ;;
      -h|--help) usage; exit "$EX_OK" ;;
      *) printf 'Unknown option: %s. Use build.sh --help.\n' "$1" >&2; exit "$EX_USAGE" ;;
    esac
    shift
  done
  if [[ -n "$JOBS" && ! "$JOBS" =~ ^[1-9][0-9]{0,3}$ ]]; then
    printf 'Invalid --jobs value: %s (expected a positive integer).\n' "$JOBS" >&2
    exit "$EX_USAGE"
  fi
  if [[ $SKELETON -eq 1 ]] && [[ $LOCKED -eq 1 || $SKIP_PREREQ -eq 1 || $OFFLINE -eq 1 || $SKIP_TESTS -eq 1 \
      || $NO_NATIVE -eq 1 || $USE_BAZEL -eq 1 || -n "$JOBS" ]]; then
    printf '%s\n' 'Usage: build.sh --skeleton (no other options)' >&2
    exit "$EX_USAGE"
  fi
  if [[ -z "$JOBS" ]]; then
    if [[ "${CARGO_BUILD_JOBS:-}" =~ ^[1-9][0-9]*$ ]]; then
      JOBS="$CARGO_BUILD_JOBS"
    else
      JOBS="$(nproc 2>/dev/null || echo 4)"
    fi
  fi
  export CARGO_BUILD_JOBS="$JOBS"
}

# ---------------------------------------------------------------------------
# --skeleton (unchanged structural behavior)
# ---------------------------------------------------------------------------
skeleton() {
  "$ROOT/scripts/dev/check-tree.sh"
  cd -- "$ROOT"
  if command -v bazelisk >/dev/null 2>&1; then
    bazelisk build //:skeleton
  elif command -v bazel >/dev/null 2>&1; then
    bazel build //:skeleton
  else
    printf '%s\n' 'Bazel/Bazelisk is not installed. Structural files passed validation, but Bazel was not run. No prerequisites were installed.' >&2
    exit "$EX_UNAVAILABLE"
  fi
  printf '%s\n' 'Structural Bazel target built only; no appliance binary or qualification result was produced.'
}

# ---------------------------------------------------------------------------
# Step result bookkeeping (printed at the end; SKIPPED is never PASS).
# ---------------------------------------------------------------------------
STEP_NAMES=()
STEP_RESULTS=()
TEST_FAILED=0
BUILD_FAILED=0
LOCK_FAILED=0

record() {
  STEP_NAMES+=("$1")
  STEP_RESULTS+=("$2")
  say "$1: $2"
}

summary() {
  local i width=10 name
  for name in "${STEP_NAMES[@]}"; do
    [[ ${#name} -gt $width ]] && width=${#name}
  done
  printf '\n%-*s  %s\n' "$width" 'STEP' 'RESULT' >&2
  printf '%-*s  %s\n' "$width" "$(printf '%*s' "$width" '' | tr ' ' '-')" '------' >&2
  for i in "${!STEP_NAMES[@]}"; do
    printf '%-*s  %s\n' "$width" "${STEP_NAMES[$i]}" "${STEP_RESULTS[$i]}" >&2
  done
}

# fail_build|fail_test STEP DETAIL: record a failure and remember its class.
fail_build() { record "$1" "FAIL${2:+ ($2)}"; BUILD_FAILED=1; }
fail_test() { record "$1" "FAIL${2:+ ($2)}"; TEST_FAILED=1; }

# Exit status for the recorded failures: lock > build > test.
final_status() {
  if [[ $LOCK_FAILED -eq 1 ]]; then
    printf '%s\n' "$EX_LOCK"
  elif [[ $BUILD_FAILED -eq 1 ]]; then
    printf '%s\n' "$EX_BUILD"
  elif [[ $TEST_FAILED -eq 1 ]]; then
    printf '%s\n' "$EX_TEST"
  else
    printf '%s\n' "$EX_OK"
  fi
}

# Only the messages Bazel (--lockfile_mode=error), crate_universe (repin
# needed), Cargo (--locked) and pnpm (--frozen-lockfile) print for an
# out-of-date lock file; a compile error that merely mentions a "lockfile"
# stays a build/test failure (70/71).
is_lock_error() {
  # shellcheck disable=SC2016  # backticks are literal text in Bazel's message
  grep -qE 'MODULE\.bazel\.lock is no longer up-to-date|--lockfile_mode=error|The current `lockfile` is out of date|CARGO_BAZEL_REPIN=true|lock file .* needs to be updated but --locked was passed|cannot update the lock file .* because --locked was passed|ERR_PNPM_OUTDATED_LOCKFILE|ERR_PNPM_LOCKFILE_CONFIG_MISMATCH' "$1"
}

# run_logged LOGFILE CMD...: tee output to the terminal and LOGFILE.
run_logged() {
  local log="$1" rc
  shift
  set +e
  "$@" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  set -e
  return "$rc"
}

# note_lock LOG: in --locked mode a lock-file complaint is a lock failure.
note_lock() {
  if [[ $LOCKED -eq 1 ]] && is_lock_error "$1"; then
    LOCK_FAILED=1
  fi
}

STAGE_DIR=""
LOCK_DIR="$ROOT/dist/.build.lock.d"
LOCK_HELD=0
# shellcheck disable=SC2329  # invoked through the EXIT trap
cleanup() {
  if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
    rm -rf -- "$STAGE_DIR"
  fi
  if [[ $LOCK_HELD -eq 1 ]]; then
    rm -rf -- "$LOCK_DIR"
  fi
}

# Serialize concurrent build.sh runs on the same tree. A lock directory (not
# flock on an inherited fd: the Bazel server daemon would keep that open).
acquire_lock() {
  local pid waited=0
  mkdir -p "$ROOT/dist"
  while ! mkdir -- "$LOCK_DIR" 2>/dev/null; do
    pid="$(cat -- "$LOCK_DIR/pid" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
      say "removing stale build lock of process $pid"
      rm -rf -- "$LOCK_DIR"
      continue
    fi
    if [[ $waited -eq 0 ]]; then
      say "another build.sh (pid ${pid:-?}) is running in $ROOT; waiting for it to finish"
    fi
    waited=1
    sleep 5
  done
  printf '%s\n' "$$" > "$LOCK_DIR/pid"
  LOCK_HELD=1
}

# ---------------------------------------------------------------------------
# Recorded versions (bazel/dependencies/versions.bzl is the single record).
# ---------------------------------------------------------------------------
bzl_value() {
  sed -n "s/^$1 = \"\(.*\)\"$/\1/p" "$ROOT/bazel/dependencies/versions.bzl" | sed -n 1p
}

vop_version() {
  sed -n '/^\[workspace.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' "$ROOT/Cargo.toml" | sed -n 1p
}

# ---------------------------------------------------------------------------
# 1. Prerequisites
# ---------------------------------------------------------------------------
PREREQ="$ROOT/scripts/bootstrap/install-build-prerequisites.sh"
step_prereq() {
  if "$PREREQ" --check; then
    record "prerequisites" "PASS"
    return 0
  fi
  if [[ $SKIP_PREREQ -eq 1 || $OFFLINE -eq 1 ]]; then
    record "prerequisites" "FAIL (missing; --skip-prereq/--offline set)"
    summary
    exit "$EX_UNAVAILABLE"
  fi
  say "installing missing prerequisites"
  if ! "$PREREQ" --install; then
    record "prerequisites" "FAIL (installation incomplete or not authorized; see the [prereq] and apt output above for the command to run by hand)"
    summary
    exit "$EX_UNAVAILABLE"
  fi
  record "prerequisites" "PASS (installed)"
}

# ---------------------------------------------------------------------------
# 2. Tree check (design 23.1)
# ---------------------------------------------------------------------------
step_tree() {
  if run_logged "$LOG_DIR/check-tree.log" "$ROOT/scripts/dev/check-tree.sh"; then
    record "tree check" "PASS"
  else
    fail_build "tree check" "see ${LOG_DIR#"$ROOT"/}/check-tree.log"
  fi
}

# ---------------------------------------------------------------------------
# 3. Resolution (default) / lock snapshot (--locked)
# ---------------------------------------------------------------------------
LOCK_FILES=(Cargo.lock MODULE.bazel.lock pnpm-lock.yaml rust-toolchain.toml .bazelversion
  bazel/dependencies/toolchains.MODULE.bazel bazel/dependencies/versions.bzl)
lock_snapshot() {
  local f
  for f in "${LOCK_FILES[@]}"; do
    if [[ -f "$ROOT/$f" ]]; then
      printf '%s %s\n' "$(sha256sum -- "$ROOT/$f" | cut -d' ' -f1)" "$f"
    else
      printf 'absent %s\n' "$f"
    fi
  done
}

fetch() { curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "$@"; }

resolve_rust() {
  local manifest version tool file sums="" sum
  manifest="$(fetch https://static.rust-lang.org/dist/channel-rust-stable.toml)" \
    || { say "could not reach static.rust-lang.org; keeping Rust $(bzl_value RUST_VERSION)"; return 0; }
  version="$(awk '/^\[pkg\.rust\]$/{f=1;next} f&&/^version = /&&!v{v=$3} END{print v}' <<<"$manifest" | tr -d '"')"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { say "unexpected Rust version '$version'; keeping current"; return 0; }
  for tool in rustc-VER-x86_64-unknown-linux-gnu cargo-VER-x86_64-unknown-linux-gnu \
      clippy-VER-x86_64-unknown-linux-gnu rustfmt-VER-x86_64-unknown-linux-gnu \
      llvm-tools-VER-x86_64-unknown-linux-gnu rust-std-VER-x86_64-unknown-linux-gnu \
      rust-std-VER-x86_64-unknown-freebsd rust-src-VER; do
    file="${tool//VER/$version}.tar.xz"
    sum="$(fetch "https://static.rust-lang.org/dist/${file}.sha256" | cut -d' ' -f1)" \
      || { say "missing checksum for $file; keeping current Rust"; return 0; }
    sums+="        \"${file}\": \"${sum}\",
"
  done
  RESOLVED_RUST="$version"
  RESOLVED_RUST_SHAS="$sums"
}

resolve_bazel() {
  local current major latest="" releases
  current="$(tr -d '[:space:]' < "$ROOT/.bazelversion")"
  major="${current%%.*}"
  # Latest stable release of the recorded LTS major (a new major is reported,
  # not adopted: rule sets must be re-qualified for it).
  releases="$(fetch "https://api.github.com/repos/bazelbuild/bazel/releases?per_page=60")" || releases=""
  latest="$(grep -o '"tag_name": *"[0-9]*\.[0-9]*\.[0-9]*"' <<<"$releases" | grep -o '[0-9]*\.[0-9]*\.[0-9]*' \
    | sort -V | awk -F. -v m="$major" '$1 == m { v = $0 } END { print v }')" || latest=""
  if [[ -n "$latest" ]]; then
    RESOLVED_BAZEL="$latest"
  else
    RESOLVED_BAZEL="$current"
    say "could not query Bazel releases; keeping Bazel $current"
  fi
}

resolve_freebsd() {
  local release url sha manifest_sha
  release="$(bzl_value FREEBSD_RELEASE)"
  url="https://download.freebsd.org/releases/amd64/${release}/base.txz"
  sha="$(bzl_value FREEBSD_BASE_TXZ_SHA256)"
  # The guest release and its base.txz checksum are pinned (FG-08 ABI). A
  # released base.txz never changes, so a MANIFEST that disagrees with the pin
  # means tampering or corruption: fail, never adopt the served value. A new
  # checksum is recorded only by deliberately editing FREEBSD_RELEASE and
  # FREEBSD_BASE_TXZ_SHA256 together in bazel/dependencies/versions.bzl.
  manifest_sha="$(fetch "https://download.freebsd.org/releases/amd64/${release}/MANIFEST" \
    | awk '$1 == "base.txz" { print $2 }')" || manifest_sha=""
  if [[ -n "$manifest_sha" && "$manifest_sha" != "$sha" ]]; then
    record "resolve" "FAIL (FreeBSD ${release} MANIFEST base.txz sha256 ${manifest_sha} != pinned ${sha})"
    summary
    die "$EX_UNAVAILABLE" "FreeBSD ${release} base.txz checksum served by download.freebsd.org differs from the pinned value; refusing to continue (possible tampering or corruption)"
  fi
  RESOLVED_FREEBSD_RELEASE="$release"
  RESOLVED_FREEBSD_URL="$url"
  RESOLVED_FREEBSD_SHA="$sha"
}

write_records() {
  local major
  major="${RESOLVED_FREEBSD_RELEASE%%.*}"
  printf '%s\n' "$RESOLVED_BAZEL" > "$ROOT/.bazelversion"

  cat > "$ROOT/rust-toolchain.toml" <<EOF
# Requirements: DEV-005
# Exact Rust toolchain for Cargo-based developer commands (written by build.sh
# in resolve mode; Bazel uses the same version via
# bazel/dependencies/toolchains.MODULE.bazel).
[toolchain]
channel = "${RESOLVED_RUST}"
profile = "minimal"
components = ["clippy", "rustfmt", "llvm-tools-preview"]
targets = ["x86_64-unknown-linux-gnu", "x86_64-unknown-freebsd"]
EOF

  cat > "$ROOT/bazel/dependencies/versions.bzl" <<EOF
# Requirements: DEV-005
# GENERATED by build.sh (resolve mode). Exact versions this tree builds with.
# --locked builds use this file unchanged.

VOP_VERSION = "$(vop_version)"

BAZEL_VERSION = "${RESOLVED_BAZEL}"

RUST_VERSION = "${RESOLVED_RUST}"

RUST_EDITION = "2024"

FREEBSD_RELEASE = "${RESOLVED_FREEBSD_RELEASE}"

FREEBSD_MAJOR = "${major}"

FREEBSD_BASE_TXZ_URL = "${RESOLVED_FREEBSD_URL}"

FREEBSD_BASE_TXZ_SHA256 = "${RESOLVED_FREEBSD_SHA}"
EOF

  cat > "$ROOT/bazel/dependencies/toolchains.MODULE.bazel" <<EOF
# Requirements: DEV-005
# GENERATED by build.sh (resolve mode); reproducible builds (--locked) use it as is.
# Records the exact Rust toolchain and FreeBSD guest sysroot used by Bazel.

rust = use_extension("@rules_rust//rust:extensions.bzl", "rust")
rust.toolchain(
    edition = "2024",
    extra_target_triples = ["x86_64-unknown-freebsd"],
    sha256s = {
${RESOLVED_RUST_SHAS}    },
    versions = ["${RESOLVED_RUST}"],
)
use_repo(rust, "rust_toolchains")

register_toolchains("@rust_toolchains//:all")

# FreeBSD guest sysroot: official base.txz of the guest's FreeBSD release
# (OPNsense 26.7 runs on FreeBSD ${major}).
freebsd_sysroot = use_repo_rule("//bazel/toolchains:freebsd_sysroot.bzl", "freebsd_sysroot")

freebsd_sysroot(
    name = "freebsd_sysroot",
    release = "${RESOLVED_FREEBSD_RELEASE}",
    sha256 = "${RESOLVED_FREEBSD_SHA}",
    urls = ["${RESOLVED_FREEBSD_URL}"],
)

host_clang = use_repo_rule("//bazel/toolchains:host_clang.bzl", "host_clang")

host_clang(name = "host_clang")

register_toolchains("//bazel/toolchains:freebsd_x86_64_cc_toolchain")
EOF
}

step_resolve() {
  if [[ $LOCKED -eq 1 || $OFFLINE -eq 1 ]]; then
    record "resolve" "SKIPPED (--${MODE}: recorded versions used)"
    return 0
  fi
  say "resolving latest compatible stable dependencies"
  RESOLVED_RUST="$(bzl_value RUST_VERSION)"
  RESOLVED_RUST_SHAS="$(sed -n '/sha256s = {/,/},/{/sha256s = {/d;/},/d;p}' "$ROOT/bazel/dependencies/toolchains.MODULE.bazel")
"
  resolve_rust
  resolve_bazel
  resolve_freebsd
  write_records

  if [[ "$(bzl_value RUST_VERSION)" != "$(rustup show active-toolchain 2>/dev/null | cut -d- -f1)" ]]; then
    "$PREREQ" --install >/dev/null || die "$EX_UNAVAILABLE" "could not install Rust $(bzl_value RUST_VERSION)"
  fi
  cargo update --manifest-path "$ROOT/Cargo.toml" || die "$EX_BUILD" "cargo update failed"
  if [[ -f "$ROOT/package.json" ]]; then
    pnpm -C "$ROOT" update --latest || die "$EX_BUILD" "pnpm update failed"
    # Record the pnpm that wrote pnpm-lock.yaml; --locked builds and the
    # prerequisite installer use exactly this version.
    pnpm -C "$ROOT" pkg set "packageManager=pnpm@$(pnpm --version)" \
      || die "$EX_BUILD" "could not record the pnpm version in package.json"
  fi
  local repin="Bazel lock re-pinned"
  if command -v bazel >/dev/null 2>&1; then
    # Re-pin crate_universe and tidy MODULE.bazel/MODULE.bazel.lock.
    CARGO_BAZEL_REPIN=1 bazel mod tidy --repo_env=CARGO_BAZEL_REPIN=1 \
      || die "$EX_BUILD" "bazel mod tidy (crate re-pin) failed"
  else
    repin="Bazel not installed: MODULE.bazel.lock not re-pinned"
  fi
  record "resolve" "PASS (Rust ${RESOLVED_RUST}, Bazel ${RESOLVED_BAZEL}, FreeBSD ${RESOLVED_FREEBSD_RELEASE}; ${repin})"
}

# ---------------------------------------------------------------------------
# FreeBSD sysroot (official base.txz, sha256 verified) in the user cache.
# Bazel re-verifies it; Cargo cross builds use the extracted copy through
# VOP_FREEBSD_SYSROOT (.cargo/config.toml and
# bazel/toolchains/x86_64-unknown-freebsd-cc.sh). Sources, in order:
#   1. VOP_FREEBSD_SYSROOT already set by the caller to an extracted sysroot
#      (usr/lib/crt1.o present): used as is (reported as caller-provided);
#   2. the cached, verified extraction under $CACHE_DIR;
#   3. a local base.txz: VOP_FREEBSD_BASE_TXZ, else the developer cache
#      ~/.cache/vopnsense-dev/base.txz; used only if its SHA-256 matches the
#      pinned value;
#   4. download from download.freebsd.org (not with --offline).
# ---------------------------------------------------------------------------
BAZEL_REPO_FLAGS=()
SYSROOT_OK=0
DEV_CACHE_BASE_TXZ="${HOME}/.cache/vopnsense-dev/base.txz"

# local_base_txz SHA: prints the first local base.txz candidate whose SHA-256
# is SHA, or fails.
local_base_txz() {
  local want="$1" c
  for c in "${VOP_FREEBSD_BASE_TXZ:-}" "$DEV_CACHE_BASE_TXZ"; do
    [[ -n "$c" && -f "$c" ]] || continue
    if [[ "$(sha256sum -- "$c" | cut -d' ' -f1)" == "$want" ]]; then
      printf '%s\n' "$c"
      return 0
    fi
    say "ignoring $c: SHA-256 differs from the pinned FreeBSD base.txz"
  done
  return 1
}

step_sysroot() {
  local release url sha dir txz seed
  release="$(bzl_value FREEBSD_RELEASE)"
  url="$(bzl_value FREEBSD_BASE_TXZ_URL)"
  sha="$(bzl_value FREEBSD_BASE_TXZ_SHA256)"
  if [[ -n "${VOP_FREEBSD_SYSROOT:-}" && -f "${VOP_FREEBSD_SYSROOT}/usr/lib/crt1.o" ]]; then
    export VOP_FREEBSD_SYSROOT
    seed="$(local_base_txz "$sha" || true)"
    [[ -n "$seed" ]] && BAZEL_REPO_FLAGS=("--repo_env=VOP_FREEBSD_BASE_TXZ=$seed")
    SYSROOT_OK=1
    record "freebsd sysroot" "PASS (${release}; caller-provided VOP_FREEBSD_SYSROOT, not re-extracted)"
    return 0
  fi
  dir="$CACHE_DIR/freebsd-${release}-amd64"
  txz="$dir/base.txz"
  mkdir -p "$dir"
  if [[ ! -f "$txz" ]] || [[ "$(sha256sum -- "$txz" | cut -d' ' -f1)" != "$sha" ]]; then
    rm -f -- "$txz.part"
    if seed="$(local_base_txz "$sha")"; then
      say "using local FreeBSD ${release} base.txz from $seed"
      cp -- "$seed" "$txz.part"
    elif [[ $OFFLINE -eq 1 ]]; then
      fail_build "freebsd sysroot" "base.txz not cached; --offline"
      return 0
    else
      say "downloading FreeBSD ${release} base.txz"
      if ! fetch -o "$txz.part" "$url"; then
        rm -f -- "$txz.part"
        fail_build "freebsd sysroot" "download failed"
        return 0
      fi
    fi
    if [[ "$(sha256sum -- "$txz.part" | cut -d' ' -f1)" != "$sha" ]]; then
      rm -f -- "$txz.part"
      fail_build "freebsd sysroot" "sha256 mismatch"
      return 0
    fi
    mv -f -- "$txz.part" "$txz"
    rm -rf -- "$dir/sysroot"
  fi
  if [[ ! -f "$dir/sysroot/.sha256" ]] || [[ "$(cat -- "$dir/sysroot/.sha256")" != "$sha" ]]; then
    rm -rf -- "$dir/sysroot" "$dir/sysroot.part"
    mkdir -p "$dir/sysroot.part"
    if ! tar -xJf "$txz" -C "$dir/sysroot.part" --no-same-owner ./lib ./usr/lib ./usr/include; then
      rm -rf -- "$dir/sysroot.part"
      fail_build "freebsd sysroot" "extract failed"
      return 0
    fi
    printf '%s' "$sha" > "$dir/sysroot.part/.sha256"
    mv -T -- "$dir/sysroot.part" "$dir/sysroot"
  fi
  export VOP_FREEBSD_SYSROOT="$dir/sysroot"
  BAZEL_REPO_FLAGS=("--repo_env=VOP_FREEBSD_BASE_TXZ=$txz")
  SYSROOT_OK=1
  record "freebsd sysroot" "PASS (${release}, sha256 verified)"
}

# ---------------------------------------------------------------------------
# Cargo / pnpm pipeline (default)
# ---------------------------------------------------------------------------
CARGO_ARGS=(--locked)
CARGO_EXCLUDES=()
cargo_target_dir() {
  local t="${CARGO_TARGET_DIR:-$ROOT/target}"
  [[ "$t" == /* ]] || t="$ROOT/$t"
  printf '%s\n' "$t"
}

setup_cargo() {
  CARGO_ARGS=(--locked)
  [[ $OFFLINE -eq 1 ]] && CARGO_ARGS+=(--offline)
  CARGO_EXCLUDES=()
  if [[ $NO_NATIVE -eq 1 ]]; then
    CARGO_EXCLUDES=(--exclude vopnsense-native)
  fi
}

step_fmt() {
  local log="$LOG_DIR/cargo-fmt.log"
  if run_logged "$log" cargo fmt --manifest-path "$ROOT/Cargo.toml" --all --check; then
    record "cargo fmt --check" "PASS"
  else
    fail_test "cargo fmt --check" "run cargo fmt --all"
  fi
}

step_cargo_clippy() {
  local log="$LOG_DIR/cargo-clippy.log" name="cargo clippy (-D warnings)"
  if run_logged "$log" cargo clippy --manifest-path "$ROOT/Cargo.toml" "${CARGO_ARGS[@]}" --workspace \
      "${CARGO_EXCLUDES[@]}" --all-targets -- -D warnings; then
    record "$name" "PASS"
  else
    note_lock "$log"
    fail_test "$name"
  fi
}

step_cargo_test() {
  local name="cargo test --workspace"
  if [[ $SKIP_TESTS -eq 1 ]]; then
    record "$name" "SKIPPED (--skip-tests)"
    return 0
  fi
  local log="$LOG_DIR/cargo-test.log"
  if run_logged "$log" cargo test --manifest-path "$ROOT/Cargo.toml" "${CARGO_ARGS[@]}" --workspace \
      "${CARGO_EXCLUDES[@]}"; then
    # NET-004: the rogue_dhcp_netns tests print this marker (and pass) where
    # unprivileged user namespaces are unavailable; show how many skipped.
    local skips
    skips="$({ grep -oE 'SKIPPED \(NET-004 namespace test\) [A-Za-z0-9_]+' "$log" || true; } \
      | LC_ALL=C sort -u | awk 'END { print NR }')"
    if [[ $skips -gt 0 ]]; then
      record "$name" "PASS (NET-004 netns tests skipped: $skips)"
    else
      record "$name" "PASS"
    fi
  else
    note_lock "$log"
    fail_test "$name"
  fi
}

step_rust_coverage() {
  local name="rust coverage (>= ${COVERAGE_MIN_LINES}% lines)"
  if [[ $SKIP_TESTS -eq 1 ]]; then
    record "$name" "SKIPPED (--skip-tests)"
    return 0
  fi
  local log="$LOG_DIR/cargo-llvm-cov.log"
  if run_logged "$log" cargo llvm-cov --manifest-path "$ROOT/Cargo.toml" "${CARGO_ARGS[@]}" --workspace \
      "${CARGO_EXCLUDES[@]}" --summary-only --no-default-ignore-filename-regex \
      --ignore-filename-regex "$COVERAGE_IGNORE_REGEX" --fail-under-lines "$COVERAGE_MIN_LINES"; then
    local total
    total="$(awk '$1 == "TOTAL" { print $10 }' "$log" | tail -n1)"
    record "$name" "PASS${total:+ (${total})}"
  else
    note_lock "$log"
    local total
    total="$(awk '$1 == "TOTAL" { print $10 }' "$log" | tail -n1)"
    fail_test "$name" "${total:+lines ${total}}"
  fi
}

# The coverage summary vitest writes (reportsDirectory of
# ui/web/vitest.config.ts); build.sh asks for the json-summary reporter.
readonly VITEST_SUMMARY_DIRS=(ui coverage)
VITEST_COVERAGE_ARGS=(--coverage.reporter=json-summary --coverage.reporter=text-summary)

# clear_vitest_summaries: remove stale summaries so only this run counts.
clear_vitest_summaries() {
  local d
  for d in "${VITEST_SUMMARY_DIRS[@]}"; do
    [[ -d "$ROOT/$d" ]] || continue
    find "$ROOT/$d" -name coverage-summary.json -not -path '*/node_modules/*' -type f -delete 2>/dev/null || true
  done
}

# check_vitest_summaries: every coverage-summary.json under ui/ (or coverage/)
# meets the line threshold. No summary is a failure: the gate must not
# silently depend on the vitest config alone.
check_vitest_summaries() {
  local f pct ok=0 low="" d dirs=()
  for d in "${VITEST_SUMMARY_DIRS[@]}"; do
    [[ -d "$ROOT/$d" ]] && dirs+=("$ROOT/$d")
  done
  if [[ ${#dirs[@]} -gt 0 ]]; then
    while IFS= read -r -d '' f; do
      pct="$(grep -oE '"total":[[:space:]]*\{[[:space:]]*"lines":[[:space:]]*\{[^}]*"pct":[[:space:]]*[0-9.]+' "$f" \
        | grep -oE '[0-9.]+$' | sed -n 1p)"
      if [[ -z "$pct" ]]; then
        low+="${f#"$ROOT"/}=unreadable "
        continue
      fi
      ok=1
      if ! awk -v p="$pct" -v m="$COVERAGE_MIN_LINES" 'BEGIN { exit !(p >= m) }'; then
        low+="${f#"$ROOT"/}=${pct}% "
      fi
    done < <(find "${dirs[@]}" -name coverage-summary.json -not -path '*/node_modules/*' -print0 2>/dev/null)
  fi
  if [[ -n "$low" ]]; then
    printf 'below %s%%: %s\n' "$COVERAGE_MIN_LINES" "$low"
    return 1
  fi
  if [[ $ok -eq 0 ]]; then
    printf 'no coverage-summary.json produced (json-summary reporter missing)\n'
    return 1
  fi
  printf 'lines %s%%\n' "$pct"
  return 0
}

# has_root_script NAME: the root package.json defines the script NAME.
has_root_script() { grep -q "\"$1\"[[:space:]]*:" "$ROOT/package.json"; }

# Native GUI frontend package (own vitest config and coverage report).
readonly NATIVE_UI_DIR="ui/native/src-ui"
UI_BUILT=0
step_ui() {
  if [[ ! -f "$ROOT/package.json" ]]; then
    record "ui install (pnpm --frozen-lockfile)" "SKIPPED (no package.json)"
    record "ui typecheck" "SKIPPED (no package.json)"
    record "ui test + coverage (>= ${COVERAGE_MIN_LINES}% lines)" "SKIPPED (no package.json)"
    record "ui build" "SKIPPED (no package.json)"
    return 0
  fi
  local install=(install --frozen-lockfile)
  [[ $OFFLINE -eq 1 ]] && install+=(--offline)
  local log="$LOG_DIR/pnpm-install.log"
  if ! run_logged "$log" pnpm -C "$ROOT" "${install[@]}"; then
    note_lock "$log"
    fail_build "ui install (pnpm --frozen-lockfile)"
    record "ui typecheck" "SKIPPED (install failed)"
    record "ui test + coverage (>= ${COVERAGE_MIN_LINES}% lines)" "SKIPPED (install failed)"
    record "ui build" "SKIPPED (install failed)"
    return 0
  fi
  record "ui install (pnpm --frozen-lockfile)" "PASS"
  if run_logged "$LOG_DIR/pnpm-typecheck.log" pnpm -C "$ROOT" -r --if-present run typecheck; then
    record "ui typecheck" "PASS"
  else
    fail_test "ui typecheck"
  fi
  local name="ui test + coverage (>= ${COVERAGE_MIN_LINES}% lines)"
  if [[ $SKIP_TESTS -eq 1 ]]; then
    record "$name" "SKIPPED (--skip-tests)"
  else
    local test_cmd=(pnpm -C "$ROOT" -r --if-present run test) cov_cmd=(pnpm -C "$ROOT" -r --if-present run coverage) msg
    has_root_script test && test_cmd=(pnpm -C "$ROOT" run test)
    has_root_script coverage && cov_cmd=(pnpm -C "$ROOT" run coverage)
    # The summary reporter feeds check_vitest_summaries (pnpm passes the
    # extra arguments to the vitest command of the script).
    cov_cmd+=("${VITEST_COVERAGE_ARGS[@]}")
    # The root coverage run measures ui/shared and ui/web; the native
    # frontend entry (ui/native/src-ui) has its own vitest config and
    # coverage report, gated by the same check below.
    local native_cov=()
    if [[ -f "$ROOT/$NATIVE_UI_DIR/package.json" ]] \
        && grep -q '"coverage"[[:space:]]*:' "$ROOT/$NATIVE_UI_DIR/package.json"; then
      native_cov=(pnpm -C "$ROOT/$NATIVE_UI_DIR" run coverage "${VITEST_COVERAGE_ARGS[@]}")
    fi
    clear_vitest_summaries
    if ! run_logged "$LOG_DIR/pnpm-test.log" "${test_cmd[@]}"; then
      fail_test "$name" "tests failed"
    elif ! run_logged "$LOG_DIR/pnpm-coverage.log" "${cov_cmd[@]}"; then
      fail_test "$name" "coverage below threshold or failed"
    elif [[ ${#native_cov[@]} -gt 0 ]] && ! run_logged "$LOG_DIR/pnpm-coverage-native.log" "${native_cov[@]}"; then
      fail_test "$name" "native frontend coverage below threshold or failed"
    elif ! msg="$(check_vitest_summaries)"; then
      fail_test "$name" "$msg"
    else
      record "$name" "PASS${msg:+ ($msg)}"
    fi
  fi
  if run_logged "$LOG_DIR/pnpm-build.log" pnpm -C "$ROOT" -r --if-present run build; then
    UI_BUILT=1
    record "ui build" "PASS"
  else
    fail_build "ui build"
  fi
}

readonly HOST_PACKAGES=(vopnsensed vopnsense-privileged vop-qual vop-loadgen)
readonly HOST_BINARIES=(vopnsensed vopnsensectl vopnsense-privileged)
readonly OPTIONAL_HOST_BINARIES=(vop-qual vop-loadgen)
step_host_build() {
  local log="$LOG_DIR/cargo-build-release.log" pkgs=() p
  for p in "${HOST_PACKAGES[@]}"; do pkgs+=(-p "$p"); done
  if run_logged "$log" cargo build --manifest-path "$ROOT/Cargo.toml" "${CARGO_ARGS[@]}" --release --bins "${pkgs[@]}"; then
    record "release build (host binaries)" "PASS"
  else
    note_lock "$log"
    fail_build "release build (host binaries)"
  fi
}

GUEST_BUILT=0
step_guest_build() {
  local name="FreeBSD guest build (vop-guestd, vop-icapd)"
  if [[ $SYSROOT_OK -ne 1 ]]; then
    fail_build "$name" "no FreeBSD sysroot"
    return 0
  fi
  local log="$LOG_DIR/cargo-build-freebsd.log" release expected identity bindir
  release="$(bzl_value FREEBSD_RELEASE)"
  if ! expected="$(vop_fbsd_expected_osreldate "$release")"; then
    fail_build "$name" "unsupported FREEBSD_RELEASE ${release}"
    return 0
  fi
  # Cargo does not track VOP_FREEBSD_SYSROOT: FreeBSD outputs built against
  # another sysroot (e.g. before a re-pin) are removed first.
  identity="$(vop_fbsd_sysroot_identity "$release" "$(bzl_value FREEBSD_BASE_TXZ_SHA256)" "$VOP_FREEBSD_SYSROOT")"
  vop_fbsd_target_sync "$(cargo_target_dir)" "$identity"
  if ! run_logged "$log" cargo build --manifest-path "$ROOT/Cargo.toml" "${CARGO_ARGS[@]}" --release \
      --target "$FREEBSD_TARGET" -p vop-guestd -p vop-icapd; then
    note_lock "$log"
    fail_build "$name"
    return 0
  fi
  bindir="$(cargo_target_dir)/$FREEBSD_TARGET/release"
  if ! vop_fbsd_check_binaries "$expected" "$bindir/vop-guestd" "$bindir/vop-icapd" 2>>"$log"; then
    fail_build "$name" "FreeBSD ABI note is not ${expected} (${release}); see $log"
    return 0
  fi
  GUEST_BUILT=1
  record "$name" "PASS (${release}, ABI note ${expected})"
}

NATIVE_BUILT=0
readonly NATIVE_FEATURES="tauri/custom-protocol"
step_native() {
  local name="native GUI build (Tauri)"
  if [[ $NO_NATIVE -eq 1 ]]; then
    record "$name" "SKIPPED (--no-native)"
    return 0
  fi
  if ! pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
    fail_build "$name" "WebKitGTK 4.1 development packages missing"
    return 0
  fi
  if [[ ! -f "$ROOT/ui/native/tauri.conf.json" ]]; then
    fail_build "$name" "ui/native/tauri.conf.json missing"
    return 0
  fi
  local log="$LOG_DIR/cargo-build-native.log"
  # tauri/custom-protocol is what `tauri build` enables: without it tauri's
  # build script sets cfg(dev) and the binary would load build.devUrl instead
  # of the embedded frontend.
  if run_logged "$log" cargo build --manifest-path "$ROOT/Cargo.toml" "${CARGO_ARGS[@]}" --release \
      -p vopnsense-native --features "$NATIVE_FEATURES"; then
    NATIVE_BUILT=1
    record "$name" "PASS"
  else
    note_lock "$log"
    fail_build "$name"
  fi
}

step_pester() {
  local name="powershell tests (Pester)"
  if [[ $SKIP_TESTS -eq 1 ]]; then
    record "$name" "SKIPPED (--skip-tests)"
    return 0
  fi
  if ! command -v pwsh >/dev/null 2>&1; then
    record "$name" "SKIPPED (pwsh not installed)"
    return 0
  fi
  local tests
  tests="$(find "$ROOT/scripts" "$ROOT/tests" -name '*.Tests.ps1' -type f 2>/dev/null | sed -n 1p)"
  if [[ -z "$tests" ]]; then
    record "$name" "SKIPPED (no *.Tests.ps1 files)"
    return 0
  fi
  if ! pwsh -NoProfile -NonInteractive -Command \
      'if (Get-Module -ListAvailable Pester | Where-Object Version -ge "5.0.0") { exit 0 } else { exit 1 }'; then
    record "$name" "SKIPPED (Pester 5 module not installed)"
    return 0
  fi
  # The paths travel through the environment, never spliced into PowerShell
  # source, so any character in the project path is safe.
  # shellcheck disable=SC2016  # $c and $env: are PowerShell, not shell
  if VOP_PESTER_PATHS="$ROOT/scripts"$'\n'"$ROOT/tests" run_logged "$LOG_DIR/pester.log" pwsh -NoProfile -NonInteractive -Command \
      '$c = New-PesterConfiguration; $c.Run.Path = [string[]]($env:VOP_PESTER_PATHS -split "`n"); $c.Run.Exit = $true; $c.Output.Verbosity = "Normal"; Invoke-Pester -Configuration $c'; then
    record "$name" "PASS"
  else
    fail_test "$name"
  fi
}

# Every shell script of the project: *.sh under scripts/, bazel/, packaging/,
# the installer and the project entry points.
shell_files() {
  find "$ROOT/scripts" "$ROOT/bazel" "$ROOT/packaging" -type f -name '*.sh' -print0 2>/dev/null
  printf '%s\0' "$ROOT/packaging/libexec/vopnsense-install" "$ROOT/setup.sh" "$ROOT/build.sh" "$ROOT/run.sh"
}

step_shellcheck() {
  local files=()
  mapfile -d '' files < <(shell_files)
  if ! command -v shellcheck >/dev/null 2>&1; then
    fail_test "shellcheck" "shellcheck not installed"
    return 0
  fi
  if run_logged "$LOG_DIR/shellcheck.log" shellcheck -x "${files[@]}"; then
    record "shellcheck (${#files[@]} scripts)" "PASS"
  else
    fail_test "shellcheck (${#files[@]} scripts)"
  fi
}

step_shell_tests() {
  local name="shell tests (scripts/tests)"
  if [[ $SKIP_TESTS -eq 1 ]]; then
    record "$name" "SKIPPED (--skip-tests)"
    return 0
  fi
  if run_logged "$LOG_DIR/shell-tests.log" "$ROOT/scripts/tests/run-shell-tests.sh"; then
    record "$name" "PASS ($(grep -c '^ok ' "$LOG_DIR/shell-tests.log" || true) tests)"
  else
    fail_test "$name"
  fi
}

# ---------------------------------------------------------------------------
# Release assembly
# ---------------------------------------------------------------------------
# write_manifest DIR: SHA256SUMS over every regular file (sha256sum format,
# sorted), as verified by vopnsense-install and the helper's InstallRelease.
write_manifest() {
  local dir="$1"
  rm -f -- "$dir/SHA256SUMS"
  (cd -- "$dir" && find . -type f ! -path ./SHA256SUMS ! -path ./SHA256SUMS.tmp -print0 | sed -z 's#^\./##' | LC_ALL=C sort -z \
    | xargs -0 -r sha256sum --) > "$dir/SHA256SUMS.tmp"
  mv -f -- "$dir/SHA256SUMS.tmp" "$dir/SHA256SUMS"
}

# finalize_stage DIR: BUILD_INFO, versions.json, BUILD_OK, then SHA256SUMS.
finalize_stage() {
  local dir="$1" git_dirty="false" tests="run"
  if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1 \
      && [[ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]]; then
    git_dirty="true"
  fi
  [[ $SKIP_TESTS -eq 1 ]] && tests="skipped"
  cat > "$dir/versions.json" <<EOF
{"vopnsense":"$(vop_version)","rust":"$(bzl_value RUST_VERSION)","bazel":"$(tr -d '[:space:]' < "$ROOT/.bazelversion")","freebsd_release":"$(bzl_value FREEBSD_RELEASE)","freebsd_major":"$(bzl_value FREEBSD_MAJOR)"}
EOF
  cat > "$dir/BUILD_INFO" <<EOF
{"release":"${RELEASE_ID}","version":"$(vop_version)","built_at":"${BUILD_TS}","git_commit":"${GIT_SHA}","git_dirty":${git_dirty},"mode":"${MODE}","pipeline":"${PIPELINE}","tests":"${tests}","native_gui":$([[ $NATIVE_BUILT -eq 1 ]] && echo true || echo false)}
EOF
  : > "$dir/BUILD_OK"
  # Same modes as an installed release: bin/ and libexec/ executable.
  find "$dir" -type d -exec chmod 0755 {} +
  find "$dir" -type f -exec chmod 0644 {} +
  local x
  for x in bin libexec; do
    [[ -d "$dir/$x" ]] && find "$dir/$x" -type f -exec chmod 0755 {} +
  done
  write_manifest "$dir"
}

# copy_packaging DIR: systemd, authorization, client files and the installer.
copy_packaging() {
  local dir="$1" sub f
  install -d -m 0755 "$dir/libexec" "$dir/packaging"
  install -m 0755 "$ROOT/packaging/libexec/vopnsense-install" "$dir/libexec/vopnsense-install"
  install -m 0644 "$ROOT/packaging/README.md" "$dir/packaging/README.md"
  for sub in systemd authorization client; do
    install -d -m 0755 "$dir/packaging/$sub"
    for f in "$ROOT/packaging/$sub"/*; do
      [[ -f "$f" ]] || continue
      case "$(basename -- "$f")" in BUILD.bazel|README.md) continue ;; *) ;; esac
      install -m 0644 "$f" "$dir/packaging/$sub/"
    done
  done
}

# copy_docs DIR: share/doc/ (docs/*.md and the specification checksum) and
# share/doc/api/ (the committed OpenAPI document of the administrative API and
# its README). Returns 1 when docs/api/openapi.json is missing.
copy_docs() {
  local dir="$1" f
  install -d -m 0755 "$dir/share/doc" "$dir/share/doc/api"
  for f in "$ROOT"/docs/*.md "$ROOT/docs/vOPNsense.spec.sha256" "$ROOT/docs/api/README.md"; do
    if [[ -f "$f" ]]; then
      case "$f" in
        */docs/api/*) install -m 0644 "$f" "$dir/share/doc/api/" ;;
        *) install -m 0644 "$f" "$dir/share/doc/" ;;
      esac
    fi
  done
  [[ -f "$ROOT/docs/api/openapi.json" ]] || return 1
  install -m 0644 "$ROOT/docs/api/openapi.json" "$dir/share/doc/api/openapi.json"
}

# build_guest_bundle DIR BINDIR: vop-guest-<v>-freebsd<major>-amd64.tar.zst
# (bin/, rc.d/, templates/, BUNDLE_INFO, SHA256SUMS) via the Bazel action
# script, so both pipelines produce the same bundle.
build_guest_bundle() {
  local dir="$1" bindir="$2" version major release out pkg=()
  version="$(vop_version)"
  major="$(bzl_value FREEBSD_MAJOR)"
  release="$(bzl_value FREEBSD_RELEASE)"
  out="$dir/share/guest/vop-guest-${version}-freebsd${major}-amd64.tar.zst"
  install -d -m 0755 "$dir/share/guest"
  mapfile -d '' pkg < <(find "$ROOT/packaging/opnsense" -type f ! -name README.md ! -name BUILD.bazel -print0 | LC_ALL=C sort -z)
  bash "$ROOT/bazel/rules/guest_bundle.sh" "$out" "$version" "$release" "$major" -- \
    "$bindir/vop-guestd" "$bindir/vop-icapd" -- "${pkg[@]}"
}

step_assemble() {
  local name="release assembly (SHA256SUMS)"
  if [[ $BUILD_FAILED -eq 1 || $TEST_FAILED -eq 1 || $LOCK_FAILED -eq 1 ]]; then
    record "$name" "SKIPPED (earlier step failed)"
    return 0
  fi
  local target bin missing=()
  target="$(cargo_target_dir)"
  STAGE_DIR="$ROOT/dist/staging/${RELEASE_ID}.partial"
  rm -rf -- "$STAGE_DIR"
  install -d -m 0755 "$STAGE_DIR/bin" "$STAGE_DIR/share"
  for bin in "${HOST_BINARIES[@]}"; do
    if [[ -f "$target/release/$bin" ]]; then
      install -m 0755 "$target/release/$bin" "$STAGE_DIR/bin/$bin"
    else
      missing+=("bin/$bin")
    fi
  done
  for bin in "${OPTIONAL_HOST_BINARIES[@]}"; do
    [[ -f "$target/release/$bin" ]] && install -m 0755 "$target/release/$bin" "$STAGE_DIR/bin/$bin"
  done
  if [[ $NATIVE_BUILT -eq 1 ]]; then
    if [[ -f "$target/release/vopnsense-native" ]]; then
      install -m 0755 "$target/release/vopnsense-native" "$STAGE_DIR/bin/vopnsense-native"
    else
      missing+=("bin/vopnsense-native")
    fi
  fi
  if [[ $UI_BUILT -eq 1 ]]; then
    if [[ -f "$ROOT/ui/web/dist/index.html" ]]; then
      install -d -m 0755 "$STAGE_DIR/share/ui"
      cp -R -- "$ROOT/ui/web/dist" "$STAGE_DIR/share/ui/web"
    else
      missing+=("share/ui/web (ui/web/dist/index.html not produced)")
    fi
  fi
  copy_packaging "$STAGE_DIR"
  install -d -m 0755 "$STAGE_DIR/share/client"
  local f
  for f in "$ROOT"/scripts/client/*.ps1; do
    [[ -f "$f" ]] && install -m 0644 "$f" "$STAGE_DIR/share/client/"
  done
  copy_docs "$STAGE_DIR" || missing+=("share/doc/api/openapi.json (docs/api/openapi.json not found)")
  if [[ $GUEST_BUILT -eq 1 ]]; then
    if ! build_guest_bundle "$STAGE_DIR" "$target/$FREEBSD_TARGET/release" >"$LOG_DIR/guest-bundle.log" 2>&1; then
      missing+=("share/guest bundle (see ${LOG_DIR#"$ROOT"/}/guest-bundle.log)")
    fi
  else
    missing+=("share/guest bundle (FreeBSD binaries not built)")
  fi
  if [[ ${#missing[@]} -gt 0 ]]; then
    fail_build "$name" "missing: ${missing[*]}"
    return 0
  fi
  finalize_stage "$STAGE_DIR"
  record "$name" "PASS ($(wc -l < "$STAGE_DIR/SHA256SUMS") files)"
}

# ---------------------------------------------------------------------------
# Bazel pipeline (--bazel)
# ---------------------------------------------------------------------------
BAZEL_COMMON=()
PRODUCT_FLAGS=()
CLIPPY_EXTRA_TARGETS=()
TEST_EXTRA_TARGETS=()
RELEASE_TAR=""

step_bazel_build() {
  BAZEL_COMMON=("${BAZEL_REPO_FLAGS[@]}" "--jobs=$JOBS")
  [[ $LOCKED -eq 1 ]] && BAZEL_COMMON+=("--config=locked")
  [[ $OFFLINE -eq 1 ]] && BAZEL_COMMON+=("--repository_disable_download")
  # Product flags are decided once and shared by build, clippy and test so the
  # Bazel analysis cache is reused.
  PRODUCT_FLAGS=()
  if [[ -f "$ROOT/ui/web/package.json" ]]; then
    if ! command -v pnpm >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
      fail_build "bazel build //:release" "ui/web exists but node/pnpm are missing"
      return 0
    fi
    PRODUCT_FLAGS+=("--//bazel/config:web_ui=true")
  fi
  if [[ $NO_NATIVE -eq 0 && -f "$ROOT/ui/native/tauri.conf.json" ]]; then
    if ! pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
      fail_build "bazel build //:release" "WebKitGTK 4.1 development packages missing"
      return 0
    fi
    PRODUCT_FLAGS+=("--//bazel/config:native_gui=true")
    CLIPPY_EXTRA_TARGETS+=("//ui/native:vopnsense-native")
    TEST_EXTRA_TARGETS+=("//ui/native:gui_tests")
    NATIVE_BUILT=1
  fi
  local log="$LOG_DIR/bazel-build.log"
  if ! run_logged "$log" bazel build --config=release "${BAZEL_COMMON[@]}" "${PRODUCT_FLAGS[@]}" //:release; then
    note_lock "$log"
    fail_build "bazel build //:release"
    return 0
  fi
  RELEASE_TAR="$(bazel cquery --config=release "${BAZEL_COMMON[@]}" "${PRODUCT_FLAGS[@]}" \
    --output=files //:release 2>/dev/null | sed -n 1p)"
  if [[ -z "$RELEASE_TAR" || ! -f "$ROOT/$RELEASE_TAR" ]]; then
    fail_build "bazel build //:release" "release archive not found"
    return 0
  fi
  # Stage now: later test runs change the bazel-bin configuration.
  STAGE_DIR="$ROOT/dist/staging/${RELEASE_ID}.partial"
  rm -rf -- "$STAGE_DIR"
  mkdir -p "$STAGE_DIR"
  tar -xf "$ROOT/$RELEASE_TAR" -C "$STAGE_DIR"
  local notes=""
  [[ " ${PRODUCT_FLAGS[*]} " == *web_ui=true* ]] || notes+="browser UI not built: ui/web/package.json absent; "
  [[ " ${PRODUCT_FLAGS[*]} " == *native_gui=true* ]] || notes+="native GUI not built; "
  record "bazel build //:release" "PASS${notes:+ (${notes%; })}"
}

step_bazel_clippy() {
  local log="$LOG_DIR/bazel-clippy.log" name="clippy (bazel --config=clippy, -D warnings)"
  if run_logged "$log" bazel build --config=clippy "${BAZEL_COMMON[@]}" "${PRODUCT_FLAGS[@]}" -- //... \
      "${CLIPPY_EXTRA_TARGETS[@]}"; then
    record "$name" "PASS"
  else
    note_lock "$log"
    fail_test "$name"
  fi
}

step_bazel_tests() {
  local log="$LOG_DIR/bazel-test.log" name="bazel test //:all_tests${TEST_EXTRA_TARGETS[*]:+ ${TEST_EXTRA_TARGETS[*]}}"
  if [[ $SKIP_TESTS -eq 1 ]]; then
    record "$name" "SKIPPED (--skip-tests)"
    return 0
  fi
  if run_logged "$log" bazel test "${BAZEL_COMMON[@]}" "${PRODUCT_FLAGS[@]}" -- //:all_tests \
      "${TEST_EXTRA_TARGETS[@]}"; then
    record "$name" "PASS"
  else
    note_lock "$log"
    fail_test "$name"
  fi
}

step_bazel_finalize() {
  local name="release assembly (SHA256SUMS)"
  if [[ $BUILD_FAILED -eq 1 || $TEST_FAILED -eq 1 || $LOCK_FAILED -eq 1 || -z "$STAGE_DIR" ]]; then
    record "$name" "SKIPPED (earlier step failed)"
    return 0
  fi
  [[ -f "$STAGE_DIR/libexec/vopnsense-install" ]] || copy_packaging "$STAGE_DIR"
  finalize_stage "$STAGE_DIR"
  record "$name" "PASS ($(wc -l < "$STAGE_DIR/SHA256SUMS") files)"
}

# ---------------------------------------------------------------------------
# Promotion and retention
# ---------------------------------------------------------------------------
protected_releases() {
  # The release dist/current points to and the one the installed service runs
  # from: install.toml may name dist/releases/<id> or the installed copy
  # /opt/vopnsense/releases/<id> (design 4.3); the id is the same.
  if [[ -L "$ROOT/dist/current" ]]; then
    basename -- "$(readlink -- "$ROOT/dist/current")"
  fi
  if [[ -r "$INSTALL_TOML" ]]; then
    grep -oE 'releases/[^"/'"'"'[:space:]]+' "$INSTALL_TOML" 2>/dev/null | sed 's#^releases/##' || true
  fi
}

# atomic_link TARGET LINK: point LINK at TARGET with rename(2).
atomic_link() {
  ln -sfn -- "$1" "$2.tmp"
  mv -T -- "$2.tmp" "$2"
}

step_promote() {
  local final="$ROOT/dist/releases/${RELEASE_ID}"
  mkdir -p "$ROOT/dist/releases"
  rm -rf -- "$final"
  mv -T -- "$STAGE_DIR" "$final"
  STAGE_DIR=""
  atomic_link "releases/${RELEASE_ID}" "$ROOT/dist/current"
  atomic_link "releases/${RELEASE_ID}" "$ROOT/dist/vopnsense-$(vop_version)"
  record "promote" "PASS (dist/current -> releases/${RELEASE_ID})"

  # Keep the newest releases; never delete protected ones.
  local protected all=() r i=0
  protected="$(protected_releases)"
  mapfile -t all < <(find "$ROOT/dist/releases" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | LC_ALL=C sort -r)
  for r in "${all[@]}"; do
    i=$((i + 1))
    if [[ $i -le $KEEP_RELEASES ]] || grep -qxF -- "$r" <<<"$protected"; then
      continue
    fi
    rm -rf -- "${ROOT:?}/dist/releases/${r:?}"
    say "removed old release $r"
  done
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
run_cargo_pipeline() {
  setup_cargo
  step_fmt
  # The UI comes before every Cargo step that compiles vopnsense-native:
  # tauri::generate_context! needs ui/native/src-ui/dist at compile time,
  # and a fresh clone has no dist yet.
  step_ui
  step_cargo_clippy
  step_cargo_test
  step_rust_coverage
  step_host_build
  step_sysroot
  step_guest_build
  step_native
  step_pester
  step_shellcheck
  step_shell_tests
  step_assemble
}

run_bazel_pipeline() {
  step_sysroot
  if [[ $SYSROOT_OK -eq 1 ]]; then
    step_bazel_build
  else
    record "bazel build //:release" "SKIPPED (no FreeBSD sysroot)"
  fi
  if [[ $BUILD_FAILED -eq 0 ]]; then
    step_bazel_clippy
    step_bazel_tests
  fi
  setup_cargo
  # As in the Cargo pipeline, the UI comes before the Cargo coverage step:
  # it compiles vopnsense-native (tauri::generate_context! needs
  # ui/native/src-ui/dist), and the Bazel genrule's dist lives in
  # bazel-out (a cached genrule never writes the source tree).
  step_ui
  step_rust_coverage
  step_pester
  step_shellcheck
  step_shell_tests
  step_bazel_finalize
}

main() {
  parse_args "$@"
  if [[ $SKELETON -eq 1 ]]; then
    skeleton
    exit "$EX_OK"
  fi
  cd -- "$ROOT"
  trap cleanup EXIT
  acquire_lock

  BUILD_TS="$(date -u +%Y%m%dT%H%M%SZ)"
  GIT_SHA="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo nogit)"
  RELEASE_ID="${BUILD_TS}-${GIT_SHA}"
  if [[ $LOCKED -eq 1 ]]; then
    MODE=locked
    # Design 3.3: reproducible builds never re-pin crate_universe, whatever
    # the caller's shell still has from a resolve session. Unset rather than
    # 0: crate_universe records them in MODULE.bazel.lock as extension inputs.
    unset CARGO_BAZEL_REPIN REPIN CARGO_BAZEL_REPIN_ONLY
  elif [[ $OFFLINE -eq 1 ]]; then
    MODE=offline
  else
    MODE=resolve
  fi
  if [[ $USE_BAZEL -eq 1 ]]; then PIPELINE=bazel; else PIPELINE=cargo; fi
  # Guest FreeBSD major for the Cargo cross wrapper (bazel/toolchains/*-cc.sh).
  VOP_FREEBSD_MAJOR="$(bzl_value FREEBSD_MAJOR)"
  export VOP_FREEBSD_MAJOR
  LOG_DIR="$ROOT/dist/logs/${RELEASE_ID}"
  mkdir -p "$LOG_DIR"
  say "vOPNsense build ${RELEASE_ID} (mode: ${MODE}, pipeline: ${PIPELINE}, jobs: ${JOBS}); logs in ${LOG_DIR#"$ROOT"/}"

  step_prereq
  step_tree
  LOCK_BEFORE="$(lock_snapshot)"
  step_resolve
  if [[ $USE_BAZEL -eq 1 ]]; then
    run_bazel_pipeline
  else
    run_cargo_pipeline
  fi

  if [[ $LOCKED -eq 1 ]]; then
    if [[ "$(lock_snapshot)" != "$LOCK_BEFORE" || $LOCK_FAILED -eq 1 ]]; then
      LOCK_FAILED=1
      record "lock check (--locked)" "FAIL (a lock file changed or would change)"
    else
      record "lock check (--locked)" "PASS"
    fi
  fi

  local status
  status="$(final_status)"
  if [[ "$status" -ne 0 ]]; then
    record "promote" "SKIPPED (build failed; dist/current unchanged)"
    summary
    say "build failed (exit $status); dist/current unchanged"
    exit "$status"
  fi
  step_promote
  summary
  if [[ $SKIP_TESTS -eq 1 ]]; then
    say "WARNING: built with --skip-tests: this release is UNTESTED (BUILD_INFO \"tests\":\"skipped\"); vopnsense-install refuses it unless --allow-untested is given"
  fi
  say "build succeeded: $ROOT/dist/current"
  exit "$EX_OK"
}

# Sourcing build.sh (tests) defines the functions without running a build.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
