#!/usr/bin/env bash
# Requirements: DEV-005, DEV-001
# vOPNsense build entry point (design section 3.3).
#
#   build.sh [--locked] [--skip-prereq] [--offline] [--help] [--skeleton]
#
# Checks/installs build prerequisites, resolves the latest compatible stable
# dependencies (or, with --locked, uses exactly the recorded ones), builds every
# product with Bazel (//:release), runs the automated tests and coverage gates,
# and atomically promotes the result to dist/current. A failed build never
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
readonly COVERAGE_IGNORE_REGEX='(/sys/|/main\.rs$|/bin/)'
readonly INSTALL_TOML="/etc/vopnsense/install.toml"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense"
readonly CACHE_DIR

# User-scope toolchains installed by the prerequisite script.
export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

usage() {
  cat <<'EOF'
Usage: build.sh [--locked] [--skip-prereq] [--offline] [--help] [--skeleton]

Builds and tests every vOPNsense component with Bazel and, on success,
promotes the result to dist/current (dist/releases/<UTC>-<gitsha>/).

  (default)      Resolve mode: update dependencies to the latest compatible
                 stable versions (Cargo, pnpm, Rust toolchain, Bazel within its
                 LTS major), re-pin Bazel's crate lock, and record the exact
                 versions (Cargo.lock, MODULE.bazel.lock, rust-toolchain.toml,
                 .bazelversion, bazel/dependencies/*).
  --locked       Reproducible mode: build exactly the recorded versions. Fails
                 with exit 75 if any lock file would change.
  --skip-prereq  Do not install missing prerequisites (only check them).
  --offline      Do not download anything (implies no resolution); every
                 dependency must already be cached.
  --skeleton     Validate the repository structure and build //:skeleton only.
  -h, --help     Show this help.

Steps: prerequisites -> resolve (or --locked) -> FreeBSD sysroot fetch/verify
-> bazel build //:release -> clippy (-D warnings) -> bazel test //:all_tests -> coverage gates
(cargo llvm-cov >= 90% lines; pnpm test:coverage and Pester when present)
-> shellcheck -> atomic promotion to dist/current (last 3 releases kept).
Suites that cannot run are reported as SKIPPED, never as PASSED.

Exit codes: 0 success, 64 usage, 69 missing prerequisite, 70 build failure,
            71 test failure, 75 lock mismatch (--locked).
Building never starts a VM, changes network settings or installs the service.
EOF
}

say() { printf '[build] %s\n' "$*" >&2; }
die() { local code="$1"; shift; say "ERROR: $*"; exit "$code"; }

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
# Options
# ---------------------------------------------------------------------------
LOCKED=0
SKIP_PREREQ=0
OFFLINE=0
SKELETON=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --locked) LOCKED=1 ;;
    --skip-prereq) SKIP_PREREQ=1 ;;
    --offline) OFFLINE=1 ;;
    --skeleton) SKELETON=1 ;;
    -h|--help) usage; exit "$EX_OK" ;;
    *) printf 'Unknown option: %s. Use build.sh --help.\n' "$1" >&2; exit "$EX_USAGE" ;;
  esac
  shift
done
if [[ $SKELETON -eq 1 ]]; then
  if [[ $LOCKED -eq 1 || $SKIP_PREREQ -eq 1 || $OFFLINE -eq 1 ]]; then
    printf '%s\n' 'Usage: build.sh --skeleton (no other options)' >&2
    exit "$EX_USAGE"
  fi
  skeleton
  exit "$EX_OK"
fi

cd -- "$ROOT"

# ---------------------------------------------------------------------------
# Step result bookkeeping (printed at the end; SKIPPED is never PASSED).
# ---------------------------------------------------------------------------
STEP_NAMES=()
STEP_RESULTS=()
record() { STEP_NAMES+=("$1"); STEP_RESULTS+=("$2"); say "$1: $2"; }
summary() {
  local i
  printf '\n%-44s %s\n' 'STEP' 'RESULT' >&2
  for i in "${!STEP_NAMES[@]}"; do
    printf '%-44s %s\n' "${STEP_NAMES[$i]}" "${STEP_RESULTS[$i]}" >&2
  done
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
trap cleanup EXIT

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
acquire_lock

# ---------------------------------------------------------------------------
# Recorded versions (bazel/dependencies/versions.bzl is the single record).
# ---------------------------------------------------------------------------
bzl_value() {
  sed -n "s/^$1 = \"\(.*\)\"$/\1/p" "$ROOT/bazel/dependencies/versions.bzl" | sed -n 1p
}

# ---------------------------------------------------------------------------
# 1. Prerequisites
# ---------------------------------------------------------------------------
PREREQ="$ROOT/scripts/bootstrap/install-build-prerequisites.sh"
step_prereq() {
  if "$PREREQ" --check; then
    record "prerequisites" "PASSED"
    return 0
  fi
  if [[ $SKIP_PREREQ -eq 1 || $OFFLINE -eq 1 ]]; then
    record "prerequisites" "FAILED (missing; --skip-prereq/--offline set)"
    summary
    exit "$EX_UNAVAILABLE"
  fi
  say "installing missing prerequisites"
  if ! "$PREREQ" --install; then
    record "prerequisites" "FAILED (installation incomplete or not authorized)"
    summary
    exit "$EX_UNAVAILABLE"
  fi
  record "prerequisites" "PASSED (installed)"
}

# ---------------------------------------------------------------------------
# 2. Resolution (default) / lock snapshot (--locked)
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
  local manifest version tool file sums=""
  manifest="$(fetch https://static.rust-lang.org/dist/channel-rust-stable.toml)" \
    || { say "could not reach static.rust-lang.org; keeping Rust $(bzl_value RUST_VERSION)"; return 0; }
  version="$(awk '/^\[pkg\.rust\]$/{f=1;next} f&&/^version = /&&!v{v=$3} END{print v}' <<<"$manifest" | tr -d '"')"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { say "unexpected Rust version '$version'; keeping current"; return 0; }
  for tool in rustc-VER-x86_64-unknown-linux-gnu cargo-VER-x86_64-unknown-linux-gnu \
      clippy-VER-x86_64-unknown-linux-gnu rustfmt-VER-x86_64-unknown-linux-gnu \
      llvm-tools-VER-x86_64-unknown-linux-gnu rust-std-VER-x86_64-unknown-linux-gnu \
      rust-std-VER-x86_64-unknown-freebsd rust-src-VER; do
    file="${tool//VER/$version}.tar.xz"
    local sum
    sum="$(fetch "https://static.rust-lang.org/dist/${file}.sha256" | cut -d' ' -f1)" \
      || { say "missing checksum for $file; keeping current Rust"; return 0; }
    sums+="        \"${file}\": \"${sum}\",
"
  done
  RESOLVED_RUST="$version"
  RESOLVED_RUST_SHAS="$sums"
}

resolve_bazel() {
  local current major latest=""
  current="$(tr -d '[:space:]' < "$ROOT/.bazelversion")"
  major="${current%%.*}"
  # Latest stable release of the recorded LTS major (a new major is reported,
  # not adopted: rule sets must be re-qualified for it).
  local releases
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
    record "resolve" "FAILED (FreeBSD ${release} MANIFEST base.txz sha256 ${manifest_sha} != pinned ${sha})"
    summary
    die "$EX_UNAVAILABLE" "FreeBSD ${release} base.txz checksum served by download.freebsd.org differs from the pinned value; refusing to continue (possible tampering or corruption)"
  fi
  RESOLVED_FREEBSD_RELEASE="$release"
  RESOLVED_FREEBSD_URL="$url"
  RESOLVED_FREEBSD_SHA="$sha"
}

write_records() {
  local vop_version major
  vop_version="$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' "$ROOT/Cargo.toml" | sed -n 1p)"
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

VOP_VERSION = "${vop_version}"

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
  fi
  # Re-pin crate_universe and tidy MODULE.bazel/MODULE.bazel.lock.
  CARGO_BAZEL_REPIN=1 bazel mod tidy --repo_env=CARGO_BAZEL_REPIN=1 \
    || die "$EX_BUILD" "bazel mod tidy (crate re-pin) failed"
  record "resolve" "PASSED (Rust ${RESOLVED_RUST}, Bazel ${RESOLVED_BAZEL}, FreeBSD ${RESOLVED_FREEBSD_RELEASE})"
}

# ---------------------------------------------------------------------------
# 3. FreeBSD sysroot (official base.txz, sha256 verified) in the user cache.
#    Bazel re-verifies it; Cargo cross builds use the extracted copy through
#    VOP_FREEBSD_SYSROOT (.cargo/config.toml).
# ---------------------------------------------------------------------------
BAZEL_REPO_FLAGS=()
step_sysroot() {
  local release url sha dir txz
  release="$(bzl_value FREEBSD_RELEASE)"
  url="$(bzl_value FREEBSD_BASE_TXZ_URL)"
  sha="$(bzl_value FREEBSD_BASE_TXZ_SHA256)"
  dir="$CACHE_DIR/freebsd-${release}-amd64"
  txz="$dir/base.txz"
  mkdir -p "$dir"
  if [[ ! -f "$txz" ]] || [[ "$(sha256sum -- "$txz" | cut -d' ' -f1)" != "$sha" ]]; then
    if [[ $OFFLINE -eq 1 ]]; then
      record "freebsd sysroot" "FAILED (not cached; --offline)"
      summary
      exit "$EX_UNAVAILABLE"
    fi
    say "downloading FreeBSD ${release} base.txz"
    rm -f -- "$txz.part"
    if ! fetch -o "$txz.part" "$url"; then
      record "freebsd sysroot" "FAILED (download)"
      summary
      exit "$EX_UNAVAILABLE"
    fi
    if [[ "$(sha256sum -- "$txz.part" | cut -d' ' -f1)" != "$sha" ]]; then
      rm -f -- "$txz.part"
      record "freebsd sysroot" "FAILED (sha256 mismatch)"
      summary
      exit "$EX_UNAVAILABLE"
    fi
    mv -f -- "$txz.part" "$txz"
    rm -rf -- "$dir/sysroot"
  fi
  if [[ ! -f "$dir/sysroot/.sha256" ]] || [[ "$(cat -- "$dir/sysroot/.sha256")" != "$sha" ]]; then
    rm -rf -- "$dir/sysroot" "$dir/sysroot.part"
    mkdir -p "$dir/sysroot.part"
    tar -xJf "$txz" -C "$dir/sysroot.part" --no-same-owner ./lib ./usr/lib ./usr/include \
      || { record "freebsd sysroot" "FAILED (extract)"; summary; exit "$EX_UNAVAILABLE"; }
    printf '%s' "$sha" > "$dir/sysroot.part/.sha256"
    mv -T -- "$dir/sysroot.part" "$dir/sysroot"
  fi
  export VOP_FREEBSD_SYSROOT="$dir/sysroot"
  BAZEL_REPO_FLAGS=("--repo_env=VOP_FREEBSD_BASE_TXZ=$txz")
  record "freebsd sysroot" "PASSED (${release}, sha256 verified)"
}

# ---------------------------------------------------------------------------
# 4. Build
# ---------------------------------------------------------------------------
BAZEL_COMMON=()
PRODUCT_FLAGS=()
# Opt-in ("manual") targets that join clippy and the tests when their product
# is built (step_build fills these).
CLIPPY_EXTRA_TARGETS=()
TEST_EXTRA_TARGETS=()
RELEASE_TAR=""
# Only the messages Bazel (--lockfile_mode=error), crate_universe (repin needed)
# and Cargo (--locked) print for an out-of-date lock file; a compile error that
# merely mentions a "lockfile" must stay a build/test failure (70/71).
is_lock_error() {
  # shellcheck disable=SC2016  # backticks are literal text in Bazel's message
  grep -qE 'MODULE\.bazel\.lock is no longer up-to-date|--lockfile_mode=error|The current `lockfile` is out of date|CARGO_BAZEL_REPIN=true|lock file .* needs to be updated but --locked was passed|cannot update the lock file .* because --locked was passed' "$1"
}

run_logged() {
  # run_logged LOGFILE CMD... ; tee output to the terminal and LOGFILE.
  local log="$1"; shift
  set +e
  "$@" 2>&1 | tee "$log"
  local rc=${PIPESTATUS[0]}
  set -e
  return "$rc"
}

step_build() {
  BAZEL_COMMON=("${BAZEL_REPO_FLAGS[@]}")
  [[ $LOCKED -eq 1 ]] && BAZEL_COMMON+=("--config=locked")
  [[ $OFFLINE -eq 1 ]] && BAZEL_COMMON+=("--repository_disable_download")
  # Product flags are decided once and shared by build, clippy and test so the
  # Bazel analysis cache is reused. Once a GUI package exists its toolchain is
  # a hard prerequisite (DEV-006): a release is never promoted without it.
  PRODUCT_FLAGS=()
  if [[ -f "$ROOT/ui/web/package.json" ]]; then
    if ! command -v pnpm >/dev/null 2>&1 || ! command -v node >/dev/null 2>&1; then
      record "bazel build //:release" "FAILED (ui/web exists but node/pnpm are missing)"
      summary
      die "$EX_UNAVAILABLE" "browser GUI prerequisites missing; run scripts/bootstrap/install-build-prerequisites.sh --install"
    fi
    PRODUCT_FLAGS+=("--//bazel/config:web_ui=true")
  fi
  if [[ -f "$ROOT/ui/native/tauri.conf.json" ]]; then
    if ! pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
      record "bazel build //:release" "FAILED (ui/native exists but WebKitGTK 4.1 development packages are missing)"
      summary
      die "$EX_UNAVAILABLE" "native GUI prerequisites missing (libwebkit2gtk-4.1-dev ...); run scripts/bootstrap/install-build-prerequisites.sh --install"
    fi
    PRODUCT_FLAGS+=("--//bazel/config:native_gui=true")
    CLIPPY_EXTRA_TARGETS+=("//ui/native:vopnsense-native")
    TEST_EXTRA_TARGETS+=("//ui/native:gui_tests")
  fi
  local product_flags=("${PRODUCT_FLAGS[@]}")
  local log="$LOG_DIR/bazel-build.log"
  if ! run_logged "$log" bazel build --config=release "${BAZEL_COMMON[@]}" "${product_flags[@]}" //:release; then
    if [[ $LOCKED -eq 1 ]] && is_lock_error "$log"; then
      record "bazel build //:release" "FAILED (lock mismatch)"
      summary
      exit "$EX_LOCK"
    fi
    record "bazel build //:release" "FAILED"
    summary
    exit "$EX_BUILD"
  fi
  RELEASE_TAR="$(bazel cquery --config=release "${BAZEL_COMMON[@]}" "${product_flags[@]}" \
    --output=files //:release 2>/dev/null | sed -n 1p)"
  [[ -n "$RELEASE_TAR" && -f "$ROOT/$RELEASE_TAR" ]] || die "$EX_BUILD" "release archive not found"
  # Stage now: later test runs change the bazel-bin configuration.
  STAGE_DIR="$ROOT/dist/staging/${RELEASE_ID}.partial"
  rm -rf -- "$STAGE_DIR"
  mkdir -p "$STAGE_DIR"
  tar -xf "$ROOT/$RELEASE_TAR" -C "$STAGE_DIR"
  local notes=()
  [[ " ${product_flags[*]} " == *web_ui=true* ]] \
    || notes+=("browser UI not built: ui/web/package.json absent")
  [[ " ${product_flags[*]} " == *native_gui=true* ]] \
    || notes+=("native GUI not built: ui/native/tauri.conf.json absent")
  local joined=""
  if [[ ${#notes[@]} -gt 0 ]]; then
    joined="$(printf '%s; ' "${notes[@]}")"
    joined=" (${joined%; })"
  fi
  record "bazel build //:release" "PASSED${joined}"
}

# ---------------------------------------------------------------------------
# 5. Tests and gates
# ---------------------------------------------------------------------------
TEST_FAILED=0
LOCK_FAILED=0

# Clippy over every Rust target (design 3.2: lints enforced; -D warnings).
step_clippy() {
  local log="$LOG_DIR/bazel-clippy.log"
  if run_logged "$log" bazel build --config=clippy "${BAZEL_COMMON[@]}" "${PRODUCT_FLAGS[@]}" -- //... \
      "${CLIPPY_EXTRA_TARGETS[@]}"; then
    record "clippy (bazel --config=clippy, -D warnings)" "PASSED"
  else
    if [[ $LOCKED -eq 1 ]] && is_lock_error "$log"; then LOCK_FAILED=1; fi
    record "clippy (bazel --config=clippy, -D warnings)" "FAILED"
    TEST_FAILED=1
  fi
}

step_bazel_tests() {
  local log="$LOG_DIR/bazel-test.log"
  if run_logged "$log" bazel test "${BAZEL_COMMON[@]}" "${PRODUCT_FLAGS[@]}" -- //:all_tests \
      "${TEST_EXTRA_TARGETS[@]}"; then
    record "bazel test //:all_tests${TEST_EXTRA_TARGETS[*]:+ ${TEST_EXTRA_TARGETS[*]}}" "PASSED"
  else
    if [[ $LOCKED -eq 1 ]] && is_lock_error "$log"; then LOCK_FAILED=1; fi
    record "bazel test //:all_tests${TEST_EXTRA_TARGETS[*]:+ ${TEST_EXTRA_TARGETS[*]}}" "FAILED"
    TEST_FAILED=1
  fi
}

step_rust_coverage() {
  local log="$LOG_DIR/cargo-llvm-cov.log" args=()
  [[ $LOCKED -eq 1 ]] && args+=(--locked)
  [[ $OFFLINE -eq 1 ]] && args+=(--offline)
  if run_logged "$log" cargo llvm-cov --manifest-path "$ROOT/Cargo.toml" --workspace \
      --exclude vopnsense-native "${args[@]}" --summary-only \
      --ignore-filename-regex "$COVERAGE_IGNORE_REGEX" --fail-under-lines "$COVERAGE_MIN_LINES"; then
    local total
    total="$(awk '$1 == "TOTAL" { print $10 }' "$log" | tail -n1)"
    record "rust coverage (>= ${COVERAGE_MIN_LINES}% lines)" "PASSED${total:+ (${total})}"
  else
    if [[ $LOCKED -eq 1 ]] && is_lock_error "$log"; then LOCK_FAILED=1; fi
    record "rust coverage (>= ${COVERAGE_MIN_LINES}% lines)" "FAILED"
    TEST_FAILED=1
  fi
}

step_ui_coverage() {
  local dir=""
  if [[ -f "$ROOT/package.json" ]] && grep -q '"test:coverage"' "$ROOT/package.json"; then
    dir="$ROOT"
  elif [[ -f "$ROOT/ui/package.json" ]] && grep -q '"test:coverage"' "$ROOT/ui/package.json"; then
    dir="$ROOT/ui"
  fi
  if [[ -z "$dir" ]]; then
    record "ui tests + coverage (pnpm test:coverage)" "SKIPPED (no UI package with a test:coverage script)"
    return 0
  fi
  local install=(install)
  [[ $LOCKED -eq 1 ]] && install+=(--frozen-lockfile)
  [[ $OFFLINE -eq 1 ]] && install+=(--offline)
  if pnpm -C "$dir" "${install[@]}" && pnpm -C "$dir" run test:coverage; then
    record "ui tests + coverage (pnpm test:coverage)" "PASSED"
  else
    record "ui tests + coverage (pnpm test:coverage)" "FAILED"
    TEST_FAILED=1
  fi
}

step_pester() {
  if ! command -v pwsh >/dev/null 2>&1; then
    record "powershell tests (Pester)" "SKIPPED (pwsh not installed)"
    return 0
  fi
  local tests
  tests="$(find "$ROOT/scripts" "$ROOT/tests" -name '*.Tests.ps1' -type f 2>/dev/null | sed -n 1p)"
  if [[ -z "$tests" ]]; then
    record "powershell tests (Pester)" "SKIPPED (no *.Tests.ps1 files)"
    return 0
  fi
  if ! pwsh -NoProfile -NonInteractive -Command \
      'if (Get-Module -ListAvailable Pester | Where-Object Version -ge "5.0.0") { exit 0 } else { exit 1 }'; then
    record "powershell tests (Pester)" "SKIPPED (Pester 5 module not installed)"
    return 0
  fi
  if pwsh -NoProfile -NonInteractive -Command \
      "\$c = New-PesterConfiguration; \$c.Run.Path = @('$ROOT/scripts', '$ROOT/tests'); \$c.Run.Exit = \$true; \$c.Output.Verbosity = 'Detailed'; Invoke-Pester -Configuration \$c"; then
    record "powershell tests (Pester)" "PASSED"
  else
    record "powershell tests (Pester)" "FAILED"
    TEST_FAILED=1
  fi
}

step_shellcheck() {
  local files=()
  mapfile -d '' files < <(find "$ROOT/scripts" "$ROOT/bazel" "$ROOT/packaging" -type f -name '*.sh' -print0 2>/dev/null)
  files+=("$ROOT/build.sh" "$ROOT/run.sh")
  if shellcheck -x "${files[@]}"; then
    record "shellcheck (${#files[@]} scripts)" "PASSED"
  else
    record "shellcheck (${#files[@]} scripts)" "FAILED"
    TEST_FAILED=1
  fi
}

# ---------------------------------------------------------------------------
# 6./7. Promotion and retention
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

step_promote() {
  local final="$ROOT/dist/releases/${RELEASE_ID}" git_dirty="false"
  if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1 \
      && [[ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]]; then
    git_dirty="true"
  fi
  cat > "$STAGE_DIR/BUILD_INFO" <<EOF
{"release":"${RELEASE_ID}","built_at":"${BUILD_TS}","git_commit":"${GIT_SHA}","git_dirty":${git_dirty},"mode":"${MODE}","bazel":"$(tr -d '[:space:]' < "$ROOT/.bazelversion")","rust":"$(bzl_value RUST_VERSION)","freebsd_sysroot":"$(bzl_value FREEBSD_RELEASE)"}
EOF
  : > "$STAGE_DIR/BUILD_OK"
  mkdir -p "$ROOT/dist/releases"
  rm -rf -- "$final"
  mv -T -- "$STAGE_DIR" "$final"
  STAGE_DIR=""
  ln -sfn "releases/${RELEASE_ID}" "$ROOT/dist/current.tmp"
  mv -T -- "$ROOT/dist/current.tmp" "$ROOT/dist/current"
  record "promote" "PASSED (dist/current -> releases/${RELEASE_ID})"

  # Keep the newest releases; never delete protected ones.
  local keep protected all=() r i=0
  protected="$(protected_releases)"
  mapfile -t all < <(find "$ROOT/dist/releases" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | LC_ALL=C sort -r)
  keep=$KEEP_RELEASES
  for r in "${all[@]}"; do
    i=$((i + 1))
    if [[ $i -le $keep ]] || grep -qxF -- "$r" <<<"$protected"; then
      continue
    fi
    rm -rf -- "${ROOT:?}/dist/releases/${r:?}"
    say "removed old release $r"
  done
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
BUILD_TS="$(date -u +%Y%m%dT%H%M%SZ)"
GIT_SHA="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo nogit)"
RELEASE_ID="${BUILD_TS}-${GIT_SHA}"
if [[ $LOCKED -eq 1 ]]; then
  MODE=locked
elif [[ $OFFLINE -eq 1 ]]; then
  MODE=offline
else
  MODE=resolve
fi
if [[ $LOCKED -eq 1 ]]; then
  # Design 3.3: reproducible builds never re-pin crate_universe, whatever the
  # caller's shell still has from a resolve session. The variables are unset
  # rather than set to 0: crate_universe records them in MODULE.bazel.lock as
  # extension inputs (<unset>), so CARGO_BAZEL_REPIN=0 would itself be reported
  # as a lock mismatch under --lockfile_mode=error.
  unset CARGO_BAZEL_REPIN REPIN CARGO_BAZEL_REPIN_ONLY
fi
# Guest FreeBSD major for the Cargo cross wrapper (bazel/toolchains/*-cc.sh).
VOP_FREEBSD_MAJOR="$(bzl_value FREEBSD_MAJOR)"
export VOP_FREEBSD_MAJOR
LOG_DIR="$ROOT/dist/logs/${RELEASE_ID}"
mkdir -p "$LOG_DIR"
say "vOPNsense build ${RELEASE_ID} (mode: ${MODE}); logs in ${LOG_DIR#"$ROOT"/}"

step_prereq
LOCK_BEFORE="$(lock_snapshot)"
step_resolve
step_sysroot
step_build
step_clippy
step_bazel_tests
step_rust_coverage
step_ui_coverage
step_pester
step_shellcheck

if [[ $LOCKED -eq 1 ]]; then
  if [[ "$(lock_snapshot)" != "$LOCK_BEFORE" || $LOCK_FAILED -eq 1 ]]; then
    record "lock check (--locked)" "FAILED (a lock file changed or would change)"
    summary
    exit "$EX_LOCK"
  fi
  record "lock check (--locked)" "PASSED"
fi

if [[ $TEST_FAILED -ne 0 ]]; then
  record "promote" "SKIPPED (tests failed; dist/current unchanged)"
  summary
  exit "$EX_TEST"
fi

step_promote
summary
say "build succeeded: $ROOT/dist/current"
exit "$EX_OK"
