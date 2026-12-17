#!/usr/bin/env bash
# Requirements: DEV-005, PRE-002, APP-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 421bfc79-fd94-4db6-80c1-f0dcc49a9d5e
# Check or install the build prerequisites and, with --with-host, host packages.
#
#   install-build-prerequisites.sh --check     report what is missing (exit 69 if anything required is)
#   install-build-prerequisites.sh --install   install what is missing, then re-check
#
# User-scope tools (no elevation, checksums verified):
#   Rust via rustup (toolchain from rust-toolchain.toml, FreeBSD target,
#   clippy/rustfmt/llvm-tools), cargo-llvm-cov, Bazelisk (as bazel) in
#   ~/.local/bin, Node.js LTS in ~/.local/node, pnpm in ~/.local (exactly the
#   version recorded in package.json "packageManager").
# System packages: only the missing apt packages, through `sudo apt-get update`
# and `sudo apt-get install` (the only elevated steps, APP-002); stops if authorization is denied.
#
# Never activates the appliance or starts a VM. Ubuntu package installation
# can start system services such as libvirt.
set -euo pipefail

readonly EX_USAGE=64
readonly EX_UNAVAILABLE=69

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
LOCAL_BIN="${HOME}/.local/bin"
NODE_HOME="${HOME}/.local/node"
export PATH="${LOCAL_BIN}:${HOME}/.cargo/bin:${PATH}"

# Pinned Bazelisk release (sha256 of bazelisk-linux-amd64 from the GitHub release).
readonly BAZELISK_VERSION="1.31.0"
readonly BAZELISK_SHA256="37c6c243a5a0d2cb6a16a74012c108c47ae9eb5c0455251881e66e7f393a4ce1"
# Download locations. Overridable (file:// URLs) only so the test suite can
# prove that a checksum mismatch installs nothing; checksums stay pinned.
BAZELISK_URL="${VOP_PREREQ_BAZELISK_URL:-https://github.com/bazelbuild/bazelisk/releases/download/v${BAZELISK_VERSION}/bazelisk-linux-amd64}"
RUSTUP_BASE_URL="${VOP_PREREQ_RUSTUP_BASE_URL:-https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu}"
NODE_DIST_URL="${VOP_PREREQ_NODE_DIST_URL:-https://nodejs.org/dist}"

# apt packages required to build, including the native GUI (Tauri/WebKitGTK)
# stack: design 3.1 lists them as required and DEV-006 needs vopnsense-native.
# pkexec is a separate package on Ubuntu 24.04+ (not part of polkitd); the
# first install (scripts/host/install-service.sh, the setup handover) runs
# through it before the privileged helper exists.
readonly APT_REQUIRED=(
  build-essential clang lld pkg-config git curl ca-certificates
  tar xz-utils zstd bzip2 file shellcheck pkexec
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev
)

# setup.sh runs before vopnsensectl exists. Complete the host package list
# from shared/contracts/src/privileged.rs (including optional firmware and
# diagnostics). zstd, ca-certificates and pkexec are already in APT_REQUIRED.
readonly APT_HOST=(
  qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients ovmf
  nftables dnsmasq-base ppp systemd iproute2 ethtool bridge-utils
  libwebkit2gtk-4.1-0 polkitd
)

usage() {
  cat <<'EOF'
Usage: install-build-prerequisites.sh (--check | --install) [--with-host] [--help]

  --check      Report missing build prerequisites. Exit 0 if all required ones
               are present, 69 otherwise. Optional ones are reported only.
  --install    Install missing prerequisites: user-scope tools without
               elevation; missing apt packages with `sudo apt-get update`
               and `sudo apt-get install`.
  --with-host  Include appliance host, network and browser GUI packages.
               Does not install or activate the vOPNsense service.
  --with-gui   Accepted for compatibility; the native GUI (Tauri/WebKitGTK)
               packages are always required.
EOF
}

log() { printf '[prereq] %s\n' "$*" >&2; }

rust_version() {
  local v
  v="$(sed -n 's/^channel *= *"\(.*\)".*/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null | sed -n 1p)"
  printf '%s\n' "${v:-stable}"
}

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

verify_sha256() {
  local file="$1" want="$2" got
  got="$(sha256_of "$file")"
  if [[ "$got" != "$want" ]]; then
    log "checksum mismatch for $(basename -- "$file"): expected $want, got $got"
    return 1
  fi
}

download() {
  case "$1" in
    https://*) curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1" ;;
    file://*) curl --proto '=file' -fsSL -o "$2" "$1" ;;
    *) log "refusing non-https download: $1"; return 1 ;;
  esac
}

apt_missing() {
  local p
  for p in "$@"; do
    if ! dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed'; then
      printf '%s\n' "$p"
    fi
  done
}

# ---------------------------------------------------------------------------
# Checks. Each prints a line and returns non-zero when missing.
# ---------------------------------------------------------------------------
MISSING=()
OPTIONAL_MISSING=()

check_cmd() {
  local name="$1" cmd="$2"
  if command -v "$cmd" >/dev/null 2>&1; then
    log "ok       $name ($(command -v "$cmd"))"
  else
    log "MISSING  $name"
    MISSING+=("$name")
  fi
}

# .npmrc enforces the Node engine range of Vitest in pnpm-lock.yaml.
node_compatible() {
  local version
  version="$(node --version 2>/dev/null)" || return 1
  [[ "$version" =~ ^v([0-9]+)\.([0-9]+)\.[0-9]+$ ]] || return 1
  local major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}"
  (( (major == 22 && minor >= 12) || major == 24 || major >= 26 ))
}

pnpm_compatible() {
  local want have
  want="$(pinned_pnpm)" && have="$(pnpm --version 2>/dev/null)" && [[ "$have" == "$want" ]]
}

run_checks() {
  MISSING=()
  OPTIONAL_MISSING=()
  local p
  mapfile -t apt_req < <(apt_missing "${APT_REQUIRED[@]}" "$@")
  for p in "${apt_req[@]}"; do log "MISSING  apt:$p"; MISSING+=("apt:$p"); done

  check_cmd rustup rustup
  check_cmd cargo cargo
  if command -v rustup >/dev/null 2>&1; then
    local tc
    tc="$(rust_version)"
    if rustup run "$tc" rustc --version >/dev/null 2>&1; then
      log "ok       rust toolchain $tc"
      if rustup target list --toolchain "$tc" --installed 2>/dev/null | grep -qx 'x86_64-unknown-freebsd'; then
        log "ok       rust target x86_64-unknown-freebsd"
      else
        log "MISSING  rust target x86_64-unknown-freebsd"; MISSING+=("rust-target-freebsd")
      fi
      if rustup component list --toolchain "$tc" --installed 2>/dev/null | grep -q '^llvm-tools'; then
        log "ok       rust component llvm-tools"
      else
        log "MISSING  rust component llvm-tools"; MISSING+=("rust-llvm-tools")
      fi
      if rustup component list --toolchain "$tc" --installed 2>/dev/null | grep -q '^clippy'; then
        log "ok       rust component clippy"
      else
        log "MISSING  rust component clippy"; MISSING+=("rust-clippy")
      fi
      if rustup component list --toolchain "$tc" --installed 2>/dev/null | grep -q '^rustfmt'; then
        log "ok       rust component rustfmt"
      else
        log "MISSING  rust component rustfmt"; MISSING+=("rust-rustfmt")
      fi
    else
      log "MISSING  rust toolchain $tc"; MISSING+=("rust-toolchain")
    fi
  fi
  if cargo llvm-cov --version >/dev/null 2>&1; then
    log "ok       cargo-llvm-cov"
  else
    log "MISSING  cargo-llvm-cov"; MISSING+=("cargo-llvm-cov")
  fi
  check_cmd bazelisk bazelisk
  check_cmd "bazel (bazelisk)" bazel
  if node_compatible; then
    log "ok       node ($(command -v node))"
  else
    log "MISSING  node (^22.12.0 || ^24.0.0 || >=26.0.0)"; MISSING+=("node")
  fi
  if pnpm_compatible; then
    log "ok       pnpm ($(command -v pnpm))"
  else
    log "MISSING  pnpm $(pinned_pnpm) (package.json packageManager)"; MISSING+=("pnpm")
  fi
  if command -v pwsh >/dev/null 2>&1; then
    log "ok       pwsh (optional; PowerShell tests run)"
  else
    log "optional pwsh (PowerShell tests will be reported as SKIPPED)"
    OPTIONAL_MISSING+=("pwsh")
  fi
}

# ---------------------------------------------------------------------------
# Installers (user scope unless noted).
# ---------------------------------------------------------------------------
install_apt() {
  local pkgs=("$@")
  [[ ${#pkgs[@]} -gt 0 ]] || return 0
  if ! command -v apt-get >/dev/null 2>&1; then
    log "apt-get not available; install manually: ${pkgs[*]}"
    return "$EX_UNAVAILABLE"
  fi
  local manual="sudo apt-get update && sudo apt-get install -y --no-install-recommends ${pkgs[*]}"
  log "installing system packages with sudo apt-get (authorization required): ${pkgs[*]}"
  # Fresh installs often have stale or no package lists (cloud and minimal
  # images ship without them): refresh them first, under the same
  # authorization, or apt cannot locate the packages.
  if ! sudo apt-get update; then
    log "apt-get update failed or authorization was denied (see the apt output above); nothing else was changed"
    log "fix the cause (network, apt sources) and run by hand: $manual"
    return "$EX_UNAVAILABLE"
  fi
  if ! sudo apt-get install -y --no-install-recommends "${pkgs[@]}"; then
    log "apt-get install failed (see the apt output above); nothing else was changed"
    log "fix the cause and run by hand: $manual"
    return "$EX_UNAVAILABLE"
  fi
}

# Every step below stops its function explicitly on failure: these functions
# are called as `install_x || return 69`, and bash disables `set -e` inside a
# function invoked on the left side of `||`, so errexit alone would let an
# unverified download be installed.
install_rust() {
  local tc tmp want
  tc="$(rust_version)"
  if ! command -v rustup >/dev/null 2>&1; then
    tmp="$(mktemp -d)" || return "$EX_UNAVAILABLE"
    download "${RUSTUP_BASE_URL}/rustup-init" "$tmp/rustup-init" \
      || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    download "${RUSTUP_BASE_URL}/rustup-init.sha256" "$tmp/rustup-init.sha256" \
      || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    want="$(cut -d' ' -f1 < "$tmp/rustup-init.sha256")"
    [[ -n "$want" ]] || { log "empty rustup-init checksum"; rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    verify_sha256 "$tmp/rustup-init" "$want" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    chmod +x "$tmp/rustup-init" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    "$tmp/rustup-init" -y --no-modify-path --profile minimal --default-toolchain "$tc" \
      || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    rm -rf -- "$tmp"
  fi
  # rustup verifies every component against the channel manifest checksums.
  rustup toolchain install "$tc" --profile minimal \
    --component clippy,rustfmt,llvm-tools-preview --target x86_64-unknown-freebsd \
    || return "$EX_UNAVAILABLE"
  if ! cargo llvm-cov --version >/dev/null 2>&1; then
    # crates.io sources are verified by cargo against the index checksums.
    cargo install --locked cargo-llvm-cov || return "$EX_UNAVAILABLE"
  fi
}

install_bazelisk() {
  command -v bazelisk >/dev/null 2>&1 && command -v bazel >/dev/null 2>&1 && return 0
  local tmp
  tmp="$(mktemp -d)" || return "$EX_UNAVAILABLE"
  download "${BAZELISK_URL}" "$tmp/bazelisk" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
  verify_sha256 "$tmp/bazelisk" "$BAZELISK_SHA256" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
  mkdir -p "$LOCAL_BIN" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
  install -m 0755 "$tmp/bazelisk" "$LOCAL_BIN/bazelisk" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
  ln -sfn bazelisk "$LOCAL_BIN/bazel" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
  rm -rf -- "$tmp"
}

install_node() {
  # Ubuntu can supply Node without npm. The local LTS distribution includes
  # npm, which is only needed when installing the pinned pnpm.
  if ! node_compatible || { ! pnpm_compatible && ! npm --version >/dev/null 2>&1; }; then
    local tmp ver file want b
    tmp="$(mktemp -d)" || return "$EX_UNAVAILABLE"
    download "${NODE_DIST_URL}/index.json" "$tmp/index.json" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    # Latest LTS release (first entry whose "lts" field is not false).
    ver="$(grep -o '"version":"v[0-9.]*"[^}]*"lts":"[^"]*"' "$tmp/index.json" | sed -n 1p | sed 's/^"version":"\(v[0-9.]*\)".*/\1/')"
    [[ -n "$ver" ]] || { log "could not determine the Node.js LTS version"; rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    file="node-${ver}-linux-x64.tar.xz"
    download "${NODE_DIST_URL}/${ver}/${file}" "$tmp/$file" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    download "${NODE_DIST_URL}/${ver}/SHASUMS256.txt" "$tmp/SHASUMS256.txt" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    want="$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHASUMS256.txt")"
    [[ -n "$want" ]] || { log "no checksum published for $file"; rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    verify_sha256 "$tmp/$file" "$want" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    rm -rf -- "$NODE_HOME.new"
    mkdir -p "$NODE_HOME.new" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    tar -xJf "$tmp/$file" -C "$NODE_HOME.new" --strip-components=1 \
      || { rm -rf -- "$tmp" "$NODE_HOME.new"; return "$EX_UNAVAILABLE"; }
    rm -rf -- "$NODE_HOME"
    mv -T -- "$NODE_HOME.new" "$NODE_HOME" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    mkdir -p "$LOCAL_BIN" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    for b in node npm npx; do
      ln -sfn "$NODE_HOME/bin/$b" "$LOCAL_BIN/$b" || { rm -rf -- "$tmp"; return "$EX_UNAVAILABLE"; }
    done
    hash -r
    rm -rf -- "$tmp"
    log "installed Node.js $ver in $NODE_HOME"
  fi
  local want_pnpm
  want_pnpm="$(pinned_pnpm)" || { log "package.json has no \"packageManager\": \"pnpm@<version>\""; return "$EX_UNAVAILABLE"; }
  if ! pnpm_compatible; then
    # npm verifies the registry integrity (sha512) of the package tarball.
    npm install --global --prefix "${HOME}/.local" "pnpm@${want_pnpm}" || return "$EX_UNAVAILABLE"
    hash -r
  fi
}

# The pnpm version recorded in package.json ("packageManager": "pnpm@X.Y.Z").
pinned_pnpm() {
  local v
  v="$(sed -n 's/^[[:space:]]*"packageManager":[[:space:]]*"pnpm@\([0-9][0-9.]*\)".*/\1/p' "$ROOT/package.json" 2>/dev/null | sed -n 1p)"
  [[ -n "$v" ]] || return 1
  printf '%s\n' "$v"
}

install_pester() {
  command -v pwsh >/dev/null 2>&1 || return 0
  pwsh -NoProfile -NonInteractive -Command \
    'if (-not (Get-Module -ListAvailable Pester | Where-Object Version -ge "5.0.0")) { Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force -SkipPublisherCheck }' \
    || log "Pester could not be installed; PowerShell tests will be reported as SKIPPED"
}

main() {
  local mode="" scope=build extra=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --check) mode=check ;;
      --install) mode=install ;;
      --with-host)
        scope="build and host"
        # netplan, sysctl, xdg-open and certutil for recovery and browser use.
        extra=("${APT_HOST[@]}" netplan.io procps xdg-utils libnss3-tools) ;;
      --with-gui) ;;
      -h|--help) usage; return 0 ;;
      *) usage >&2; return "$EX_USAGE" ;;
    esac
    shift
  done
  [[ -n "$mode" ]] || { usage >&2; return "$EX_USAGE"; }

  run_checks "${extra[@]}"
  if [[ "$mode" == check ]]; then
    if [[ ${#MISSING[@]} -gt 0 ]]; then
      log "missing required prerequisites: ${MISSING[*]}"
      return "$EX_UNAVAILABLE"
    fi
    log "all required $scope prerequisites are present"
    return 0
  fi

  local apt_pkgs=() m
  for m in "${MISSING[@]}"; do [[ "$m" == apt:* ]] && apt_pkgs+=("${m#apt:}"); done
  install_apt "${apt_pkgs[@]}" || return "$EX_UNAVAILABLE"
  install_rust || return "$EX_UNAVAILABLE"
  install_bazelisk || return "$EX_UNAVAILABLE"
  install_node || return "$EX_UNAVAILABLE"
  install_pester

  run_checks "${extra[@]}"
  if [[ ${#MISSING[@]} -gt 0 ]]; then
    log "still missing after install: ${MISSING[*]}"
    return "$EX_UNAVAILABLE"
  fi
  log "$scope prerequisites installed"
}

# Run only when executed; the test suite sources the file to call the
# installers directly (bazel/tests/prereq_checksum_test.sh).
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
