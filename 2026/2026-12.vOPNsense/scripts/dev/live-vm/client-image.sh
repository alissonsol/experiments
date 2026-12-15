#!/usr/bin/env bash
# Requirements: QUAL-001, PRX-001, PRX-002, PRX-003, SEC-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 423073e3-16c3-4029-8c6b-a124bb3cf7fa
# Official Ubuntu 26.04 minimal cloud image for the optional LAN-side QA
# client VM (client.sh; QA harness only, never product code).
#
# Downloaded ONCE on the host from cloud-images.ubuntu.com into
#   ${XDG_CACHE_HOME:-~/.cache}/vopnsense-dev/qa-client/
# and verified there: the SHA256SUMS file's OpenPGP signature against the
# host's Ubuntu cloud image keyring (/usr/share/keyrings/
# ubuntu-cloudimage-keyring.gpg) and the image's SHA-256 against the signed
# SHA256SUMS. One attempt, no retry, no loop. VOP_QA_CLOUDIMAGE_KEYRING
# names another copy of that keyring (for example extracted from the
# distribution's ubuntu-keyring package on a non-Ubuntu host).
#
# Usage: client-image.sh fetch    download and verify (no-op when cached and valid)
#        client-image.sh check    verify the cached image offline, print its path
set -euo pipefail

readonly CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense-dev/qa-client"
readonly BASE="https://cloud-images.ubuntu.com/minimal/releases/resolute/release"
readonly IMAGE="ubuntu-26.04-minimal-cloudimg-amd64.img"
readonly KEYRING="${VOP_QA_CLOUDIMAGE_KEYRING:-/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg}"

log() { printf '[client-image] %s\n' "$*" >&2; }
die() { log "$*"; exit 1; }

get() { # url out: one HTTPS attempt, no partial files
  curl --silent --show-error --fail --location --proto '=https' --tlsv1.2 \
    --connect-timeout 30 --max-time 1800 --output "$2.part" -- "$1" || { rm -f -- "$2.part"; die "download failed: $1"; }
  mv -- "$2.part" "$2"
}

verify() {
  local want actual
  [[ -f "$KEYRING" ]] || die "keyring $KEYRING not found"
  gpgv --keyring "$KEYRING" "$CACHE/SHA256SUMS.gpg" "$CACHE/SHA256SUMS" 2>/dev/null \
    || die "SHA256SUMS: OpenPGP signature does not verify against $KEYRING"
  want="$(awk -v f="*$IMAGE" '$2 == f { print $1 }' "$CACHE/SHA256SUMS")"
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS lists no $IMAGE"
  actual="$(sha256sum -- "$CACHE/$IMAGE" | cut -d' ' -f1)"
  [[ "$actual" == "$want" ]] || die "$IMAGE: SHA-256 $actual does not match the signed $want"
}

case "${1:-}" in
  fetch)
    command -v gpgv >/dev/null || die "gpgv is required"
    if [[ -f "$CACHE/$IMAGE" && -f "$CACHE/SHA256SUMS" && -f "$CACHE/SHA256SUMS.gpg" ]]; then
      verify; log "cached and verified"; printf '%s\n' "$CACHE/$IMAGE"; exit 0
    fi
    install -d -m 0700 "$CACHE"
    log "downloading $BASE/{SHA256SUMS,SHA256SUMS.gpg,$IMAGE} (once)"
    get "$BASE/SHA256SUMS" "$CACHE/SHA256SUMS"
    get "$BASE/SHA256SUMS.gpg" "$CACHE/SHA256SUMS.gpg"
    get "$BASE/$IMAGE" "$CACHE/$IMAGE"
    (verify) || { rm -f -- "$CACHE/$IMAGE"; exit 1; }
    printf '%s\n' "$CACHE/$IMAGE"
    ;;
  check)
    [[ -f "$CACHE/$IMAGE" ]] || die "no cached client image (run: client-image.sh fetch)"
    verify
    printf '%s\n' "$CACHE/$IMAGE"
    ;;
  *) die "usage: client-image.sh fetch | check" ;;
esac
