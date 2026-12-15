#!/usr/bin/env bash
# Requirements: QUAL-001, FG-03, FG-04, AV-001, AV-002, SEC-001, SEC-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42a0d28e-6644-4d46-b30c-50b5fed69cc0
# Optional real inspection content for the live QA guest (QA harness only,
# never product code): the ClamAV signature databases (main, daily and
# bytecode .cvd from the official ClamAV CDN) and the Emerging Threats Open
# rule set for Suricata 8 (rules.emergingthreats.net). The QA guest has no
# Internet, so freshclam and OPNsense's rule download cannot run there.
#
# Content is downloaded ONCE on the host into
#   ${XDG_CACHE_HOME:-~/.cache}/vopnsense-dev/qa-content/{clamav,ids}/
# and verified there; vop-live-vm copies it to the guest over the isolated
# management network (run.sh with VOP_QA_CONTENT=1), where the CVD digital
# signatures are verified again with the guest's own `sigtool --info`.
#
# Download providers' terms: one download per file, cached; never in a loop
# and never retried automatically. ClamAV's CDN serves freshclam-compatible
# clients only and rate-limits whole-CVD downloads (HTTP 429 means: wait,
# do not retry), so the request carries a freshclam-style User-Agent with a
# random per-cache UUID (no user or host data).
#
# Rate guard: the time of every download attempt is recorded per kind
# ($CACHE/.attempt-<kind>: "attempt <epoch>" written before the first
# request, "ok <epoch>" once the set is verified). Within 24 h of an attempt
# that did not end in "ok" (HTTP 429, network error, failed verification),
# both `fetch` and `refresh` refuse to download again unless
# VOP_QA_CONTENT_FORCE=1; `refresh` is also refused within 24 h of the last
# successful download (no override). `refresh` downloads into
# $CACHE/<kind>.new, verifies there and only then swaps it in, so a failed
# refresh keeps the cached set.
#
# Verification on the host:
#   * CVD: the 512-byte header (ClamAV-VDB:time:version:sigs:flevel:md5:
#     dsig:builder:stime), the MD5 of the signed archive against the header,
#     and `sigtool --info` (digital signature) when sigtool is installed on
#     the host; the guest always runs `sigtool --info` before installing;
#   * ET Open: the MD5 published next to the archive
#     (emerging.rules.tar.gz.md5), and the archive lists rules/*.rules.
#
# Usage: qa-content.sh fetch [clamav] [ids]   download what is not cached yet
#        qa-content.sh refresh clamav|ids     re-download (refused within 24 h)
#        qa-content.sh check                  verify the cache, print the manifest (offline)
#        qa-content.sh path                   print the cache directory
# Environment: VOP_QA_CLAMAV_UA_VERSION (ClamAV version in the User-Agent,
#              default 1.5.5, the guest's clamav), VOP_QA_ET_SURICATA
#              (ET Open Suricata directory version, default 8.0.0),
#              VOP_QA_CONTENT_FORCE=1 (allow a new attempt within 24 h of a
#              failed one; use only after the cause, e.g. a 429, has passed).
set -euo pipefail

readonly CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense-dev/qa-content"
readonly CLAMAV_URL="https://database.clamav.net"
readonly CLAMAV_FILES=(main.cvd daily.cvd bytecode.cvd)
readonly ET_URL="https://rules.emergingthreats.net/open"
readonly ET_FILE="emerging.rules.tar.gz"
readonly MIN_REFRESH_SECS=86400
readonly FORCE="${VOP_QA_CONTENT_FORCE:-0}"

log() { printf '[qa-content] %s\n' "$*" >&2; }
die() { log "$*"; exit 1; }

need() {
  local c
  for c in "$@"; do command -v "$c" >/dev/null || die "$c is required"; done
}

# client_uuid: a random UUID kept with the cache (the freshclam UUID field).
client_uuid() {
  local f="$CACHE/client-uuid"
  if [[ ! -s "$f" ]]; then
    install -d -m 0700 "$CACHE"
    tr -d '\n' </proc/sys/kernel/random/uuid >"$f"
  fi
  cat -- "$f"
}

# download URL OUT UA: one attempt, HTTPS only, no retry; refuses partial files.
download() {
  local url="$1" out="$2" ua="$3" code
  code="$(curl --silent --show-error --location --proto '=https' --tlsv1.2 \
    --connect-timeout 30 --max-time 1800 --user-agent "$ua" \
    --output "$out.part" --write-out '%{http_code}' -- "$url")" || {
    rm -f -- "$out.part"; die "download failed: $url"; }
  if [[ "$code" != 200 ]]; then
    rm -f -- "$out.part"
    [[ "$code" == 429 ]] && die "$url: HTTP 429 (rate limited by the provider); not retrying, try again later"
    die "$url: HTTP $code"
  fi
  mv -- "$out.part" "$out"
}

# cvd_check FILE: header fields and MD5 of the signed archive; prints the
# header version. sigtool (digital signature) when available on the host.
cvd_check() {
  local f="$1" header magic version md5 actual
  header="$(head -c 512 -- "$f" | tr -d '\0' | sed 's/ *$//')"
  IFS=: read -r magic _ version _ _ md5 _ <<<"$header"
  [[ "$magic" == "ClamAV-VDB" ]] || die "$f: not a CVD (header '$magic')"
  [[ "$version" =~ ^[0-9]+$ ]] || die "$f: bad CVD version '$version'"
  [[ "$md5" =~ ^[0-9a-f]{32}$ ]] || die "$f: bad CVD MD5 field"
  actual="$(tail -c +513 -- "$f" | md5sum | cut -d' ' -f1)"
  [[ "$actual" == "$md5" ]] || die "$f: MD5 of the archive ($actual) does not match its header ($md5)"
  if command -v sigtool >/dev/null; then
    sigtool --info "$f" | grep -q 'Verification OK' || die "$f: sigtool --info did not verify the digital signature"
  fi
  printf '%s\n' "$version"
}

# et_check FILE MD5FILE: the published MD5 and the rule files in the archive.
et_check() {
  local f="$1" md5file="$2" want actual n
  want="$(grep -oE '[0-9a-f]{32}' -- "$md5file" | head -n 1)"
  [[ -n "$want" ]] || die "$md5file: no MD5"
  actual="$(md5sum -- "$f" | cut -d' ' -f1)"
  [[ "$actual" == "$want" ]] || die "$f: MD5 $actual does not match the published $want"
  n="$(tar -tzf "$f" | grep -cE '^rules/[A-Za-z0-9._-]+\.rules$' || true)"
  [[ "$n" -gt 0 ]] || die "$f: no rules/*.rules in the archive"
  printf '%s\n' "$n"
}

# stamp KIND STATE: records a download attempt ("attempt") or its verified
# success ("ok") with the current time.
stamp() {
  install -d -m 0700 "$CACHE"
  printf '%s %s\n' "$2" "$(date +%s)" >"$CACHE/.attempt-$1"
}

# last_attempt KIND: prints "<state> <age seconds>" of the last recorded
# attempt, or nothing.
last_attempt() {
  local f="$CACHE/.attempt-$1" state="" when=""
  [[ -f "$f" ]] || return 0
  read -r state when <"$f" || true
  [[ "$when" =~ ^[0-9]+$ ]] || when=0
  printf '%s %s\n' "${state:-attempt}" "$(( $(date +%s) - when ))"
}

# attempt_guard KIND: refuses a download within 24 h of an attempt that did
# not succeed (VOP_QA_CONTENT_FORCE=1 overrides).
attempt_guard() {
  local kind="$1" state age
  read -r state age <<<"$(last_attempt "$kind")" || true
  [[ -n "${state:-}" && "$state" != ok && ${age:-0} -lt $MIN_REFRESH_SECS ]] || return 0
  if [[ "$FORCE" == 1 ]]; then
    log "the last $kind download attempt failed $age s ago; VOP_QA_CONTENT_FORCE=1: trying once more"
    return 0
  fi
  die "the last $kind download attempt failed $age s ago (HTTP 429, network or verification); not retrying within 24 h (VOP_QA_CONTENT_FORCE=1 overrides)"
}

manifest_line() { # kind file note
  local kind="$1" file="$2" note="$3" p="$CACHE/$1/$2"
  printf '%s %s %s %s %s %s\n' "$kind" "$file" "$(sha256sum -- "$p" | cut -d' ' -f1)" \
    "$(stat -c %s -- "$p")" "$(date -u +%Y-%m-%dT%H:%M:%SZ -r "$p")" "$note"
}

write_manifest() {
  local tmp="$CACHE/manifest.txt.tmp" f v n
  {
    echo "# kind file sha256 size fetched_utc note (qa-content.sh; QA harness only)"
    if [[ -d "$CACHE/clamav" ]]; then
      for f in "${CLAMAV_FILES[@]}"; do
        [[ -f "$CACHE/clamav/$f" ]] || continue
        v="$(cvd_check "$CACHE/clamav/$f")"
        manifest_line clamav "$f" "cvd-version=$v"
      done
    fi
    if [[ -f "$CACHE/ids/$ET_FILE" ]]; then
      n="$(et_check "$CACHE/ids/$ET_FILE" "$CACHE/ids/$ET_FILE.md5")"
      manifest_line ids "$ET_FILE" "et-open-rule-files=$n"
    fi
  } >"$tmp"
  mv -- "$tmp" "$CACHE/manifest.txt"
}

# fetch_clamav [DIR]: downloads the databases missing in DIR (default the cache).
fetch_clamav() {
  local dir="${1:-$CACHE/clamav}" ua f missing=()
  for f in "${CLAMAV_FILES[@]}"; do [[ -f "$dir/$f" ]] || missing+=("$f"); done
  if [[ ${#missing[@]} -eq 0 ]]; then log "ClamAV databases already cached"; return; fi
  attempt_guard clamav
  install -d -m 0755 "$dir"
  ua="ClamAV/${VOP_QA_CLAMAV_UA_VERSION:-1.5.5} (OS: linux-gnu, ARCH: x86_64, CPU: x86_64, UUID: $(client_uuid))"
  stamp clamav attempt
  for f in "${missing[@]}"; do
    log "downloading $CLAMAV_URL/$f (once)"
    download "$CLAMAV_URL/$f" "$dir/$f" "$ua"
    # A subshell: die must not skip the removal of a file that failed.
    (cvd_check "$dir/$f" >/dev/null) || { rm -f -- "$dir/$f"; exit 1; }
  done
  stamp clamav ok
}

# fetch_ids [DIR]: downloads the ET Open rule set into DIR (default the cache).
fetch_ids() {
  local dir="${1:-$CACHE/ids}" base ua
  if [[ -f "$dir/$ET_FILE" && -f "$dir/$ET_FILE.md5" ]]; then log "ET Open rules already cached"; return; fi
  attempt_guard ids
  install -d -m 0755 "$dir"
  base="$ET_URL/suricata-${VOP_QA_ET_SURICATA:-8.0.0}"
  ua="vOPNsense-QA/1 (one-time offline test content)"
  stamp ids attempt
  log "downloading $base/$ET_FILE and its MD5 (once)"
  download "$base/$ET_FILE.md5" "$dir/$ET_FILE.md5" "$ua"
  download "$base/$ET_FILE" "$dir/$ET_FILE" "$ua"
  (et_check "$dir/$ET_FILE" "$dir/$ET_FILE.md5" >/dev/null) || { rm -f -- "$dir/$ET_FILE" "$dir/$ET_FILE.md5"; exit 1; }
  stamp ids ok
}

# refresh KIND: a new set into $CACHE/KIND.new, swapped in only once verified.
refresh() {
  local kind="$1" dir="$CACHE/$1" new="$CACHE/$1.new" old="$CACHE/$1.old" state age
  [[ "$kind" == clamav || "$kind" == ids ]] || die "refresh: clamav or ids"
  read -r state age <<<"$(last_attempt "$kind")" || true
  if [[ -z "${state:-}" && -d "$dir" ]]; then
    # Cache from before the attempt stamps: its directory time.
    state=ok
    age=$(( $(date +%s) - $(stat -c %Y -- "$dir") ))
  fi
  if [[ "${state:-}" == ok && ${age:-0} -lt $MIN_REFRESH_SECS ]]; then
    die "$kind content is $age s old; refresh is allowed once per 24 h"
  fi
  rm -rf -- "$new"
  "fetch_$kind" "$new"
  rm -rf -- "$old"
  if [[ -d "$dir" ]]; then mv -- "$dir" "$old"; fi
  mv -- "$new" "$dir"
  rm -rf -- "$old"
  log "$kind content refreshed"
}

main() {
  local cmd="${1:-}" what=()
  [[ $# -gt 0 ]] && shift
  case "$cmd" in
    fetch)
      need curl md5sum sha256sum tar
      what=("$@"); [[ ${#what[@]} -gt 0 ]] || what=(clamav ids)
      local w
      for w in "${what[@]}"; do
        case "$w" in
          clamav) fetch_clamav "$CACHE/clamav" ;;
          ids) fetch_ids "$CACHE/ids" ;;
          *) die "fetch: unknown content '$w' (clamav, ids)" ;;
        esac
      done
      write_manifest
      cat -- "$CACHE/manifest.txt"
      ;;
    refresh)
      need curl md5sum sha256sum tar
      [[ $# -eq 1 ]] || die "refresh: clamav or ids"
      refresh "$1"
      write_manifest
      cat -- "$CACHE/manifest.txt"
      ;;
    check)
      need md5sum sha256sum tar
      [[ -d "$CACHE" ]] || die "no QA content cached in $CACHE (run: qa-content.sh fetch)"
      write_manifest
      grep -q '^[a-z]' "$CACHE/manifest.txt" || die "the QA content cache is empty"
      cat -- "$CACHE/manifest.txt"
      ;;
    path) printf '%s\n' "$CACHE" ;;
    *) die "usage: qa-content.sh fetch [clamav] [ids] | refresh clamav|ids | check | path" ;;
  esac
}

main "$@"
