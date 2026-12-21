#!/usr/bin/env bash
# Requirements: AV-001, PRE-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 423a3263-ceb1-40dd-a247-748bb0eeb02a
set -euo pipefail
umask 077
export LC_ALL=C
bin=/usr/bin
auth=sudo
source_dir=
usage() {
  cat <<'USAGE'
Usage: scripts/host/prepare-antivirus.sh [--pkexec] [--from DIR]

Run as a regular user before activation. Download official ClamAV databases
once with freshclam, or supply main.cvd, daily.cvd and bytecode.cvd in DIR.
Verify all signatures with sigtool before installing the seed. Only the
final copy needs authentication. Use --pkexec for a desktop prompt.
USAGE
}
if [[ ${1:-} == --pkexec ]]; then auth=pkexec; shift; fi
case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --from) [[ $# == 2 && -d $2 ]] || { usage >&2; exit 64; }; source_dir=$2 ;;
  *) (( $# == 0 )) || { usage >&2; exit 64; } ;;
esac
(( EUID != 0 )) || { echo 'Run without sudo.' >&2; exit 77; }
[[ -x $bin/sigtool ]] || { echo 'Install sigtool (Ubuntu package clamav).' >&2; exit 69; }

work="$(mktemp -d /tmp/vop-clamav.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
names=(main.cvd daily.cvd bytecode.cvd)
if [[ -n $source_dir ]]; then
  for name in "${names[@]}"; do
    file="$source_dir/$name"
    [[ -f $file && ! -L $file ]] || { echo "Expected regular file $file" >&2; exit 66; }
    cp -- "$file" "$work/$name"
  done
else
  [[ -x $bin/freshclam ]] || { echo 'Install clamav-freshclam or use --from DIR.' >&2; exit 69; }
  # Retain FreshClam's client identity and CDN cooldown across invocations.
  cache="${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense/freshclam"
  mkdir -p -- "$cache"
  exec 9>"$cache/lock"
  flock -n 9 || { echo 'A database download is already running.' >&2; exit 75; }
  if [[ -f $cache/freshclam.dat ]]; then cp -- "$cache/freshclam.dat" "$work/"; fi
  cat > "$work/freshclam.conf" <<'CONF'
DatabaseMirror database.clamav.net
MaxAttempts 1
ScriptedUpdates no
TestDatabases yes
CONF
  rc=0
  "$bin/freshclam" --config-file="$work/freshclam.conf" --datadir="$work" || rc=$?
  if [[ -f $work/freshclam.dat ]]; then mv -fT -- "$work/freshclam.dat" "$cache/freshclam.dat"; fi
  if (( rc != 0 )); then
    echo 'Download failed. Respect any FreshClam cooldown or use --from DIR.' >&2
    exit "$rc"
  fi
fi

files=()
for name in "${names[@]}"; do
  file="$work/$name"
  if [[ ! -s $file || -L $file ]] || ! "$bin/sigtool" --info "$file" 2>&1 | grep -Ex 'Verification OK\.?[[:space:]]*' >/dev/null; then
    echo "Signature verification failed for $name" >&2
    exit 65
  fi
  files+=("$file")
done
"$auth" /usr/bin/install -D -m 0644 -t /var/lib/vopnsense/clamav-seed "${files[@]}"
