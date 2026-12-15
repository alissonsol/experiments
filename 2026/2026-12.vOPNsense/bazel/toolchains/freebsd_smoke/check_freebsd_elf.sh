#!/usr/bin/env bash
# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4287b446-5fcb-4066-b64c-08b2ac947355
# Test: the given binary is a 64-bit x86-64 ELF for FreeBSD (EI_OSABI = 9) that
# uses the FreeBSD dynamic linker, i.e. cross-compilation really targeted the guest.
set -euo pipefail
bin="$1"
magic="$(od -An -tx1 -N4 "$bin" | tr -d ' \n')"
class="$(od -An -tu1 -j4 -N1 "$bin" | tr -d ' \n')"
osabi="$(od -An -tu1 -j7 -N1 "$bin" | tr -d ' \n')"
machine="$(od -An -tu2 -j18 -N2 "$bin" | tr -d ' \n')"
[[ "$magic" == "7f454c46" ]] || { echo "not an ELF file: $bin" >&2; exit 1; }
[[ "$class" == "2" ]] || { echo "not ELF64: $bin" >&2; exit 1; }
[[ "$osabi" == "9" ]] || { echo "EI_OSABI=$osabi, expected 9 (FreeBSD): $bin" >&2; exit 1; }
[[ "$machine" == "62" ]] || { echo "e_machine=$machine, expected 62 (x86-64): $bin" >&2; exit 1; }
grep -aq '/libexec/ld-elf.so.1' "$bin" || { echo "FreeBSD interpreter not found: $bin" >&2; exit 1; }
echo "OK: $bin is a FreeBSD x86-64 ELF executable"
