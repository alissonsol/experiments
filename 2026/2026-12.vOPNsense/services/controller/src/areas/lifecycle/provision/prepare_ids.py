# Requirements: SEC-001, SEC-002, PRE-003
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4271e64b-84e3-4bac-bb83-6016e2b4c13f
"""Convert ET Open's gzip archive on stdin to a restricted guest tar on stdout."""

import gzip
import hashlib
import io
import re
import sys
import tarfile
import zlib

MIB = 1 << 20
# Keep in sync with vop-guestd's ids_rules::is_active_rule.
ACTIVE = re.compile(rb"(?m)^[ \t]*(?:alert|drop|pass|reject(?:src|dst|both)?|config)[ \t]+\S")


class BoundedGzip(gzip.GzipFile):
    def read(self, size=-1):
        remaining = 256 * MIB - self.tell()
        data = super().read(remaining + 1 if size < 0 else min(size, remaining + 1))
        if len(data) > remaining:
            sys.exit("ET Open exceeds the decompressed archive limit")
        return data


class Header(tarfile.TarInfo):
    def _proc_member(self, archive):
        # tarfile consumes extended headers before yielding a member. Bound
        # those reads too, including PAX headers with very many small fields.
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME):
            if not 0 <= self.size <= 8192:
                sys.exit("oversized ET Open extended header")
        elif self.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
            sys.exit("ET Open archive contains a link or special file")
        return super()._proc_member(archive)


def sanitize(expected, names):
    # USTAR can store up to 100 bytes in the basename field.
    basename = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,93}\.rules")
    if not names or not all(basename.fullmatch(n) for n in names):
        sys.exit("invalid ET Open rule allowlist")
    allowed = {"rules/" + n for n in names} | {"rules/version.txt"}
    blob = sys.stdin.buffer.read(32 * MIB + 1)
    if len(blob) > 32 * MIB:
        sys.exit("ET Open download exceeds 32 MiB")
    # The upstream MD5 is a consistency check for the two HTTPS downloads.
    if hashlib.md5(blob, usedforsecurity=False).hexdigest() != expected.lower():
        sys.exit("ET Open MD5 checksum mismatch")

    files = {}
    total = 0
    active = False
    with BoundedGzip(fileobj=io.BytesIO(blob), mode="rb") as raw:
        with tarfile.open(fileobj=raw, mode="r|", tarinfo=Header) as src:
            for i, entry in enumerate(src, 1):
                if i > 4096 or not 0 <= entry.size <= 32 * MIB:
                    sys.exit("ET Open archive member count or size exceeds limit")
                path = entry.name
                if "\\" in path or "\0" in path or any(p in ("", "..") for p in path.split("/")):
                    sys.exit("unsafe ET Open archive path")
                if path not in allowed:
                    continue
                if not entry.isfile() or entry.issparse() or path in files:
                    sys.exit("duplicate or non-regular ET Open rule file")
                if not 0 <= entry.mtime < 8**11:  # USTAR stores 11 octal digits.
                    sys.exit("invalid ET Open rule timestamp")
                total += entry.size
                if total > 128 * MIB:
                    sys.exit("ET Open rules exceed 128 MiB")
                if path == "rules/version.txt" and entry.size > 4096:
                    sys.exit("oversized ET Open version file")
                with src.extractfile(entry) as stream:
                    data = stream.read()
                if not active and path.endswith(".rules") and ACTIVE.search(data):
                    active = True
                files[path] = (int(entry.mtime), data)
        # Enforce the full decompression limit and check the gzip trailer
        # even when the tar end marker appears early.
        while raw.read(64 * 1024):
            pass
    if not active:
        sys.exit("ET Open contains no active enabled rule")

    # Construct every header anew. No upstream owner, mode or PAX metadata
    # reaches the guest. The mtime distinguishes newer online rule downloads.
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.USTAR_FORMAT) as dst:
        for path, (mtime, data) in sorted(files.items()):
            member = tarfile.TarInfo(path)
            member.mode = 0o644
            member.mtime = mtime
            member.size = len(data)
            dst.addfile(member, io.BytesIO(data))


try:
    sanitize(sys.argv[1], sys.argv[2:])
except (OSError, EOFError, ValueError, OverflowError, IndexError, RecursionError,
        tarfile.TarError, zlib.error):
    sys.exit("invalid ET Open archive")
