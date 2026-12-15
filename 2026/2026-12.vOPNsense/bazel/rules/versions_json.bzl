# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4256ff05-14cd-49ab-941e-bf91c39bdb5f
"""versions_json: writes versions.json, the exact toolchain/dependency record
shipped in every release (DEV-005 "record exact resolved versions")."""

load(
    "//bazel/dependencies:versions.bzl",
    "BAZEL_VERSION",
    "FREEBSD_BASE_TXZ_SHA256",
    "FREEBSD_BASE_TXZ_URL",
    "FREEBSD_RELEASE",
    "RUST_EDITION",
    "RUST_VERSION",
    "VOP_VERSION",
)

def _versions_json_impl(ctx):
    out = ctx.actions.declare_file(ctx.label.name + ".json")
    static = {
        "product": "vOPNsense",
        "version": VOP_VERSION,
        "bazel": BAZEL_VERSION,
        "rust": RUST_VERSION,
        "rust_edition": RUST_EDITION,
        "freebsd_guest_sysroot": {
            "release": FREEBSD_RELEASE,
            "url": FREEBSD_BASE_TXZ_URL,
            "sha256": FREEBSD_BASE_TXZ_SHA256,
        },
        "rust_targets": ["x86_64-unknown-linux-gnu", "x86_64-unknown-freebsd"],
    }
    lock_args = ctx.actions.args()
    lock_args.add(out)
    lock_args.add(json.encode(static))
    lock_args.add_all(ctx.files.lockfiles)
    ctx.actions.run_shell(
        command = """
set -eu
out="$1"; static="$2"; shift 2
locks=""
sep=""
for f in "$@"; do
  sum=$(sha256sum "$f" | cut -d' ' -f1)
  locks="$locks$sep\\"$(basename "$f")\\":\\"$sum\\""
  sep=","
done
printf '{"build":%s,"lockfiles_sha256":{%s}}\\n' "$static" "$locks" > "$out"
""",
        arguments = [lock_args],
        inputs = ctx.files.lockfiles,
        outputs = [out],
        mnemonic = "VopVersionsJson",
        use_default_shell_env = True,
    )
    return [DefaultInfo(files = depset([out]))]

versions_json = rule(
    implementation = _versions_json_impl,
    attrs = {
        "lockfiles": attr.label_list(allow_files = True, doc = "Lock files whose SHA-256 is recorded."),
    },
)
