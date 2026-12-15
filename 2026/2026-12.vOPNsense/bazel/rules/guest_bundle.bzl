# Requirements: DEV-005, IMG-003
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4284ac0d-16e8-4ddb-a806-712225f0db12
"""guest_bundle: packages the FreeBSD guest binaries (vop-guestd, vop-icapd),
the OPNsense rc.d scripts and templates into
vop-guest-<version>-freebsd<major>-amd64.tar.zst with a SHA-256 manifest.

The binaries must be FreeBSD builds (vop_rust_crate(freebsd = True) creates
`<bin>_freebsd` targets that transition to //bazel/platforms:freebsd_x86_64).
Requires host tar (GNU) and zstd (build prerequisites).
"""

load("//bazel/dependencies:versions.bzl", "FREEBSD_MAJOR", "FREEBSD_RELEASE", "VOP_VERSION")

def _guest_bundle_impl(ctx):
    out = ctx.actions.declare_file(
        "vop-guest-{}-freebsd{}-amd64.tar.zst".format(VOP_VERSION, FREEBSD_MAJOR),
    )
    bins = [f for t in ctx.attr.binaries for f in t[DefaultInfo].files.to_list() if not f.basename.endswith(".dwp")]
    pkg = ctx.files.packaging
    args = ctx.actions.args()
    args.add(out)
    args.add(VOP_VERSION)
    args.add(FREEBSD_RELEASE)
    args.add(FREEBSD_MAJOR)
    args.add("--")
    args.add_all(bins)
    args.add("--")
    args.add_all(pkg)
    ctx.actions.run(
        executable = ctx.executable._script,
        arguments = [args],
        inputs = bins + pkg,
        outputs = [out],
        mnemonic = "VopGuestBundle",
        progress_message = "Packaging OPNsense guest bundle %{output}",
        use_default_shell_env = True,
    )
    return [DefaultInfo(files = depset([out]))]

guest_bundle = rule(
    implementation = _guest_bundle_impl,
    attrs = {
        "binaries": attr.label_list(mandatory = True, doc = "FreeBSD guest binaries."),
        "packaging": attr.label_list(allow_files = True, doc = "Packaging files; packaging/opnsense/** is bundled."),
        "_script": attr.label(
            default = "//bazel/rules:guest_bundle.sh",
            executable = True,
            cfg = "exec",
            allow_single_file = True,
        ),
    },
)
