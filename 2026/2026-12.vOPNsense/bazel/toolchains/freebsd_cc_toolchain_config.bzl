# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42b3a168-4b7e-435b-8619-397fce2b4a66
"""cc_toolchain_config for cross-compiling to x86_64-unknown-freebsd<major>.

Uses the host clang/lld (see host_clang.bzl) with --target and the sysroot
extracted from the official base.txz (see freebsd_sysroot.bzl). rules_rust uses
this toolchain as the linker for FreeBSD Rust binaries and hands its compiler
and flags to Cargo build scripts (cc-rs), so bundled C code (SQLite, ring) is
compiled for FreeBSD too.
"""

load("@rules_cc//cc:action_names.bzl", "ACTION_NAMES")
load(
    "@rules_cc//cc:cc_toolchain_config_lib.bzl",
    "feature",
    "flag_group",
    "flag_set",
    "tool_path",
    "with_feature_set",
)
load("@rules_cc//cc/common:cc_common.bzl", "cc_common")
load("@rules_cc//cc/toolchains:cc_toolchain_config_info.bzl", "CcToolchainConfigInfo")

_COMPILE_ACTIONS = [
    ACTION_NAMES.assemble,
    ACTION_NAMES.preprocess_assemble,
    ACTION_NAMES.c_compile,
    ACTION_NAMES.cpp_compile,
    ACTION_NAMES.cpp_header_parsing,
    ACTION_NAMES.cpp_module_compile,
    ACTION_NAMES.cpp_module_codegen,
    ACTION_NAMES.linkstamp_compile,
]

_LINK_ACTIONS = [
    ACTION_NAMES.cpp_link_executable,
    ACTION_NAMES.cpp_link_dynamic_library,
    ACTION_NAMES.cpp_link_nodeps_dynamic_library,
]

def _impl(ctx):
    target = "x86_64-unknown-freebsd" + ctx.attr.freebsd_major
    sysroot = ctx.file.sysroot_marker.dirname

    target_flags = feature(
        name = "freebsd_target_flags",
        enabled = True,
        flag_sets = [
            flag_set(
                actions = _COMPILE_ACTIONS,
                flag_groups = [flag_group(flags = [
                    "--target=" + target,
                    "-no-canonical-prefixes",
                    "-fstack-protector-strong",
                    "-fno-omit-frame-pointer",
                    "-Wall",
                    # Reproducibility.
                    "-Wno-builtin-macro-redefined",
                    "-D__DATE__=\"redacted\"",
                    "-D__TIMESTAMP__=\"redacted\"",
                    "-D__TIME__=\"redacted\"",
                ])],
            ),
            flag_set(
                actions = _LINK_ACTIONS,
                flag_groups = [flag_group(flags = [
                    "--target=" + target,
                    "--ld-path=" + ctx.attr.lld,
                    "-no-canonical-prefixes",
                    "-Wl,-z,relro,-z,now",
                ])],
            ),
        ],
    )

    opt = feature(name = "opt")
    dbg = feature(name = "dbg")
    fastbuild = feature(name = "fastbuild")

    mode_flags = feature(
        name = "compilation_mode_flags",
        enabled = True,
        flag_sets = [
            flag_set(
                actions = _COMPILE_ACTIONS,
                flag_groups = [flag_group(flags = ["-O2", "-DNDEBUG", "-ffunction-sections", "-fdata-sections"])],
                with_features = [with_feature_set(features = ["opt"])],
            ),
            flag_set(
                actions = _COMPILE_ACTIONS,
                flag_groups = [flag_group(flags = ["-g", "-O0"])],
                with_features = [with_feature_set(features = ["dbg"])],
            ),
            flag_set(
                actions = _LINK_ACTIONS,
                flag_groups = [flag_group(flags = ["-Wl,--gc-sections"])],
                with_features = [with_feature_set(features = ["opt"])],
            ),
        ],
    )

    supports_pic = feature(name = "supports_pic", enabled = True)
    supports_dynamic_linker = feature(name = "supports_dynamic_linker", enabled = True)

    tool_paths = [
        tool_path(name = "gcc", path = ctx.attr.clang),
        tool_path(name = "cpp", path = ctx.attr.clang),
        tool_path(name = "ld", path = ctx.attr.lld),
        tool_path(name = "ar", path = ctx.attr.ar),
        tool_path(name = "nm", path = ctx.attr.nm),
        tool_path(name = "objcopy", path = ctx.attr.objcopy),
        tool_path(name = "objdump", path = "/usr/bin/objdump"),
        tool_path(name = "strip", path = ctx.attr.strip),
        tool_path(name = "gcov", path = "/usr/bin/false"),
    ]

    builtin_includes = ["%sysroot%/usr/include"]
    if ctx.attr.resource_dir:
        builtin_includes = [
            ctx.attr.resource_dir + "/include",
            ctx.attr.resource_dir + "/share",
        ] + builtin_includes

    return cc_common.create_cc_toolchain_config_info(
        ctx = ctx,
        features = [
            target_flags,
            mode_flags,
            opt,
            dbg,
            fastbuild,
            supports_pic,
            supports_dynamic_linker,
        ],
        cxx_builtin_include_directories = builtin_includes,
        toolchain_identifier = "freebsd" + ctx.attr.freebsd_major + "-x86_64-clang",
        host_system_name = "x86_64-unknown-linux-gnu",
        target_system_name = target,
        target_cpu = "x86_64",
        target_libc = "freebsd",
        compiler = "clang",
        abi_version = "freebsd" + ctx.attr.freebsd_major,
        abi_libc_version = "freebsd" + ctx.attr.freebsd_major,
        tool_paths = tool_paths,
        builtin_sysroot = sysroot,
    )

freebsd_cc_toolchain_config = rule(
    implementation = _impl,
    attrs = {
        "ar": attr.string(mandatory = True),
        "clang": attr.string(mandatory = True),
        "freebsd_major": attr.string(mandatory = True),
        "lld": attr.string(mandatory = True),
        "nm": attr.string(mandatory = True),
        "objcopy": attr.string(mandatory = True),
        "resource_dir": attr.string(default = ""),
        "strip": attr.string(mandatory = True),
        "sysroot_marker": attr.label(mandatory = True, allow_single_file = True),
    },
    provides = [CcToolchainConfigInfo],
)
