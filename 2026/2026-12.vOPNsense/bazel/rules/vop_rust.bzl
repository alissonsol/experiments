# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42a240c5-3abb-456c-8f48-903eb8e8214c
"""vOPNsense Rust macros: vop_rust_library / vop_rust_binary / vop_rust_test and
the per-crate composite vop_rust_crate.

All targets:
  * take third-party dependencies from the Cargo workspace through
    all_crate_deps() (crate_universe), so BUILD files do not list crates;
  * glob their sources (src/**/*.rs), so adding modules needs no BUILD change;
  * apply the workspace lint policy (-D warnings, unsafe_code and
    unused_must_use denied; local #[allow(unsafe_code)] stays possible);
  * get generous compile_data: the crate's own non-Rust files plus the
    packaging tree (templates included with include_str!) and migrations.

vop_rust_crate also creates, when the matching sources exist:
  :lib                 rust_library (src/lib.rs)
  :<package_name>      rust_binary   (src/main.rs)
  :<bin>               rust_binary   (src/bin/<bin>.rs or src/bin/<bin>/main.rs)
  :<bin>_freebsd       FreeBSD (x86_64-unknown-freebsd) variant, for guest crates
  :bins, :freebsd_bins filegroups of the binaries above (used by //:release)
  :lib_test, :<bin>_test   unit tests (#[cfg(test)] in the crate)
  :itest_<stem>        Cargo-style integration tests (tests/<stem>.rs)
  :req_header_test     every .rs file starts with "//! Requirements:"
  :tests               test_suite of the above (aggregated by //:all_tests)
"""

load("@crates//:defs.bzl", "all_crate_deps")
load("@rules_rust//rust:defs.bzl", "rust_binary", "rust_library", "rust_test")
load("@rules_shell//shell:sh_test.bzl", "sh_test")
load("@vop_workspace_info//:defs.bzl", "WORKSPACE_ROOT")
load("//bazel/dependencies:versions.bzl", "RUST_EDITION", "VOP_VERSION")

# Workspace lint policy ([workspace.lints] in Cargo.toml, design 3.2).
VOP_RUSTC_FLAGS = [
    "-Dwarnings",
    "-Dunsafe_code",
    "-Dunused_must_use",
]

# Shared files crates may embed at compile time (include_str!/include_bytes!).
VOP_COMMON_COMPILE_DATA = [
    "//:packaging_files",
]

# Files tests may read at run time, in addition to compile data.
VOP_COMMON_TEST_DATA = [
    "//:packaging_files",
    "//:docs_files",
    "//:scripts_files",
    "//tests:fixtures",
]

# Environment for test processes under Bazel. Tests run with the runfiles
# root as working directory; rules_rust sets CARGO_MANIFEST_DIR at run time to
# the package path relative to it. insta resolves snapshots from file!(),
# which is workspace-relative, so the workspace root is the working directory.
VOP_TEST_ENV = {
    "INSTA_UPDATE": "no",
    "INSTA_WORKSPACE_ROOT": ".",
    "RUST_BACKTRACE": "1",
}

FREEBSD_PLATFORM = "//bazel/platforms:freebsd_x86_64"

_NON_RUST_CRATE_FILES = [
    "Cargo.toml",
    "README.md",
    "src/**",
    "migrations/**",
    "templates/**",
    "assets/**",
    "resources/**",
    "sql/**",
]

def _crate_files(exclude_rs = True):
    return native.glob(
        _NON_RUST_CRATE_FILES,
        exclude = ["**/*.rs"] if exclude_rs else [],
        allow_empty = True,
    )

def _lib_srcs():
    return native.glob(
        ["src/**/*.rs"],
        exclude = ["src/main.rs", "src/bin/**"],
        allow_empty = True,
    )

def _test_manifest_dir():
    # Tests often locate fixtures with env!("CARGO_MANIFEST_DIR"), absolute at
    # compile time under Cargo. rules_rust's default is the per-action sandbox,
    # which is gone when the test runs, so use the package's source directory
    # as Cargo does (see workspace_info.bzl). The run-time variable stays the
    # runfiles-relative path set by rules_rust.
    return {"CARGO_MANIFEST_DIR": WORKSPACE_ROOT + "/" + native.package_name()}

def _pkg_env(package_name):
    # rules_rust derives CARGO_PKG_NAME from the target name; keep Cargo's value.
    return {"CARGO_PKG_NAME": package_name}

def vop_rust_library(
        name,
        crate_name,
        package_name,
        srcs = None,
        deps = [],
        proc_macro_deps = [],
        compile_data = [],
        rustc_env = {},
        rustc_flags = [],
        crate_features = [],
        visibility = ["//visibility:public"],
        **kwargs):
    """rust_library with workspace crate deps, lint policy and compile data."""
    rust_library(
        name = name,
        crate_name = crate_name,
        srcs = srcs if srcs != None else _lib_srcs(),
        crate_root = "src/lib.rs",
        edition = RUST_EDITION,
        version = VOP_VERSION,
        deps = deps + all_crate_deps(normal = True),
        proc_macro_deps = proc_macro_deps + all_crate_deps(proc_macro = True),
        compile_data = compile_data + _crate_files() + VOP_COMMON_COMPILE_DATA,
        rustc_env = _pkg_env(package_name) | rustc_env,
        rustc_flags = VOP_RUSTC_FLAGS + rustc_flags,
        crate_features = crate_features,
        visibility = visibility,
        **kwargs
    )

def vop_rust_binary(
        name,
        crate_root,
        package_name,
        crate_name = None,
        bin_name = None,
        lib = None,
        deps = [],
        proc_macro_deps = [],
        compile_data = [],
        rustc_env = {},
        rustc_flags = [],
        crate_features = [],
        platform = None,
        visibility = ["//visibility:public"],
        **kwargs):
    """rust_binary; `lib` is the crate's own library (Cargo links it implicitly)."""
    rust_binary(
        name = name,
        crate_name = crate_name or name.replace("-", "_"),
        srcs = native.glob(["src/**/*.rs"]),
        crate_root = crate_root,
        edition = RUST_EDITION,
        version = VOP_VERSION,
        deps = ([lib] if lib else []) + deps + all_crate_deps(normal = True),
        proc_macro_deps = proc_macro_deps + all_crate_deps(proc_macro = True),
        compile_data = compile_data + _crate_files() + VOP_COMMON_COMPILE_DATA,
        rustc_env = _pkg_env(package_name) | {"CARGO_BIN_NAME": bin_name or name} | rustc_env,
        rustc_flags = VOP_RUSTC_FLAGS + rustc_flags,
        crate_features = crate_features,
        platform = platform,
        visibility = visibility,
        **kwargs
    )

def vop_rust_test(
        name,
        package_name,
        crate = None,
        srcs = None,
        crate_root = None,
        deps = [],
        proc_macro_deps = [],
        compile_data = [],
        data = [],
        env = {},
        rustc_env = {},
        rustc_flags = [],
        crate_features = [],
        tags = [],
        **kwargs):
    """rust_test (unit tests via `crate`, or integration tests via srcs)."""
    extra = {}
    if crate:
        extra["crate"] = crate
    else:
        extra["srcs"] = srcs
        extra["crate_root"] = crate_root
    rust_test(
        name = name,
        edition = RUST_EDITION,
        version = VOP_VERSION,
        deps = deps + all_crate_deps(normal = True, normal_dev = True),
        proc_macro_deps = proc_macro_deps + all_crate_deps(proc_macro = True, proc_macro_dev = True),
        compile_data = compile_data + _crate_files() + _test_files() + VOP_COMMON_COMPILE_DATA + ["//tests:fixtures"],
        data = data + _crate_files() + _test_files() + VOP_COMMON_TEST_DATA,
        env = VOP_TEST_ENV | env,
        rustc_env = _pkg_env(package_name) | _test_manifest_dir() | rustc_env,
        rustc_flags = VOP_RUSTC_FLAGS + rustc_flags,
        crate_features = crate_features,
        tags = tags,
        **(extra | kwargs)
    )

def _test_files():
    """Non-Rust test inputs (include_str! at compile time or read at run time)."""
    return native.glob(
        ["tests/**", "fixtures/**", "testdata/**"],
        exclude = ["**/*.rs", "BUILD.bazel"],
        allow_empty = True,
    )

def _bin_roots():
    """Returns {bin_name: crate_root} for src/bin/*.rs and src/bin/*/main.rs."""
    roots = {}
    for f in native.glob(["src/bin/*.rs"], allow_empty = True):
        roots[f[len("src/bin/"):-len(".rs")]] = f
    for f in native.glob(["src/bin/*/main.rs"], allow_empty = True):
        roots[f[len("src/bin/"):-len("/main.rs")]] = f
    return roots

def vop_rust_crate(
        package_name,
        crate_name = None,
        deps = [],
        dev_deps = [],
        proc_macro_deps = [],
        compile_data = [],
        test_data = [],
        test_env = {},
        rustc_env = {},
        crate_features = [],
        freebsd = False,
        itest_tags = [],
        test_tags = [],
        bin_visibility = ["//visibility:public"]):
    """Declares every target of one Cargo package (see module docstring).

    Args:
      package_name: Cargo package name (also the name of the src/main.rs binary).
      crate_name: library crate name ([lib] name); default package_name with '_'.
      deps: Bazel labels of workspace (path) dependencies, e.g. //shared/domain:lib.
      dev_deps: extra Bazel labels for tests only.
      proc_macro_deps: extra proc-macro labels (crates.io ones are automatic).
      compile_data: extra compile-time files.
      test_data: extra run-time files for tests.
      test_env: extra environment for tests.
      rustc_env: extra rustc environment.
      crate_features: Cargo features to enable.
      freebsd: also build every binary for x86_64-unknown-freebsd (guest crates).
      itest_tags: tags for tests/*.rs integration tests (e.g. ["manual"]).
      test_tags: tags for unit tests.
      bin_visibility: visibility of binaries.
    """
    crate_name = crate_name or package_name.replace("-", "_")
    has_lib = len(native.glob(["src/lib.rs"], allow_empty = True)) > 0
    has_main = len(native.glob(["src/main.rs"], allow_empty = True)) > 0
    lib = ":lib" if has_lib else None
    common = dict(
        package_name = package_name,
        proc_macro_deps = proc_macro_deps,
        compile_data = compile_data,
        rustc_env = rustc_env,
        crate_features = crate_features,
    )
    tests = []

    if has_lib:
        vop_rust_library(
            name = "lib",
            crate_name = crate_name,
            deps = deps,
            **common
        )
        vop_rust_test(
            name = "lib_test",
            crate = ":lib",
            deps = dev_deps,
            data = test_data,
            env = test_env,
            tags = test_tags,
            **common
        )
        tests.append(":lib_test")

    binaries = {}
    if has_main:
        binaries[package_name] = "src/main.rs"
    binaries.update(_bin_roots())

    bin_env = {}
    for bin_name, root in binaries.items():
        vop_rust_binary(
            name = bin_name,
            crate_root = root,
            lib = lib,
            deps = deps,
            visibility = bin_visibility,
            **common
        )
        if freebsd:
            vop_rust_binary(
                name = bin_name + "_freebsd",
                crate_name = bin_name.replace("-", "_"),
                bin_name = bin_name,
                crate_root = root,
                lib = lib,
                deps = deps,
                platform = FREEBSD_PLATFORM,
                visibility = bin_visibility,
                **common
            )
        vop_rust_test(
            name = bin_name + "_test",
            crate = ":" + bin_name,
            deps = dev_deps,
            data = test_data,
            env = test_env,
            tags = test_tags,
            **common
        )
        tests.append(":" + bin_name + "_test")
        bin_env["CARGO_BIN_EXE_" + bin_name] = "$(rootpath :%s)" % bin_name

    # Linux binaries of this package, for //:release (bin/).
    native.filegroup(
        name = "bins",
        srcs = [":" + b for b in binaries],
        visibility = ["//visibility:public"],
    )
    if freebsd:
        native.filegroup(
            name = "freebsd_bins",
            srcs = [":" + b + "_freebsd" for b in binaries],
            visibility = ["//visibility:public"],
        )

    helper_srcs = native.glob(["tests/**/*.rs"], exclude = ["tests/*.rs"], allow_empty = True)
    for f in native.glob(["tests/*.rs"], allow_empty = True):
        stem = f[len("tests/"):-len(".rs")]
        vop_rust_test(
            name = "itest_" + stem,
            srcs = [f] + helper_srcs,
            crate_root = f,
            deps = ([lib] if lib else []) + deps + dev_deps,
            data = test_data + [":" + b for b in binaries],
            compile_data = compile_data + [":" + b for b in binaries],
            env = test_env,
            package_name = package_name,
            proc_macro_deps = proc_macro_deps,
            rustc_env = rustc_env | bin_env,
            crate_features = crate_features,
            tags = itest_tags,
        )
        if "manual" not in itest_tags:
            tests.append(":itest_" + stem)

    sh_test(
        name = "req_header_test",
        srcs = ["//bazel/rules:req_header_check.sh"],
        args = ["$(rootpaths :rust_sources)"],
        data = [":rust_sources"],
        size = "small",
    )
    # Also usable as compile_data by crates that include another package's
    # module with #[path = "..."].
    native.filegroup(
        name = "rust_sources",
        srcs = native.glob(["src/**/*.rs", "tests/**/*.rs", "benches/**/*.rs", "examples/**/*.rs", "build.rs"], allow_empty = True),
        visibility = ["//visibility:public"],
    )
    tests.append(":req_header_test")

    native.test_suite(
        name = "tests",
        tests = tests,
        visibility = ["//visibility:public"],
    )
