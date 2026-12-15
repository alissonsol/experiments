<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42872308-c451-4a74-ac38-185e37c33a16 -->
# bazel

Bazel (through Bazelisk) is the authoritative build and test system of
vOPNsense (DEV-005). This folder holds everything Bazel needs besides the root
`MODULE.bazel`, `BUILD.bazel`, `.bazelrc` and `.bazelversion`.

| Path | Content |
|---|---|
| `dependencies/toolchains.MODULE.bazel` | Rust toolchain version + SHA-256s and the FreeBSD sysroot (URL, SHA-256). Included by `MODULE.bazel`; rewritten by `build.sh` in resolve mode. |
| `dependencies/versions.bzl` | The exact version record (product, Bazel, Rust, FreeBSD release, base.txz SHA-256). Rewritten by `build.sh` in resolve mode; shipped as `versions.json`. |
| `platforms/` | `linux_x86_64` (host products) and `freebsd_x86_64` (OPNsense guest products). |
| `toolchains/` | FreeBSD cross C toolchain (`freebsd_x86_64_cc_toolchain`), the `freebsd_sysroot` and `host_clang` repository rules, the Cargo linker wrapper, and `freebsd_smoke/` (permanent cross-compilation smoke test). |
| `rules/` | `vop_rust.bzl` (crate macros), `guest_bundle.bzl`, `versions_json.bzl`, `file_modes.bzl` (0755/0644 release split), `tar_tree.bzl` (tar -> directory, for the Tauri frontend), the `//! Requirements:` header check, the frontend build action. |
| `config/` | Build settings: `--//bazel/config:native_gui`, `--//bazel/config:web_ui`; `:locked` (set by `--config=locked`). |
| `tests/` | Tests of the build tooling (in `//:all_tests`): prerequisite-installer checksum enforcement, release file modes, `tar_tree`. |

## Versions in use

* Bazel **9.3.3** (latest release of the current LTS major, `.bazelversion`).
* Bzlmod modules: `rules_rust` 0.75.0 (with `crate_universe`), `platforms`
  1.1.0, `rules_cc` 0.2.30, `rules_shell` 0.10.0, `rules_pkg` 1.4.0,
  `bazel_skylib` 1.9.2. `MODULE.bazel.lock` is committed.
* Rust **1.100.1**, edition 2024, targets `x86_64-unknown-linux-gnu` and
  `x86_64-unknown-freebsd` (the same version is pinned in `rust-toolchain.toml`
  for Cargo commands).
* FreeBSD sysroot: official **15.1-RELEASE** amd64 `base.txz`
  (sha256 `3768988b…0790c18f`, from the release `MANIFEST` on
  download.freebsd.org). OPNsense 26.7 runs on FreeBSD 15.1-RELEASE-p1; the
  sysroot follows the guest's minor release, because FreeBSD binaries built
  against a newer minor are not guaranteed to run on an older one (FG-08).

## Crates (crate_universe)

`crate.from_cargo(cargo_lockfile = "//:Cargo.lock", manifests = ["//:Cargo.toml"])`
reads the Cargo workspace; member manifests are discovered from the root
manifest. Every crate directory has a `BUILD.bazel` that calls
`vop_rust_crate(...)` (`rules/vop_rust.bzl`). Third-party dependencies come
from `all_crate_deps()`, sources from `glob(["src/**/*.rs"])`, so BUILD files
only change when a workspace *path* dependency changes. Per package the macro
creates:

| Target | What |
|---|---|
| `:lib` | `rust_library` from `src/lib.rs` (crate name from `[lib] name`) |
| `:<package>` | `rust_binary` from `src/main.rs` (e.g. `//services/controller:vopnsensed`) |
| `:<bin>` | one `rust_binary` per `src/bin/<bin>.rs` or `src/bin/<bin>/main.rs` (e.g. `:vopnsensectl`) |
| `:<bin>_freebsd` | FreeBSD build of each binary (guest crates, `freebsd = True`) |
| `:bins`, `:freebsd_bins` | filegroups of the binaries, used by `//:release` |
| `:lib_test`, `:<bin>_test` | unit tests |
| `:itest_<stem>` | Cargo-style integration tests `tests/<stem>.rs` (helpers in `tests/**/`) |
| `:req_header_test` | every `.rs` file starts with `//! Requirements:` |
| `:tests` | test_suite of the above, aggregated by `//:all_tests` |

Compile data is generous: the crate's own non-Rust files (`src/**`,
`migrations/**`, `templates/**`, ...) and the whole `packaging/` tree
(`//:packaging_files`), so `include_str!` of templates and `*.sql` works under
sandboxing. Lints: `-D warnings -D unsafe_code -D unused_must_use` (local
`#[allow(unsafe_code)]` with a SAFETY comment stays possible). Clippy:
`bazel build --config=clippy //...` (`-D warnings`); `build.sh` runs it as a
gate after the release build (plus `//ui/native:vopnsense-native` when the
native GUI is built) and does not promote a release with clippy warnings.

Tests run with the runfiles root as working directory. As under Cargo,
`env!("CARGO_MANIFEST_DIR")` in test code is the absolute package directory in
the source tree (`rules/workspace_info.bzl` records the workspace path; the
rules_rust default would be the vanished compile sandbox), and the run-time
variable `std::env::var("CARGO_MANIFEST_DIR")` is the runfiles-relative
package path. `insta` snapshots work (`INSTA_WORKSPACE_ROOT=.`,
`INSTA_UPDATE=no`). Integration tests get `CARGO_BIN_EXE_<bin>` like under
Cargo. Test data includes the crate's `tests/**`, `fixtures/**`, `testdata/**`,
plus `packaging/`, `docs/`, `scripts/` and `tests/fixtures/` (`//tests:fixtures`),
so Bazel re-runs tests when those files change.

## FreeBSD cross-compilation (guest binaries)

`vop-guestd` and `vop-icapd` run inside the OPNsense guest (FreeBSD 15).
They are built for `x86_64-unknown-freebsd` with:

* the rules_rust toolchain for that target (`extra_target_triples`),
* a C toolchain `//bazel/toolchains:freebsd_x86_64_cc_toolchain`: host clang
  with `--target=x86_64-unknown-freebsd15`, `--sysroot=<base.txz sysroot>`
  and `--ld-path=ld.lld`. rules_rust links with it and hands it to Cargo build
  scripts (`CC`/`CFLAGS`), so bundled C code (SQLite in `libsqlite3-sys`,
  `ring`) is compiled for FreeBSD as well,
* the sysroot repository `@freebsd_sysroot` (`toolchains/freebsd_sysroot.bzl`):
  downloads the official `base.txz`, verifies its SHA-256, and extracts
  `lib/`, `usr/lib/`, `usr/include/`. `build.sh` passes its own verified copy
  with `--repo_env=VOP_FREEBSD_BASE_TXZ=...` to avoid a second download.

`rust_binary(platform = "//bazel/platforms:freebsd_x86_64")` transitions the
binary (and its dependency graph) to FreeBSD, so `bazel build //:release` builds
host and guest products in one invocation.

**Why not toolchains_llvm?** The design names `toolchains_llvm`, but its
latest release (1.14.0) supports only Linux, Darwin, WASI and bare-metal
targets; FreeBSD is not a supported target OS. The small C toolchain above uses
the host LLVM (packages `clang`, `lld`, installed and checked by
`scripts/bootstrap/install-build-prerequisites.sh`) together with the hermetic,
checksum-pinned FreeBSD sysroot. Host (Linux) C compilation uses the default
rules_cc auto-configured toolchain. If toolchains_llvm gains FreeBSD support,
switching is local to `bazel/toolchains/` and `toolchains.MODULE.bazel`.

Proof: `//bazel/toolchains/freebsd_smoke` builds a binary using tokio,
rusqlite (bundled SQLite) and ring for FreeBSD; `:freebsd_elf_test` checks
that it is an x86-64 ELF with FreeBSD OSABI and `/libexec/ld-elf.so.1`;
`:smoke_bundle_test` checks the guest bundle rule.

### Cargo equivalent

`.cargo/config.toml` points the FreeBSD linker and `CC_x86_64_unknown_freebsd`
at `toolchains/x86_64-unknown-freebsd-cc.sh`, which needs `VOP_FREEBSD_SYSROOT`:

```bash
export VOP_FREEBSD_SYSROOT=${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense/freebsd-15.1-RELEASE-amd64/sysroot
cargo build --locked --release --target x86_64-unknown-freebsd -p vop-guestd -p vop-icapd
```

(`build.sh` creates that sysroot.) Note: Rust's `std` and the `libc` crate use
the FreeBSD 11+ compatible symbol versions by default, which FreeBSD 15 still
provides; the binaries record the FreeBSD release they were built against
(`BUNDLE_INFO`, FG-08).

## Release and tests

* `//:release` — `pkg_tar` with `bin/` (`vopnsensed`, `vopnsensectl` once it
  exists, `vopnsense-privileged`, `vopnsense-native` with
  `--//bazel/config:native_gui=true`), `share/guest/vop-guest-<v>-freebsd15-amd64.tar.zst`
  (`//:guest_bundle`), `share/ui/` (with `--//bazel/config:web_ui=true`),
  `scripts/`, `packaging/`, `docs/`, `versions.json`. The product lists are at
  the top of the root `BUILD.bazel` (`HOST_BINARIES`, `GUEST_BINARIES`, and the
  "Not yet packaged" comment) and are meant to be extended. File modes follow
  the file kind (`rules/file_modes.bzl`): `*.sh`, `rc.d/*` and `bin/*` are
  0755; documentation, templates and `*.ps1` are 0644.
* `//:all_tests` — every package's `:tests`. Hardware-dependent suites of
  `vop-qual` and `vop-loadgen` (`tests/*.rs` integration tests) are tagged
  `manual` and run only through `scripts/qualification/`.
* `//ui/web:dist` — local, unsandboxed genrule running the pnpm/esbuild build
  on the host Node toolchain (`rules/build_web_ui.sh`). The action PATH is
  fixed by `--incompatible_strict_action_env`, so the script adds the
  user-scope install locations (`~/.local/bin`, `~/.local/node/bin`, home
  taken from the passwd entry when `HOME` is unset). With `--config=locked` it
  runs `pnpm install --frozen-lockfile` and fails (75) if `pnpm-lock.yaml` is
  missing. aspect_rules_js is not used yet because the frontend package does
  not exist; the genrule keeps the release target simple until it does.
* `//ui/native:vopnsense-native` — Tauri 2 binary, tagged `manual` (needs the
  WebKitGTK development stack, a required prerequisite). Its frontend
  (`src-ui/` + `ui/shared`) is built by `//ui/native:frontend_dist` (same
  action, `pnpm -C ui/native run build` -> `ui/native/dist`), unpacked into a
  tree artifact (`:frontend_dist_dir`) and passed to both the build script and
  rustc as compile data, with
  `TAURI_CONFIG={"build":{"frontendDist":"${pwd}/<tree>"}}`, which Tauri merges
  over `tauri.conf.json` so `generate_context!` embeds the Bazel-built bundle.
  `//ui/native:tests` (`req_header_test`) is in `//:all_tests`;
  `//ui/native:gui_tests` (`lib_test`) runs with the native GUI. Once
  `ui/native/tauri.conf.json` (or `ui/web/package.json`) exists, `build.sh`
  treats a missing WebKitGTK (or node/pnpm) as a missing prerequisite (69)
  instead of promoting a release without that GUI.
* `//:skeleton` — the structural target, kept.

## Modes

* Resolve (default `./build.sh`): `cargo update`, `pnpm update --latest`, latest
  stable Rust, latest Bazel of the recorded LTS major, FreeBSD base.txz
  checksum re-verified against the release MANIFEST (a mismatch fails the
  build: the pin is never replaced by a value served by the download host);
  then
  `CARGO_BAZEL_REPIN=1 bazel mod tidy`. The guest FreeBSD release itself is
  pinned (changing it is an ABI decision, FG-08).
* Reproducible (`./build.sh --locked`): nothing is resolved;
  `--config=locked` (`--lockfile_mode=error`; `build.sh` unsets
  `CARGO_BAZEL_REPIN`/`REPIN` — not `=0`, because crate_universe records these
  variables in `MODULE.bazel.lock` and any value is a lock mismatch) and
  `cargo --locked`; any lock change fails with exit 75.
