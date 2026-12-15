<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 424a552e-5d3a-4576-93cf-f6bed9663035 -->
# Toolchains

* `freebsd_sysroot.bzl` — repository rule: official FreeBSD `base.txz`
  (SHA-256 verified) extracted as a sysroot (`@freebsd_sysroot`).
* `host_clang.bzl` — repository rule recording the host clang/lld paths
  (`@host_clang`).
* `freebsd_cc_toolchain_config.bzl` + `BUILD.bazel` — the
  `x86_64-unknown-freebsd15` C toolchain registered for
  `//bazel/platforms:freebsd_x86_64` (toolchains_llvm has no FreeBSD target).
* `x86_64-unknown-freebsd-cc.sh` — linker/C compiler wrapper used by Cargo
  (`.cargo/config.toml`), needs `VOP_FREEBSD_SYSROOT`.
* `freebsd-guest-lib.sh` — shell helpers sourced by build.sh and
  `scripts/dev/live-vm/run.sh` for Cargo guest builds: a sysroot stamp in
  `<target>/x86_64-unknown-freebsd/.vop-sysroot` (the directory is removed when
  the sysroot changes, because Cargo does not track `VOP_FREEBSD_SYSROOT`) and a
  check that the binaries' FreeBSD `NT_VERSION` note equals the pinned
  release's osreldate (15.1-RELEASE = 1501000).
* `freebsd_smoke/` — permanent smoke test: tokio + rusqlite (bundled) + ring
  cross-compiled for FreeBSD and checked to be a FreeBSD ELF.

Versions are recorded in `../dependencies/`. See `../README.md`.
