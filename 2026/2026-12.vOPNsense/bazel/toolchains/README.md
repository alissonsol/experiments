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
* `freebsd_smoke/` — permanent smoke test: tokio + rusqlite (bundled) + ring
  cross-compiled for FreeBSD and checked to be a FreeBSD ELF.

Versions are recorded in `../dependencies/`. See `../README.md`.
