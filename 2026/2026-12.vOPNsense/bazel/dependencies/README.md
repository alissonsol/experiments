<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42dc176f-3192-4b3b-a38a-12a1c6e37efe -->
# Dependencies

Exact version records, written by `build.sh` in resolve mode and used
unchanged by `build.sh --locked`:

* `toolchains.MODULE.bazel` — Rust toolchain (version + archive SHA-256s) and
  the FreeBSD guest sysroot (`base.txz` URL + SHA-256); included by the root
  `MODULE.bazel`.
* `versions.bzl` — product version, Bazel, Rust, FreeBSD release and
  `base.txz` SHA-256 (also shipped as `versions.json` in each release).

Other locks live at the root: `Cargo.lock`, `MODULE.bazel.lock` (includes the
crate_universe pin), `rust-toolchain.toml`, `.bazelversion` and, once the
frontend exists, `pnpm-lock.yaml`.
