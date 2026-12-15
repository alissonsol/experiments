<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42aadd4f-67fc-454d-a088-7bd2fba740f7 -->
# Build rules

* `vop_rust.bzl` — `vop_rust_library`, `vop_rust_binary`, `vop_rust_test` and
  the per-package `vop_rust_crate` macro (crate_universe deps, lints, compile
  data, unit/integration tests, `//! Requirements:` header check, FreeBSD
  variants).
* `req_header_check.sh` — the header check used by every `:req_header_test`.
* `guest_bundle.bzl` / `guest_bundle.sh` — packages the FreeBSD guest binaries,
  rc.d scripts and templates into `vop-guest-<v>-freebsd<major>-amd64.tar.zst`
  with `BUNDLE_INFO` and `SHA256SUMS`.
* `versions_json.bzl` — `versions.json` for releases.
* `build_web_ui.sh` — action of `//ui/web:dist` (pnpm/esbuild on the host).

No rule reports a test or implementation success it did not check.
