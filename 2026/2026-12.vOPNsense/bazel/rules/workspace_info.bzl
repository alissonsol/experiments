# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 424d586f-371a-4ec8-ba9c-578cfd7f9fc3
"""Repository rule recording the absolute path of the source workspace.

Rust tests commonly locate fixtures with env!("CARGO_MANIFEST_DIR"), which
Cargo sets to the absolute package directory in the source tree. rules_rust
uses the per-action sandbox path instead, which no longer exists when the test
runs. vop_rust_test sets CARGO_MANIFEST_DIR at compile time to
WORKSPACE_ROOT/<package> so such tests behave as under Cargo; the files are
also declared as test data so Bazel re-runs tests when they change.
"""

def _workspace_info_impl(rctx):
    rctx.file("BUILD.bazel", "exports_files(['defs.bzl'])\n")
    rctx.file("defs.bzl", "WORKSPACE_ROOT = {}\n".format(repr(str(rctx.workspace_root))))

workspace_info = repository_rule(
    implementation = _workspace_info_impl,
    local = True,
    doc = "Writes @vop_workspace_info//:defs.bzl with WORKSPACE_ROOT.",
)
