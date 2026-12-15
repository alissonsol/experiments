# Requirements: DEV-005, GUI-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 428e213c-1eb4-4c74-b453-ed3ed2d6bd64
"""tar_tree: unpack a tar (e.g. //ui/native:frontend_dist) into a directory
(tree artifact) so that compile-time consumers such as Tauri's
generate_context! can read the files at a stable execroot path
($(execpath :<name>))."""

def _tar_tree_impl(ctx):
    out = ctx.actions.declare_directory(ctx.attr.name)
    ctx.actions.run_shell(
        inputs = [ctx.file.src],
        outputs = [out],
        command = 'set -eu; mkdir -p "$2"; tar -xf "$1" -C "$2"',
        arguments = [ctx.file.src.path, out.path],
        mnemonic = "TarTree",
        progress_message = "Unpacking %{input} into a tree artifact",
        use_default_shell_env = True,
    )
    return [DefaultInfo(files = depset([out]))]

tar_tree = rule(
    implementation = _tar_tree_impl,
    attrs = {
        "src": attr.label(allow_single_file = [".tar"], mandatory = True),
    },
    doc = "Unpacks a .tar into a directory tree artifact named after the target.",
)
