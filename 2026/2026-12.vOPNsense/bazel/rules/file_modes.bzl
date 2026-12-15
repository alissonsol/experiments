# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42d3b16f-025f-4659-b071-054609787960
"""executable_files / non_executable_files: split a file set by release file
mode, so //:release can install shell scripts and rc.d scripts as 0755 and
documentation/templates as 0644 (pkg_files applies one mode per target).

A file is executable when its path
  * ends with ".sh", or
  * lies directly in an "rc.d" directory (FreeBSD rc scripts have no suffix), or
  * lies directly in a "bin" directory.
PowerShell scripts (*.ps1) are run through pwsh on Windows clients and stay 0644.
"""

def is_executable_path(path):
    """Returns True if the release mode of `path` is 0755.

    Args:
      path: repository-relative path of the file.

    Returns:
      bool
    """
    parts = path.split("/")
    parent = parts[-2] if len(parts) >= 2 else ""
    return path.endswith(".sh") or parent == "rc.d" or parent == "bin"

def _select_files(ctx, want_executable):
    out = []
    for target in ctx.attr.srcs:
        for f in target[DefaultInfo].files.to_list():
            if is_executable_path(f.short_path) == want_executable:
                out.append(f)
    return [DefaultInfo(files = depset(out))]

def _executable_impl(ctx):
    return _select_files(ctx, True)

def _non_executable_impl(ctx):
    return _select_files(ctx, False)

_ATTRS = {
    "srcs": attr.label_list(allow_files = True),
}

executable_files = rule(
    implementation = _executable_impl,
    attrs = _ATTRS,
    doc = "The files of srcs that are installed with mode 0755.",
)

non_executable_files = rule(
    implementation = _non_executable_impl,
    attrs = _ATTRS,
    doc = "The files of srcs that are installed with mode 0644.",
)
