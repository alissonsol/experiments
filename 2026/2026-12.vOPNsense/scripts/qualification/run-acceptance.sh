#!/usr/bin/env bash
# Requirements: QUAL-001, QUAL-002, QUAL-003, AT-01, AT-39
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42fb7fba-51f3-43f3-9401-a8c344c32f54
# Run selected AT-01..AT-39 acceptance tests against an authorized controlled environment (design 23, 24.2).
# Delegates to `vop-qual acceptance --env FILE`; refuses to run without
# --authorized-test-environment and an environment file.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="run-acceptance"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

vop_qual_run acceptance "Run selected AT-01..AT-39 acceptance tests against an authorized controlled environment." "$@"
