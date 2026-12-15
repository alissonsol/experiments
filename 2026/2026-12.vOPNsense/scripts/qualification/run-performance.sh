#!/usr/bin/env bash
# Requirements: PERF-001, QUAL-001, TEST-P01, TEST-P05
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 422b65a3-2ce5-4f73-89af-78ce944e34f4
# Run the section 18 performance trial matrix on controlled physical WAN/LAN endpoints (design 23, 24.2).
# Delegates to `vop-qual performance --env FILE`; refuses to run without
# --authorized-test-environment and an environment file.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="run-performance"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

vop_qual_run performance "Run the section 18 performance trial matrix on controlled physical WAN/LAN endpoints." "$@"
