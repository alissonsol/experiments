#!/usr/bin/env bash
# Requirements: QUAL-001, QUAL-003, FG-01, FG-02, FG-03, FG-04, FG-05, FG-06, FG-07, FG-08
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42a65afd-1d48-4518-b1fe-03f1496c5b1f
# Run selected FG-01..FG-08 feasibility checks in a controlled environment (design 23, 24.2).
# Delegates to `vop-qual feasibility --env FILE`; refuses to run without
# --authorized-test-environment and an environment file.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="check-feasibility"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

vop_qual_run feasibility "Run selected FG-01..FG-08 feasibility checks in a controlled environment." "$@"
