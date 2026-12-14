#!/usr/bin/env bash
# Requirements: REL-001, REL-002, REL-003, QUAL-001
# Run the approved 24-hour controlled mixed-traffic soak and record evidence (design 23, 24.2).
# Delegates to `vop-qual soak --env FILE`; refuses to run without
# --authorized-test-environment and an environment file.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="run-soak"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

vop_qual_run soak "Run the approved 24-hour controlled mixed-traffic soak and record evidence." "$@"
