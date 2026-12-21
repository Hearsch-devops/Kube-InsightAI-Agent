
#!/usr/bin/env bash
# Kube-InsightAI-Agentv2.0 — Batch 6 Phase 6B Restart Accounting
# Runs focused restart-accounting tests once they are added.
#
# Usage:
#   bash scripts/run_batch6_phase6b_restart.sh
#   bash scripts/run_batch6_phase6b_restart.sh --verbose

set -uo pipefail

export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "ERROR: Run this script from inside the Git repository."
    exit 1
}

cd "$ROOT_DIR"

VERBOSE=()
if [[ "${1:-}" == "--verbose" ]]; then
    VERBOSE=(-vv -s)
fi

TOTAL_GROUPS=0
PASSED_GROUPS=0
FAILED_GROUPS=0

run_group() {
    local name="$1"
    shift

    TOTAL_GROUPS=$((TOTAL_GROUPS + 1))

    echo
    echo "=================================================="
    echo "GROUP: $name"
    echo "TARGET: $*"
    echo "=================================================="

    if [[ ! -f "$1" ]]; then
        echo "ERROR: Test file does not exist: $1"
        FAILED_GROUPS=$((FAILED_GROUPS + 1))
        return
    fi

    if pytest "${VERBOSE[@]}" -q "$@"; then
        echo "RESULT: PASS — $name"
        PASSED_GROUPS=$((PASSED_GROUPS + 1))
    else
        echo "RESULT: FAIL — $name"
        FAILED_GROUPS=$((FAILED_GROUPS + 1))
    fi
}

echo "Batch 6 Phase 6B restart-accounting test execution"
echo "Repository: $ROOT_DIR"
echo "Python: $(python --version 2>&1)"
echo "Pytest: $(pytest --version 2>&1)"

# Group 1: Generic vs restart-specific duplicate accounting
run_group "Restart duplicate accounting" \
    tests/test_batch6_phase6b_restart_duplicates.py

# Group 2: Integer restart-counter median semantics
run_group "Restart median semantics" \
    tests/test_batch6_phase6b_restart_median.py

# Group 3: Canonical restart finding identity
run_group "Restart finding identity" \
    tests/test_batch6_phase6b_restart_identity.py

echo
echo "=================================================="
echo "PHASE 6B RESTART TEST SUMMARY"
echo "=================================================="
echo "Total groups : $TOTAL_GROUPS"
echo "Passed groups: $PASSED_GROUPS"
echo "Failed groups: $FAILED_GROUPS"

if [[ "$FAILED_GROUPS" -gt 0 ]]; then
    echo "OVERALL RESULT: FAILED"
    exit 1
fi

echo "OVERALL RESULT: PASSED"
exit 0

