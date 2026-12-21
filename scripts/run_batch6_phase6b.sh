
#!/usr/bin/env bash
# Kube-InsightAI-Agentv2.0 — Batch 6 Phase 6B test runner
# Usage:
#   bash scripts/run_batch6_phase6b.sh
#   bash scripts/run_batch6_phase6b.sh --verbose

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

    if [[ "$1" != -* && ! -e "$1" ]]; then
        echo "ERROR: Test target does not exist: $1"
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

echo "Batch 6 Phase 6B test execution"
echo "Repository: $ROOT_DIR"
echo "Python: $(python --version 2>&1)"
echo "Pytest: $(pytest --version 2>&1)"

# Group 1: Phase 6B-Core statistical primitives
run_group "Phase 6B-Core" \
    tests/test_batch6_phase6b_core.py

# Group 2: Phase 6B safe-core regression
run_group "Phase 6B / Phase 6D safe-core regression" \
    tests/test_batch6_phase6d_safe_core.py

echo
echo "=================================================="
echo "PHASE 6B TEST SUMMARY"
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

