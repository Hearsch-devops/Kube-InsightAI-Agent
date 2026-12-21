#!/usr/bin/env bash
# ==============================================================================
# Kube-InsightAI-Agentv2.0 — AUTH-05 Non-Destructive Validation Script
# Workstream: WebSocket Session Revocation
#
# Safety guarantees:
#   - Sets PYTHONPYCACHEPREFIX & PYTHONDONTWRITEBYTECODE=1 (no repo .pyc writes).
#   - Never modifies production source, schemas, migrations, or login accounts.
#   - Never executes live Kubernetes operations or touches production secrets.
#   - Optional PostgreSQL-backed tests run ONLY when PG17_TEST_DATABASE_URL is
#     explicitly provided by the caller.
# ==============================================================================

set -u
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

REPORT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kube-insightai-auth05-validate.XXXXXX")"
export PYTHONPYCACHEPREFIX="${REPORT_DIR}/pycache"
export PYTHONDONTWRITEBYTECODE=1

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
UNAVAIL_COUNT=0

log_section() {
    printf "\n=== %s ===\n" "$1"
}

record_pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf "[PASS] %s\n" "$1"
}

record_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf "[FAIL] %s\n" "$1"
}

record_skip() {
    SKIP_COUNT=$((SKIP_COUNT + 1))
    printf "[SKIP] %s\n" "$1"
}

record_unavail() {
    UNAVAIL_COUNT=$((UNAVAIL_COUNT + 1))
    printf "[UNAVAILABLE] %s\n" "$1"
}

cd "${REPO_ROOT}" || {
    echo "[FAIL] Unable to cd to repo root: ${REPO_ROOT}" >&2
    exit 1
}

# 1. Dependency and tooling checks
log_section "1. Dependencies and Tooling"
if command -v python3 >/dev/null 2>&1; then
    PY_VER="$(python3 --version 2>&1)"
    record_pass "python3 available (${PY_VER})"
else
    record_fail "python3 not found"
    exit 1
fi

for mod in asyncio unittest; do
    if python3 -c "import ${mod}" >/dev/null 2>&1; then
        record_pass "stdlib module '${mod}' available"
    else
        record_fail "stdlib module '${mod}' missing"
    fi
done

for mod in pytest sqlalchemy fastapi uvicorn psycopg; do
    if python3 -c "import ${mod}" >/dev/null 2>&1; then
        record_pass "optional/runtime package '${mod}' available"
    else
        record_unavail "package '${mod}' not installed in current Python environment"
    fi
done

# 2. Expected AUTH-05 files and symbols
log_section "2. AUTH-05 File and Static Contract Checks"
REQUIRED_FILES=(
    "app/services/agent_connection_manager.py"
    "app/api/cluster_routes.py"
    "app/api/agent_ws_routes.py"
    "app/services/cluster_registry.py"
    "app/services/agent_auth.py"
    "tests/test_auth05_validation.py"
)

for rel in "${REQUIRED_FILES[@]}"; do
    if [[ -f "${rel}" ]]; then
        record_pass "File exists: ${rel}"
    else
        record_fail "Missing required file: ${rel}"
    fi
done

if grep -q 'reason="revoked"' app/api/cluster_routes.py; then
    record_pass "cluster_routes.py passes reason=\"revoked\" to disconnect()"
else
    record_fail "cluster_routes.py missing reason=\"revoked\" disconnect call"
fi

if grep -q 'populate_existing=True' app/services/agent_connection_manager.py; then
    record_pass "agent_connection_manager.py revalidates Cluster with populate_existing=True"
else
    record_fail "agent_connection_manager.py missing populate_existing=True revalidation"
fi

# 3. Focused AUTH-05 validation tests
log_section "3. Focused AUTH-05 Validation Suite (unittest)"
AUTH05_OUT="${REPORT_DIR}/auth05_unittest.out"
if python3 -m unittest -v tests/test_auth05_validation.py >"${AUTH05_OUT}" 2>&1; then
    cat "${AUTH05_OUT}"
    SUB_SKIP="$(grep -c '\.\.\. skipped ' "${AUTH05_OUT}" || true)"
    SUB_PASS="$(grep -c '\.\.\. ok$' "${AUTH05_OUT}" || true)"
    PASS_COUNT=$((PASS_COUNT + SUB_PASS))
    SKIP_COUNT=$((SKIP_COUNT + SUB_SKIP))
    if [[ "${SUB_SKIP}" -gt 0 ]]; then
        record_skip "tests/test_auth05_validation.py had ${SUB_SKIP} skipped test(s) (see output above)"
    fi
else
    cat "${AUTH05_OUT}"
    SUB_FAIL="$(grep -c '\.\.\. FAIL$\|\.\.\. ERROR$' "${AUTH05_OUT}" || true)"
    FAIL_COUNT=$((FAIL_COUNT + (SUB_FAIL > 0 ? SUB_FAIL : 1)))
    record_fail "tests/test_auth05_validation.py failed"
fi

# 4. Existing regression tests (when dependencies available)
log_section "4. Relevant Existing Regression Tests"
if python3 -c "import pytest, sqlalchemy" >/dev/null 2>&1; then
    REG_OUT="${REPORT_DIR}/regression_pytest.out"
    if PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -p no:cacheprovider \
        -o "cache_dir=${REPORT_DIR}/pytest_cache" \
        tests/test_cluster_registry.py \
        tests/test_cluster_routes.py \
        tests/test_remote_agent.py >"${REG_OUT}" 2>&1; then
        cat "${REG_OUT}"
        record_pass "Existing cluster/remote-agent regression suite passed"
    else
        cat "${REG_OUT}"
        record_fail "Existing cluster/remote-agent regression suite failed"
    fi
else
    record_skip "Existing pytest regression tests skipped (pytest and/or sqlalchemy unavailable)"
fi

# 5. Optional PostgreSQL 17 concurrency validation
log_section "5. Optional PostgreSQL 17 Validation"
if [[ -n "${PG17_TEST_DATABASE_URL:-}" ]]; then
    PG_OUT="${REPORT_DIR}/pg17_validation.out"
    if python3 -m unittest -v tests/test_auth05_validation.py >"${PG_OUT}" 2>&1; then
        cat "${PG_OUT}"
        record_pass "PostgreSQL-backed AUTH-05 check completed with PG17_TEST_DATABASE_URL set"
    else
        cat "${PG_OUT}"
        record_fail "PostgreSQL-backed AUTH-05 check failed"
    fi
else
    record_skip "PostgreSQL concurrency tests skipped (PG17_TEST_DATABASE_URL not set)"
fi

# 6. Summary
log_section "AUTH-05 Validation Summary"
printf "Passed      : %d\n" "${PASS_COUNT}"
printf "Failed      : %d\n" "${FAIL_COUNT}"
printf "Skipped     : %d\n" "${SKIP_COUNT}"
printf "Unavailable : %d\n" "${UNAVAIL_COUNT}"
printf "Temp report : %s\n" "${REPORT_DIR}"

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
    printf "\nRESULT: FAILED (exit 1)\n"
    exit 1
fi

printf "\nRESULT: OK (non-zero failures: 0; review SKIPPED/UNAVAILABLE items before release)\n"
exit 0
