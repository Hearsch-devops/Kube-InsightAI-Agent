#!/usr/bin/env bash
# ==============================================================================
# Kube-InsightAI-Agentv2.0 — Batch 2 Non-Destructive Validation Script
# (Final Audit Correction)
#
# Safety guarantees:
#   - Sets PYTHONPYCACHEPREFIX & PYTHONDONTWRITEBYTECODE=1 (no repo .pyc writes).
#   - Disables pytest cache provider / redirects cache_dir to temp report dir.
#   - Dynamically inspects for root & nested conftest.py files before pytest runs.
#   - Uses PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 on safe-subset & isolated Batch 2
#     pytest calls to disable third-party plugin autoloading (note: this does
#     NOT disable project conftest.py loading).
#   - Executes Batch 2 tests ONLY with a scoped, temporary SQLite DATABASE_URL
#     inside REPORT_DIR and KUBE_INSIGHTAI_TESTING=1 (never exported globally,
#     never touches production PostgreSQL or production Chroma).
#   - Never modifies source files, test files, project config, or git history.
#   - Never installs/upgrades packages, runs migrations, or executes full tests/.
#   - Reports independent rollups for safe subset, Batch 2, LLM config,
#     infrastructure-dependent tests, full-suite readiness, and release readiness.
# ==============================================================================

set -u
set -o pipefail

STATUS_PASS="PASS"
STATUS_FAIL="FAIL"
STATUS_BLOCKED="BLOCKED"
STATUS_SKIPPED="SKIPPED"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

REPORT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kube-insightai-batch2-validate.XXXXXX")"
REPORT_FILE="${REPORT_DIR}/batch2_validation_report.txt"
BATCH2_ISOLATED_DB="${REPORT_DIR}/batch2_isolated.db"
export PYTHONPYCACHEPREFIX="${REPORT_DIR}/pycache"
export PYTHONDONTWRITEBYTECODE=1
PYTEST_CACHE_ARGS=(-p no:cacheprovider -o "cache_dir=${REPORT_DIR}/pytest_cache")

OVERALL_FAIL=0
OVERALL_BLOCKED=0
SUMMARY_PRINTED=0
GIT_BEFORE=""
IS_GIT_REPO=0

# Independent rollups
ROLLUP_SAFE_SUBSET="${STATUS_BLOCKED}"
ROLLUP_BATCH2="${STATUS_BLOCKED}"
ROLLUP_LLM_CONFIG="${STATUS_BLOCKED}"
ROLLUP_INFRA="${STATUS_BLOCKED}"
ROLLUP_FULL_SUITE="${STATUS_BLOCKED}"

declare -a SUMMARY_ROWS=()

log_line() {
    printf "%s\n" "$1" | tee -a "${REPORT_FILE}"
}

record_stage() {
    local name="$1"
    local status="$2"
    local exit_code="$3"
    local detail="$4"
    SUMMARY_ROWS+=("${status}|${exit_code}|${name}|${detail}")
    printf "[%-7s] (exit=%s) %s — %s\n" "${status}" "${exit_code}" "${name}" "${detail}" | tee -a "${REPORT_FILE}"
    if [[ "${status}" == "${STATUS_FAIL}" ]]; then
        OVERALL_FAIL=1
    elif [[ "${status}" == "${STATUS_BLOCKED}" ]]; then
        OVERALL_BLOCKED=1
    fi
}

print_summary() {
    if [[ "${SUMMARY_PRINTED}" -eq 1 ]]; then
        return
    fi
    SUMMARY_PRINTED=1

    # Read-only Git working-tree comparison (does not detect ignored files)
    if [[ "${IS_GIT_REPO}" -eq 1 ]]; then
        local git_after
        git_after="$(git status --porcelain 2>/dev/null || true)"
        if [[ "${git_after}" == "${GIT_BEFORE}" ]]; then
            record_stage "git_worktree_check" "${STATUS_PASS}" "0" "Git working-tree comparison unchanged (ignored files not tracked by git status)"
        else
            record_stage "git_worktree_check" "${STATUS_FAIL}" "1" "Git working-tree comparison detected changes after script run"
        fi
    fi

    local release_ready="NO (BLOCKED)"
    if [[ "${OVERALL_FAIL}" -ne 0 ]]; then
        release_ready="NO (FAIL)"
    elif [[ "${ROLLUP_SAFE_SUBSET}" == "${STATUS_PASS}" && "${ROLLUP_BATCH2}" == "${STATUS_PASS}" && "${ROLLUP_LLM_CONFIG}" == "${STATUS_PASS}" && "${ROLLUP_INFRA}" == "${STATUS_PASS}" && "${ROLLUP_FULL_SUITE}" == "${STATUS_PASS}" ]]; then
        release_ready="YES"
    fi

    log_line ""
    log_line "=================================================================="
    log_line "Stage Summary"
    log_line "=================================================================="
    for row in "${SUMMARY_ROWS[@]}"; do
        IFS='|' read -r s_status s_rc s_name s_detail <<< "${row}"
        printf "  %-7s | exit=%-3s | %-24s | %s\n" "${s_status}" "${s_rc}" "${s_name}" "${s_detail}" | tee -a "${REPORT_FILE}"
    done
    log_line "=================================================================="
    log_line "Independent Rollup"
    log_line "=================================================================="
    printf "  %-32s : %s\n" "Safe isolated test subset" "${ROLLUP_SAFE_SUBSET}" | tee -a "${REPORT_FILE}"
    printf "  %-32s : %s\n" "Batch 2 focused tests" "${ROLLUP_BATCH2}" | tee -a "${REPORT_FILE}"
    printf "  %-32s : %s\n" "LLM configuration tests" "${ROLLUP_LLM_CONFIG}" | tee -a "${REPORT_FILE}"
    printf "  %-32s : %s\n" "Infrastructure-dependent tests" "${ROLLUP_INFRA}" | tee -a "${REPORT_FILE}"
    printf "  %-32s : %s\n" "Full-suite readiness" "${ROLLUP_FULL_SUITE}" | tee -a "${REPORT_FILE}"
    printf "  %-32s : %s\n" "Overall release readiness" "${release_ready}" | tee -a "${REPORT_FILE}"
    log_line "=================================================================="
    log_line "Full logs saved in: ${REPORT_DIR}"

    if [[ "${OVERALL_FAIL}" -ne 0 ]]; then
        log_line "OVERALL RESULT: FAIL (one or more executed stages failed)"
    elif [[ "${OVERALL_BLOCKED}" -ne 0 ]]; then
        log_line "OVERALL RESULT: BLOCKED (safety guard or missing prerequisite blocked one or more stages)"
    else
        log_line "OVERALL RESULT: PASS"
    fi
}

trap print_summary EXIT

cd "${REPO_ROOT}" || {
    record_stage "repo_cd" "${STATUS_FAIL}" "1" "Unable to enter repository root: ${REPO_ROOT}"
    exit 1
}

log_line "=================================================================="
log_line "Kube-InsightAI-Agentv2.0 — Batch 2 Validation Report"
log_line "Timestamp (UTC)    : $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
log_line "Repository Root    : ${REPO_ROOT}"
log_line "Temp Report Dir    : ${REPORT_DIR}"
log_line "PYTHONDONTWRITEBYTECODE=${PYTHONDONTWRITEBYTECODE}"
log_line "PYTHONPYCACHEPREFIX=${PYTHONPYCACHEPREFIX}"
log_line "Plugin Policy      : PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 (disables third-party plugin autoload only; does NOT disable project conftest.py)"
log_line "Batch 2 Isolation  : KUBE_INSIGHTAI_TESTING=1 DATABASE_URL=sqlite:///${BATCH2_ISOLATED_DB} (scoped to pytest_batch2 only)"
log_line "=================================================================="
log_line ""

# ------------------------------------------------------------------------------
# 1. Repository, pytest config, and dynamic conftest.py discovery
# ------------------------------------------------------------------------------
PYTEST_CONFIG_FOUND=""
for cfg in "pytest.ini" "pyproject.toml" "tox.ini" "setup.cfg"; do
    if [[ -f "${REPO_ROOT}/${cfg}" ]]; then
        PYTEST_CONFIG_FOUND="${cfg}"
        break
    fi
done

CONFTEST_LIST="$(find "${REPO_ROOT}" -type f -name "conftest.py" 2>/dev/null | sort || true)"
if [[ -z "${CONFTEST_LIST}" ]]; then
    CONFTEST_STATUS="0 found (verified via find)"
else
    CONFTEST_COUNT="$(printf "%s\n" "${CONFTEST_LIST}" | sed '/^$/d' | wc -l | tr -d ' ')"
    CONFTEST_STATUS="${CONFTEST_COUNT} found: $(printf "%s" "${CONFTEST_LIST}" | tr '\n' ' ')"
fi

if [[ -f "${REPO_ROOT}/app/main.py" && -d "${REPO_ROOT}/app/rag" && -d "${REPO_ROOT}/tests" ]]; then
    if [[ -n "${PYTEST_CONFIG_FOUND}" ]]; then
        record_stage "repo_check" "${STATUS_PASS}" "0" "Layout confirmed; pytest config=${PYTEST_CONFIG_FOUND}; conftest.py=[${CONFTEST_STATUS}]"
    else
        record_stage "repo_check" "${STATUS_PASS}" "0" "Layout confirmed (no pytest config file); conftest.py=[${CONFTEST_STATUS}]"
    fi
else
    record_stage "repo_check" "${STATUS_FAIL}" "1" "Missing expected app/main.py, app/rag/, or tests/"
    exit 1
fi

# ------------------------------------------------------------------------------
# 2. Git working-tree snapshot (read-only)
# ------------------------------------------------------------------------------
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    IS_GIT_REPO=1
    GIT_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "unknown")"
    GIT_BEFORE="$(git status --porcelain 2>/dev/null || true)"
    GIT_DIRTY_COUNT="$(printf "%s\n" "${GIT_BEFORE}" | sed '/^$/d' | wc -l | tr -d ' ')"
    record_stage "git_status" "${STATUS_PASS}" "0" "branch=${GIT_BRANCH}, pre_existing_worktree_changes=${GIT_DIRTY_COUNT} (ignored files not shown)"
else
    record_stage "git_status" "${STATUS_SKIPPED}" "0" "Not a git work tree"
fi

# ------------------------------------------------------------------------------
# 3. Active Python interpreter check
# ------------------------------------------------------------------------------
PYTHON_BIN="$(command -v python3 || true)"
if [[ -z "${PYTHON_BIN}" ]]; then
    record_stage "python_check" "${STATUS_BLOCKED}" "127" "python3 not found in PATH"
    exit 2
fi
PYTHON_VERSION="$("${PYTHON_BIN}" --version 2>&1)"
record_stage "python_check" "${STATUS_PASS}" "0" "${PYTHON_BIN} (${PYTHON_VERSION})"

# ------------------------------------------------------------------------------
# 4. Prerequisite file checks (required impl vs required test vs optional tests)
# ------------------------------------------------------------------------------
REQUIRED_IMPL_FILES=(
    "app/rag/__init__.py"
    "app/rag/formatting.py"
    "app/rag/embeddings.py"
    "app/rag/retriever.py"
    "app/llm/config_service.py"
    "app/langgraph/graph.py"
    "lc_demos/langchain_embeddings.py"
    "lc_demos/langchain_retriever_demo.py"
    "lc_demos/langchain_rag_chain.py"
)

REQUIRED_BATCH2_TEST_FILES=(
    "tests/test_batch2_rag_decoupling.py"
)

OPTIONAL_SUPPORTING_TEST_FILES=(
    "tests/test_llm_config_api.py"
    "tests/test_llm_auth.py"
    "tests/test_llm_auth_headers.py"
)

MISSING_IMPL=()
for rel in "${REQUIRED_IMPL_FILES[@]}"; do
    [[ ! -f "${REPO_ROOT}/${rel}" ]] && MISSING_IMPL+=("${rel}")
done

IMPL_OK=1
if [[ "${#MISSING_IMPL[@]}" -eq 0 ]]; then
    record_stage "required_impl_files" "${STATUS_PASS}" "0" "All ${#REQUIRED_IMPL_FILES[@]} required Batch 2 implementation files exist"
else
    IMPL_OK=0
    record_stage "required_impl_files" "${STATUS_FAIL}" "1" "Missing required implementation file(s): ${MISSING_IMPL[*]}"
fi

MISSING_BATCH2_TEST=()
for rel in "${REQUIRED_BATCH2_TEST_FILES[@]}"; do
    [[ ! -f "${REPO_ROOT}/${rel}" ]] && MISSING_BATCH2_TEST+=("${rel}")
done

BATCH2_TEST_OK=1
if [[ "${#MISSING_BATCH2_TEST[@]}" -eq 0 ]]; then
    record_stage "required_batch2_test" "${STATUS_PASS}" "0" "Found ${REQUIRED_BATCH2_TEST_FILES[*]}"
else
    BATCH2_TEST_OK=0
    record_stage "required_batch2_test" "${STATUS_FAIL}" "1" "Missing required Batch 2 test file(s): ${MISSING_BATCH2_TEST[*]}"
fi

MISSING_OPT_TESTS=()
for rel in "${OPTIONAL_SUPPORTING_TEST_FILES[@]}"; do
    [[ ! -f "${REPO_ROOT}/${rel}" ]] && MISSING_OPT_TESTS+=("${rel}")
done

if [[ "${#MISSING_OPT_TESTS[@]}" -eq 0 ]]; then
    record_stage "optional_supporting_tests" "${STATUS_PASS}" "0" "All ${#OPTIONAL_SUPPORTING_TEST_FILES[@]} optional supporting test files exist"
else
    record_stage "optional_supporting_tests" "${STATUS_SKIPPED}" "0" "Missing optional supporting test file(s): ${MISSING_OPT_TESTS[*]}"
fi

# ------------------------------------------------------------------------------
# 5. Python compilation check (skipped if required implementation files missing)
# ------------------------------------------------------------------------------
if [[ "${IMPL_OK}" -ne 1 ]]; then
    record_stage "py_compile" "${STATUS_SKIPPED}" "0" "Skipped: required Batch 2 implementation file(s) missing"
else
    COMPILE_FILES=("${REQUIRED_IMPL_FILES[@]}")
    [[ "${BATCH2_TEST_OK}" -eq 1 ]] && COMPILE_FILES+=("${REQUIRED_BATCH2_TEST_FILES[@]}")

    COMPILE_LOG="${REPORT_DIR}/py_compile.log"
    COMPILE_RC=0
    for f in "${COMPILE_FILES[@]}"; do
        "${PYTHON_BIN}" -m py_compile "${f}" >> "${COMPILE_LOG}" 2>&1 || COMPILE_RC=$?
    done

    if [[ "${COMPILE_RC}" -eq 0 ]]; then
        record_stage "py_compile" "${STATUS_PASS}" "0" "Compiled ${#COMPILE_FILES[@]} Batch 2 Python files (bytecode redirected to temp dir)"
    else
        tail -n 20 "${COMPILE_LOG}" | tee -a "${REPORT_FILE}"
        record_stage "py_compile" "${STATUS_FAIL}" "${COMPILE_RC}" "py_compile failed (see ${COMPILE_LOG})"
    fi
fi

# ------------------------------------------------------------------------------
# 6. Dependency inspection helpers (never install packages)
# ------------------------------------------------------------------------------
missing_modules_for() {
    local missing=()
    local mod
    for mod in "$@"; do
        if ! "${PYTHON_BIN}" -c "import ${mod}" >/dev/null 2>&1; then
            missing+=("${mod}")
        fi
    done
    printf "%s" "${missing[*]:-}"
}

PYTEST_MISSING="$(missing_modules_for pytest)"
if [[ -z "${PYTEST_MISSING}" ]]; then
    PYTEST_AVAILABLE=1
    PYTEST_VER="$("${PYTHON_BIN}" -m pytest --version 2>&1 | head -n 1)"
    record_stage "pytest_check" "${STATUS_PASS}" "0" "${PYTEST_VER}"
else
    PYTEST_AVAILABLE=0
    record_stage "pytest_check" "${STATUS_BLOCKED}" "1" "pytest unavailable in ${PYTHON_BIN}"
fi

# Helper: run a pytest stage with optional scoped env overrides
run_pytest_stage() {
    local stage_name="$1"
    local req_mods_csv="$2"
    local use_batch2_isolated_env="$3"
    shift 3
    local targets=("$@")

    local missing_targets=()
    for t in "${targets[@]}"; do
        [[ ! -e "${REPO_ROOT}/${t}" ]] && missing_targets+=("${t}")
    done
    if [[ "${#missing_targets[@]}" -gt 0 ]]; then
        record_stage "${stage_name}" "${STATUS_FAIL}" "1" "Missing test target(s): ${missing_targets[*]}"
        return 1
    fi

    if [[ "${PYTEST_AVAILABLE}" -ne 1 ]]; then
        record_stage "${stage_name}" "${STATUS_BLOCKED}" "1" "Blocked: pytest not installed in ${PYTHON_BIN}"
        return 2
    fi

    IFS=',' read -r -a req_mods <<< "${req_mods_csv}"
    local miss
    miss="$(missing_modules_for "${req_mods[@]}")"
    if [[ -n "${miss}" ]]; then
        record_stage "${stage_name}" "${STATUS_BLOCKED}" "1" "Blocked: missing required module(s): ${miss}"
        return 2
    fi

    local stage_log="${REPORT_DIR}/${stage_name}.log"
    local rc=0
    if [[ "${use_batch2_isolated_env}" == "1" ]]; then
        log_line ""
        log_line "--- Running (isolated): KUBE_INSIGHTAI_TESTING=1 DATABASE_URL=sqlite:///${BATCH2_ISOLATED_DB} PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 ${PYTHON_BIN} -m pytest -q --tb=short -p pytest_asyncio.plugin ${PYTEST_CACHE_ARGS[*]} ${targets[*]} ---"
        KUBE_INSIGHTAI_TESTING=1 \
        DATABASE_URL="sqlite:///${BATCH2_ISOLATED_DB}" \
        PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
        "${PYTHON_BIN}" -m pytest -q --tb=short -p pytest_asyncio.plugin "${PYTEST_CACHE_ARGS[@]}" "${targets[@]}" > "${stage_log}" 2>&1
        rc=$?
    else
        log_line ""
        log_line "--- Running: PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 ${PYTHON_BIN} -m pytest -q --tb=short ${PYTEST_CACHE_ARGS[*]} ${targets[*]} ---"
        PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
        "${PYTHON_BIN}" -m pytest -q --tb=short "${PYTEST_CACHE_ARGS[@]}" "${targets[@]}" > "${stage_log}" 2>&1
        rc=$?
    fi

    local tail_summary
    tail_summary="$(tail -n 1 "${stage_log}" | tr '\r\n' ' ')"
    if [[ "${rc}" -eq 0 ]]; then
        record_stage "${stage_name}" "${STATUS_PASS}" "${rc}" "${tail_summary}"
        return 0
    else
        tail -n 40 "${stage_log}" | tee -a "${REPORT_FILE}"
        record_stage "${stage_name}" "${STATUS_FAIL}" "${rc}" "${tail_summary} (full log: ${stage_log})"
        return 1
    fi
}

# ------------------------------------------------------------------------------
# 7. Deep-audited safe isolated subset (zero import-time OR runtime app.database)
# ------------------------------------------------------------------------------
SAFE_PURE_TESTS=("tests/test_remediation.py")
SAFE_LLM_AUTH_TESTS=("tests/test_llm_auth.py")
SAFE_REMOTE_AGENT_TESTS=("tests/test_remote_agent.py")
SAFE_ALL_TESTS=(
    "${SAFE_PURE_TESTS[@]}"
    "${SAFE_LLM_AUTH_TESTS[@]}"
    "${SAFE_REMOTE_AGENT_TESTS[@]}"
)

# ------------------------------------------------------------------------------
# 8. Collection safety gates (verify targets exist before collection)
# ------------------------------------------------------------------------------
record_stage "pytest_collect_full" "${STATUS_BLOCKED}" "1" \
    "Blocked: 7 test modules transitively import app.database at collection time (test_batch1_multi_cluster_parity.py, test_chat_approval.py, test_executor_api.py, test_executor_audit.py, test_executor_service.py, test_llm_config_api.py, test_remediation_api.py)"

MISSING_SAFE_TARGETS=()
for t in "${SAFE_ALL_TESTS[@]}"; do
    [[ ! -e "${REPO_ROOT}/${t}" ]] && MISSING_SAFE_TARGETS+=("${t}")
done

if [[ "${#MISSING_SAFE_TARGETS[@]}" -gt 0 ]]; then
    record_stage "pytest_collect_safe" "${STATUS_FAIL}" "1" "Missing safe-subset target(s): ${MISSING_SAFE_TARGETS[*]}"
elif [[ "${PYTEST_AVAILABLE}" -ne 1 ]]; then
    record_stage "pytest_collect_safe" "${STATUS_BLOCKED}" "1" "Blocked: pytest not installed in ${PYTHON_BIN}"
else
    SAFE_COLLECT_MISS="$(missing_modules_for pytest httpx)"
    if [[ -n "${SAFE_COLLECT_MISS}" ]]; then
        record_stage "pytest_collect_safe" "${STATUS_BLOCKED}" "1" "Blocked: missing module(s) for safe subset collection: ${SAFE_COLLECT_MISS}"
    else
        COLLECT_LOG="${REPORT_DIR}/pytest_collect_safe.log"
        PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 "${PYTHON_BIN}" -m pytest --collect-only -q "${PYTEST_CACHE_ARGS[@]}" "${SAFE_ALL_TESTS[@]}" > "${COLLECT_LOG}" 2>&1
        COLLECT_RC=$?
        COLLECT_SUMMARY="$(tail -n 1 "${COLLECT_LOG}" | tr '\r\n' ' ')"
        if [[ "${COLLECT_RC}" -eq 0 ]]; then
            record_stage "pytest_collect_safe" "${STATUS_PASS}" "0" "${COLLECT_SUMMARY}"
        else
            tail -n 30 "${COLLECT_LOG}" | tee -a "${REPORT_FILE}"
            record_stage "pytest_collect_safe" "${STATUS_FAIL}" "${COLLECT_RC}" "Collection failed (${COLLECT_SUMMARY})"
        fi
    fi
fi

# ------------------------------------------------------------------------------
# 9. Safe isolated test subset (3 verified DB-free files)
# ------------------------------------------------------------------------------
SAFE_FAIL=0
SAFE_BLOCKED=0

run_pytest_stage "pytest_remediation" "pytest" "0" "${SAFE_PURE_TESTS[@]}"
r=$?
[[ "${r}" -eq 1 ]] && SAFE_FAIL=1
[[ "${r}" -eq 2 ]] && SAFE_BLOCKED=1

run_pytest_stage "pytest_llm_auth" "pytest,httpx" "0" "${SAFE_LLM_AUTH_TESTS[@]}"
r=$?
[[ "${r}" -eq 1 ]] && SAFE_FAIL=1
[[ "${r}" -eq 2 ]] && SAFE_BLOCKED=1

run_pytest_stage "pytest_remote_agent" "pytest" "0" "${SAFE_REMOTE_AGENT_TESTS[@]}"
r=$?
[[ "${r}" -eq 1 ]] && SAFE_FAIL=1
[[ "${r}" -eq 2 ]] && SAFE_BLOCKED=1

if [[ "${SAFE_FAIL}" -ne 0 ]]; then
    ROLLUP_SAFE_SUBSET="${STATUS_FAIL}"
elif [[ "${SAFE_BLOCKED}" -ne 0 ]]; then
    ROLLUP_SAFE_SUBSET="${STATUS_BLOCKED}"
else
    ROLLUP_SAFE_SUBSET="${STATUS_PASS}"
fi

# ------------------------------------------------------------------------------
# 10. Batch 2 focused tests (scoped isolated SQLite env under REPORT_DIR)
#     - app/database.py explicitly allows KUBE_INSIGHTAI_TESTING=1 + sqlite:///
#     - tests/test_batch2_rag_decoupling.py mocks Chroma, httpx, and LLM config
#     - Required modules: pytest, langchain_core, httpx, sqlalchemy
#     - Optional modules (mocked in tests): langchain_chroma, chromadb
# ------------------------------------------------------------------------------
BATCH2_OPT_MISS="$(missing_modules_for langchain_chroma chromadb)"
if [[ "${IMPL_OK}" -ne 1 || "${BATCH2_TEST_OK}" -ne 1 ]]; then
    record_stage "pytest_batch2" "${STATUS_SKIPPED}" "0" "Skipped: required Batch 2 implementation or test file missing"
    ROLLUP_BATCH2="${STATUS_FAIL}"
else
    BATCH2_MISS="$(missing_modules_for pytest pytest_asyncio langchain_core httpx sqlalchemy)"
    if [[ -n "${BATCH2_MISS}" ]]; then
        record_stage "pytest_batch2" "${STATUS_BLOCKED}" "1" \
            "Blocked (isolated env ready): missing required module(s)=[${BATCH2_MISS}], missing optional(mocked)=[${BATCH2_OPT_MISS:-none}]"
        ROLLUP_BATCH2="${STATUS_BLOCKED}"
    else
        PLUGIN_LOG="${REPORT_DIR}/pytest_asyncio_plugin_check.log"
        PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 "${PYTHON_BIN}" -m pytest -p pytest_asyncio.plugin --version > "${PLUGIN_LOG}" 2>&1
        PLUGIN_RC=$?
        if [[ "${PLUGIN_RC}" -ne 0 ]]; then
            PLUGIN_DIAG="$(tr '\r\n' ' ' < "${PLUGIN_LOG}" | sed 's/  */ /g' | cut -c1-240)"
            record_stage "pytest_batch2" "${STATUS_BLOCKED}" "${PLUGIN_RC}"                 "Blocked: failed to load -p pytest_asyncio.plugin via ${PYTHON_BIN} (${PLUGIN_DIAG}; full log: ${PLUGIN_LOG})"
            ROLLUP_BATCH2="${STATUS_BLOCKED}"
        else
            run_pytest_stage "pytest_batch2" "pytest,pytest_asyncio,langchain_core,httpx,sqlalchemy" "1" "${REQUIRED_BATCH2_TEST_FILES[@]}"
            r=$?
            if [[ "${r}" -eq 0 ]]; then
                ROLLUP_BATCH2="${STATUS_PASS}"
            elif [[ "${r}" -eq 2 ]]; then
                ROLLUP_BATCH2="${STATUS_BLOCKED}"
            else
                ROLLUP_BATCH2="${STATUS_FAIL}"
            fi
        fi
    fi
fi

# ------------------------------------------------------------------------------
# 11. LLM configuration tests (blocked due to app.database / load_dotenv)
# ------------------------------------------------------------------------------
LLM_CFG_MISS="$(missing_modules_for pytest fastapi httpx sqlalchemy)"
record_stage "pytest_llm_config_api" "${STATUS_BLOCKED}" "1" \
    "Blocked: tests/test_llm_config_api.py imports app.api.routes -> app.database at import time (isolation not verified); missing required=[${LLM_CFG_MISS:-none}]"

LLM_HDR_MISS="$(missing_modules_for pytest httpx dotenv langchain_openai langchain_core)"
record_stage "pytest_llm_auth_headers" "${STATUS_BLOCKED}" "1" \
    "Blocked: app/llm/llm.py executes load_dotenv() at import time and reaches app.database via app/llm/config_service.py; missing required=[${LLM_HDR_MISS:-none}]"
ROLLUP_LLM_CONFIG="${STATUS_BLOCKED}"

# ------------------------------------------------------------------------------
# 12. Infrastructure-dependent / runtime-DB / potentially destructive tests
# ------------------------------------------------------------------------------
record_stage "pytest_batch4_routing" "${STATUS_BLOCKED}" "1" \
    "Blocked: tests/test_batch4_connectivity_routing.py reaches app.database at runtime via 5 app modules (agent_connection_manager, cluster_registry, agent_auth, agent_ws_routes, executor.service)"

record_stage "pytest_db_migration" "${STATUS_BLOCKED}" "1" \
    "Blocked: tests/test_database_migration.py requires dedicated PostgreSQL+Psycopg3 infrastructure and runs CREATE/DROP SCHEMA; TEST_DATABASE_URL presence alone does not prove isolation"

record_stage "pytest_chat_approval" "${STATUS_BLOCKED}" "1" \
    "Blocked (potentially destructive): tests/test_chat_approval.py enters TestClient(app) lifespan -> init_db() on global app.database.engine"
ROLLUP_INFRA="${STATUS_BLOCKED}"

record_stage "pytest_db_import_group" "${STATUS_BLOCKED}" "1" \
    "Blocked (safety unverified without isolated DB env): test_batch1_multi_cluster_parity.py, test_executor_api.py, test_executor_audit.py, test_executor_service.py, test_remediation_api.py transitively import app.database at import time"

record_stage "pytest_subprocess_sqlite" "${STATUS_SKIPPED}" "0" \
    "Skipped (subprocess inherits os.environ.copy()): test_cluster_registry.py, test_cluster_routes.py, test_remediation_persistence.py override DATABASE_URL to tmp_path SQLite with KUBE_INSIGHTAI_TESTING=1; run manually only after env audit"

record_stage "pytest_full_suite" "${STATUS_BLOCKED}" "1" \
    "Blocked: full tests/ suite includes unverified, infrastructure-dependent, and potentially destructive tests; run manually only in an isolated test environment"
ROLLUP_FULL_SUITE="${STATUS_BLOCKED}"

if [[ "${OVERALL_FAIL}" -ne 0 ]]; then
    exit 1
elif [[ "${OVERALL_BLOCKED}" -ne 0 ]]; then
    exit 2
fi
exit 0
