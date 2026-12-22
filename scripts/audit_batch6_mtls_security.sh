#!/usr/bin/env bash
# Kube-InsightAI-Agentv2.0 — Batch 6 mTLS Security Audit Script (READ-ONLY)
# Final narrowly scoped evidence-integrity correction:
# - Collision-safe UTC timestamped report directories (preserves all prior reports)
# - AUTH-01: conservative statement-level CFG check for CN/OU [0] indexing (no any_len_call_on heuristic)
# - AUTH-04: strict db.scalar(select(ClusterAgentCredential).where(...)) verification,
#   independent cluster/revocation/expiry predicate evaluation, dynamic severity,
#   and separate non-string-proof auth-path indicator notes
# - AUTH-03: no blanket || true; distinct parser availability, parse error, and execution error logging
# - AUTH-05 & AUTH-06: conservative NEEDS_VERIFICATION static inspection descriptions
# - pytest: strict discovery-only by default (opt-in --run-pytest only, outside read-only guarantee)
# - Distinguishes AUDIT_ERROR, NEEDS_VERIFICATION, PASS, and CONFIRMED; grep errors != no matches
#
# Creates ONLY its own timestamped directory under reports/batch6_mtls_security/.
# Does NOT modify application source, tests, DB, certs, configs, or Kubernetes state.
# NOTE: audit_complete indicates script completion only, NOT security approval.

set -Eeuo pipefail
IFS=$'\n\t'

OPT_IN_PYTEST=0
for arg in "$@"; do
  case "$arg" in
    --run-pytest)
      OPT_IN_PYTEST=1
      ;;
    --help|-h)
      printf 'Usage: %s [--run-pytest]\n' "${BASH_SOURCE[0]}"
      printf 'Default mode is strict read-only audit (test discovery only, no pytest execution).\n'
      printf '--run-pytest is explicitly opt-in and outside the strict read-only guarantee.\n'
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
BASE_REPORT_DIR="${REPO_ROOT}/reports/batch6_mtls_security"
mkdir -p -- "${BASE_REPORT_DIR}"

TIMESTAMP="$(date -u +"%Y%m%dT%H%M%SZ")"
REPORT_DIR="${BASE_REPORT_DIR}/${TIMESTAMP}"
if ! mkdir -- "${REPORT_DIR}" 2>/dev/null; then
  seq=1
  while ! mkdir -- "${BASE_REPORT_DIR}/${TIMESTAMP}_${seq}" 2>/dev/null; do
    seq=$((seq + 1))
  done
  REPORT_DIR="${BASE_REPORT_DIR}/${TIMESTAMP}_${seq}"
fi
RUN_ID="$(basename -- "${REPORT_DIR}")"

EXEC_SUMMARY="${REPORT_DIR}/executive_summary.md"
FINDINGS_MD="${REPORT_DIR}/findings.md"
SRC_TXT="${REPORT_DIR}/source_inspection.txt"
CERT_TXT="${REPORT_DIR}/certificate_validation.txt"
GW_TXT="${REPORT_DIR}/gateway_security.txt"
CRED_TXT="${REPORT_DIR}/credential_lifecycle.txt"
WS_TXT="${REPORT_DIR}/websocket_revocation.txt"
TEST_TXT="${REPORT_DIR}/test_results.txt"
STATUS_TXT="${REPORT_DIR}/audit_status.txt"

touch -- "${EXEC_SUMMARY}" "${FINDINGS_MD}" "${SRC_TXT}" "${CERT_TXT}" \
         "${GW_TXT}" "${CRED_TXT}" "${WS_TXT}" "${TEST_TXT}" "${STATUS_TXT}"

log_status() {
  local section="$1"
  local code="$2"
  local note="${3:-}"
  printf '[%s] section=%s exit_code=%s %s\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" "$section" "$code" "$note" >> "${STATUS_TXT}"
}

# Best-effort pattern redaction only; does NOT guarantee comprehensive secret removal.
redact_stream() {
  sed -E \
    -e 's/(PRIVATE KEY-----).*(-----END)/\1[REDACTED]\2/g' \
    -e 's/(BEGIN CERTIFICATE-----).*/\1 [REDACTED_PEM_BODY]/g' \
    -e 's/(GATEWAY_AUTH_TOKEN["'\''=: ]+)[^"'\'' ,;]+/\1[REDACTED]/gi' \
    -e 's/(PASSWORD["'\''=: ]+)[^"'\'' ,;]+/\1[REDACTED]/gi' \
    -e 's/(SECRET["'\''=: ]+)[^"'\'' ,;]+/\1[REDACTED]/gi' \
    -e 's/(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/[REDACTED_JWT]/g'
}

safe_excerpt() {
  local rel="$1"
  local pattern="$2"
  local out="$3"
  local full="${REPO_ROOT}/${rel}"
  {
    printf '\n--- %s ---\n' "$rel"
    if [[ ! -f "$full" ]]; then
      printf 'FILE_NOT_FOUND: %s\n' "$rel"
      return 0
    fi
  } >> "$out"

  local grep_out=""
  local grep_rc=0
  set +e
  grep_out="$(grep -nE "$pattern" "$full" 2>&1)"
  grep_rc=$?
  set -e

  if [[ "$grep_rc" -eq 0 ]]; then
    printf '%s\n' "$grep_out" | redact_stream >> "$out"
    return 0
  elif [[ "$grep_rc" -eq 1 ]]; then
    printf '(no matches)\n' >> "$out"
    return 0
  else
    printf 'AUDIT_ERROR: grep_failed exit_code=%s file=%s detail=%s\n' "$grep_rc" "$rel" "$(printf '%s' "$grep_out" | redact_stream)" >> "$out"
    log_status "safe_excerpt" "$grep_rc" "AUDIT_ERROR file=${rel}"
    return 1
  fi
}

check_tool() {
  local tool="$1"
  if command -v "$tool" >/dev/null 2>&1; then
    printf 'tool=%s status=AVAILABLE path=%s\n' "$tool" "$(command -v "$tool")" >> "${SRC_TXT}"
    return 0
  fi
  printf 'tool=%s status=MISSING\n' "$tool" >> "${SRC_TXT}"
  return 1
}

# --- Section 0: Repository Identity & Tool Checks ---
GIT_BRANCH="UNAVAILABLE_NO_GIT"
GIT_COMMIT="UNAVAILABLE_NO_GIT"
GIT_STATUS="UNAVAILABLE_NO_GIT"
{
  printf 'Batch 6 mTLS Security Audit — Source Inspection\n'
  printf 'run_id=%s\n' "$RUN_ID"
  printf 'repo_root=%s\n' "$REPO_ROOT"
  printf 'invoked_from=%s\n' "$(pwd -P)"
} >> "${SRC_TXT}"

if command -v git >/dev/null 2>&1 && [[ -d "${REPO_ROOT}/.git" ]]; then
  GIT_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo 'UNKNOWN')"
  GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo 'UNKNOWN')"
  GIT_STATUS="$(git -C "${REPO_ROOT}" status --porcelain=v1 2>/dev/null || echo 'UNKNOWN')"
  [[ -z "$GIT_STATUS" ]] && GIT_STATUS="CLEAN"
  log_status "git_identity" 0 "branch=${GIT_BRANCH} commit=${GIT_COMMIT}"
else
  log_status "git_identity" 0 "no_git_directory_detected"
fi

{
  printf 'git_branch=%s\n' "$GIT_BRANCH"
  printf 'git_commit=%s\n' "$GIT_COMMIT"
  printf 'git_working_tree=%s\n' "$(printf '%s' "$GIT_STATUS" | tr '\n' ';')"
  printf '\n--- Dependency Checks ---\n'
} >> "${SRC_TXT}"

HAS_PYTHON3=0
check_tool bash || true
check_tool grep || true
check_tool sed || true
if check_tool python3; then HAS_PYTHON3=1; fi
check_tool git || true
check_tool openssl || true
check_tool rg || true

CORE_FILES=(
  "app/services/agent_auth.py"
  "app/api/agent_ws_routes.py"
  "app/services/cluster_registry.py"
  "app/services/certificate_authority.py"
  "app/services/agent_connection_manager.py"
  "app/services/enrollment_service.py"
  "app/database.py"
  "gateway/nginx.conf.template"
)

MISSING_CORE=0
printf '\n--- Core File Inventory ---\n' >> "${SRC_TXT}"
for rel in "${CORE_FILES[@]}"; do
  if [[ -f "${REPO_ROOT}/${rel}" ]]; then
    printf 'PRESENT %s (%s lines)\n' "$rel" "$(wc -l < "${REPO_ROOT}/${rel}")" >> "${SRC_TXT}"
  else
    printf 'ABSENT  %s\n' "$rel" >> "${SRC_TXT}"
    MISSING_CORE=$((MISSING_CORE + 1))
  fi
done
log_status "source_inventory" 0 "checked=${#CORE_FILES[@]} missing=${MISSING_CORE}"

# --- AUTH-01, AUTH-02, AUTH-06 (Conservative Statement-Level CFG & Structural AST) ---
{
  printf 'AUTH-01 (Subject Identity Statement-Level CFG), AUTH-02 (SAN Rejection Branch), AUTH-06 (Static AST Presence/Structure)\n'
  printf 'run_id=%s\n' "$RUN_ID"
} >> "${CERT_TXT}"

AUTH01_STATUS="NEEDS_VERIFICATION"
AUTH02_STATUS="NEEDS_VERIFICATION"
AUTH06_STATUS="NEEDS_VERIFICATION"
AUTH01_SEVERITY="Pending Verification"

if [[ "$HAS_PYTHON3" -eq 1 ]] && [[ -f "${REPO_ROOT}/app/services/agent_auth.py" ]]; then
  set +e
  PY_CERT_OUT="$(python3 - "${REPO_ROOT}/app/services/agent_auth.py" "${REPO_ROOT}/app/services/certificate_authority.py" <<'PYEOF'
import ast, os, sys

auth_path, ca_path = sys.argv[1], sys.argv[2]
with open(auth_path) as f:
    auth_src = f.read()
auth_tree = ast.parse(auth_src, filename=auth_path)

def find_func(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None

def is_len_var(e, var_name):
    return (isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and e.func.id == "len"
            and len(e.args) == 1 and not e.keywords
            and isinstance(e.args[0], ast.Name) and e.args[0].id == var_name)

def direct_len_cmp(expr, var_name, expected_op):
    if not isinstance(expr, ast.Compare) or len(expr.ops) != 1 or len(expr.comparators) != 1:
        return False
    if not isinstance(expr.ops[0], expected_op):
        return False
    l, r = expr.left, expr.comparators[0]
    return (is_len_var(l, var_name) and isinstance(r, ast.Constant) and r.value == 1) or (
            is_len_var(r, var_name) and isinstance(l, ast.Constant) and l.value == 1)

def proven_on_true(expr, var_name):
    if direct_len_cmp(expr, var_name, ast.Eq):
        return True
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        return any(proven_on_true(v, var_name) for v in expr.values)
    return False

def proven_on_false(expr, var_name):
    if direct_len_cmp(expr, var_name, ast.NotEq):
        return True
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return any(proven_on_false(v, var_name) for v in expr.values)
    return False

def block_definitely_terminates(stmts):
    for st in stmts:
        if isinstance(st, (ast.Raise, ast.Return)):
            return True
        if isinstance(st, ast.If) and st.orelse:
            if block_definitely_terminates(st.body) and block_definitely_terminates(st.orelse):
                return True
    return False

def expr_has_zero_index(expr, targets):
    hits = []
    for n in ast.walk(expr):
        if (isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name)
                and n.value.id in targets
                and isinstance(n.slice, ast.Constant) and n.slice.value == 0):
            hits.append((n.value.id, getattr(n, "lineno", 0)))
    return hits

def target_names_assigned(stmt, targets):
    assigned = set()
    if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        tgts = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        for t in tgts:
            for n in ast.walk(t):
                if isinstance(n, ast.Name) and n.id in targets:
                    assigned.add(n.id)
    return assigned

def has_potential_mutation_or_alias(stmt, var_name):
    # Conservatively detect mutations, reassignments, method calls, helper calls,
    # deletions, or aliasing affecting var_name. Excludes pure len(var_name) and
    # pure var_name[0] read subscripts.
    if isinstance(stmt, ast.Delete):
        if any(isinstance(n, ast.Name) and n.id == var_name for n in ast.walk(stmt)):
            return True
    if var_name in target_names_assigned(stmt, (var_name,)):
        return True
    # Method calls (var.pop(), var.append(), etc.) or helper calls passing var
    for n in ast.walk(stmt):
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == var_name:
                return True
            if is_len_var(n, var_name):
                continue
            for arg in list(n.args) + [kw.value for kw in n.keywords]:
                if isinstance(arg, ast.Name) and arg.id == var_name:
                    return True
                if any(isinstance(sub, ast.Name) and sub.id == var_name for sub in ast.walk(arg)):
                    # Allow pure var_name[0] element reads passed to a helper without invalidating list length
                    if not (isinstance(arg, ast.Subscript) and isinstance(arg.value, ast.Name)
                            and arg.value.id == var_name and isinstance(arg.slice, ast.Constant) and arg.slice.value == 0):
                        return True
    # Aliasing via assignment RHS referencing bare var_name (e.g. alias = cn_attrs)
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
        val = stmt.value
        if isinstance(val, ast.Name) and val.id == var_name:
            return True
        if isinstance(val, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
            if any(isinstance(sub, ast.Name) and sub.id == var_name for sub in ast.walk(val)):
                return True
    return False

def analyze_auth01(fn_node, targets=("cn_attrs", "ou_attrs")):
    # Conservative statement-level control-flow check (NOT complete CFG analysis).
    # Each [0] access is classified as GUARDED, UNGUARDED, or AMBIGUOUS.
    records = []
    ambiguous_vars = set()

    def walk_block(stmts, guarded_in):
        guarded = set(guarded_in)
        for st in stmts:
            # Handle complex/nested control flow conservatively without guessing dominance
            if isinstance(st, (ast.Try, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
                               ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                sub_hits = expr_has_zero_index(st, targets)
                for var, ln in sub_hits:
                    records.append((var, ln, "AMBIGUOUS"))
                    ambiguous_vars.add(var)
                for v in targets:
                    if any(isinstance(n, ast.Name) and n.id == v for n in ast.walk(st)):
                        guarded.discard(v)
                        ambiguous_vars.add(v)
                continue

            if isinstance(st, ast.If):
                # Check [0] indices inside test expression itself
                test_hits = expr_has_zero_index(st.test, targets)
                for var, ln in test_hits:
                    if var in ambiguous_vars:
                        records.append((var, ln, "AMBIGUOUS"))
                    elif var in guarded:
                        records.append((var, ln, "GUARDED"))
                    else:
                        records.append((var, ln, "AMBIGUOUS"))
                        ambiguous_vars.add(var)

                # If test expression itself could mutate/alias a target, invalidate guard
                for v in targets:
                    if has_potential_mutation_or_alias(ast.Expr(value=st.test), v):
                        guarded.discard(v)
                        ambiguous_vars.add(v)

                then_pos = {v for v in targets if proven_on_true(st.test, v) and v not in ambiguous_vars}
                else_pos = {v for v in targets if proven_on_false(st.test, v) and v not in ambiguous_vars}

                then_guarded = walk_block(st.body, guarded | then_pos)
                else_guarded = walk_block(st.orelse, guarded | else_pos) if st.orelse else (guarded | else_pos)

                then_term = then_guarded is None
                else_term = else_guarded is None

                if then_term and else_term:
                    return None
                elif then_term:
                    guarded = set(else_guarded)
                elif else_term:
                    guarded = set(then_guarded)
                else:
                    guarded = then_guarded & else_guarded
                continue

            if isinstance(st, (ast.Raise, ast.Return)):
                for var, ln in expr_has_zero_index(st, targets):
                    if var in ambiguous_vars:
                        records.append((var, ln, "AMBIGUOUS"))
                    else:
                        records.append((var, ln, "GUARDED" if var in guarded else "UNGUARDED"))
                return None

            # Simple statements: check [0] indices before invalidating on mutation/aliasing
            for var, ln in expr_has_zero_index(st, targets):
                if var in ambiguous_vars:
                    records.append((var, ln, "AMBIGUOUS"))
                else:
                    records.append((var, ln, "GUARDED" if var in guarded else "UNGUARDED"))

            # Invalidate guards when mutation, reassignment, method call, helper call, or aliasing occurs
            for v in targets:
                if has_potential_mutation_or_alias(st, v):
                    guarded.discard(v)
                    ambiguous_vars.add(v)

        return guarded

    walk_block(fn_node.body, set())

    if not records:
        return "NEEDS_VERIFICATION", "no_zero_index_access_observed", records
    if any(r[2] == "AMBIGUOUS" for r in records):
        return "NEEDS_VERIFICATION", "nested_or_ambiguous_control_flow_around_index", records
    if all(r[2] == "GUARDED" for r in records):
        return "PASS", "all_observed_zero_indices_guarded_by_terminating_exact_len_1_check", records
    if any(r[2] == "UNGUARDED" for r in records):
        unguarded_refs = [f"{v}@L{ln}" for v, ln, st in records if st == "UNGUARDED"]
        return "CONFIRMED", f"unguarded_zero_index_path_observed:{','.join(unguarded_refs)}", records
    return "NEEDS_VERIFICATION", "control_flow_relationship_not_established", records

fn = find_func(auth_tree, "authenticate_agent_certificate")
if fn is None:
    print("AUTH01=NEEDS_VERIFICATION|reason=authenticate_agent_certificate_not_found")
    print("AUTH02=NEEDS_VERIFICATION|reason=authenticate_agent_certificate_not_found")
    print("AUTH06=NEEDS_VERIFICATION|reason=authenticate_agent_certificate_not_found")
    sys.exit(0)

a1_status, a1_reason, a1_records = analyze_auth01(fn)
print(f"AUTH01_INDEX_RECORDS={a1_records}")
print(f"AUTH01={a1_status}|reason={a1_reason}")

# AUTH-02: require exact single URI SAN comparison AND terminating rejection branch
san_reject_branch = False
for st in fn.body:
    if isinstance(st, ast.If) and block_definitely_terminates(st.body) and not st.orelse:
        t = st.test
        if (isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.NotEq)
                and isinstance(t.left, ast.Name) and t.left.id == "san_uris"
                and isinstance(t.comparators[0], ast.List) and len(t.comparators[0].elts) == 1
                and isinstance(t.comparators[0].elts[0], ast.Name) and t.comparators[0].elts[0].id == "expected_san"):
            san_reject_branch = True
print(f"AUTH02_REJECT_BRANCH_VERIFIED={san_reject_branch}")
print(f"AUTH02={'PASS' if san_reject_branch else 'NEEDS_VERIFICATION'}|reason={'exact_single_uri_san_with_terminating_rejection_branch' if san_reject_branch else 'san_rejection_branch_not_established'}")

# AUTH-06: static AST presence/structural inspection only (NOT executable security proof)
def has_validity_raise_indicator(func_node, attr_name, op_type):
    for st in ast.walk(func_node):
        if isinstance(st, ast.If) and block_definitely_terminates(st.body) and isinstance(st.test, ast.Compare):
            if any(isinstance(op, op_type) for op in st.test.ops):
                if any(isinstance(n, ast.Attribute) and n.attr == attr_name for n in ast.walk(st.test.left)):
                    return True
    return False

def has_call_kw_bool(func_node, call_attr, kw_name, expected_val):
    for n in ast.walk(func_node):
        if isinstance(n, ast.Call):
            name = n.func.attr if isinstance(n.func, ast.Attribute) else (n.func.id if isinstance(n.func, ast.Name) else "")
            if name == call_attr:
                for kw in n.keywords:
                    if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is expected_val:
                        return True
    return False

def has_call_name(node, target_name):
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            name = n.func.attr if isinstance(n.func, ast.Attribute) else (n.func.id if isinstance(n.func, ast.Name) else "")
            if name == target_name:
                return True
    return False

auth_indicators = {
    "not_valid_before_raise_indicator": has_validity_raise_indicator(fn, "not_valid_before_utc", ast.Gt),
    "not_valid_after_raise_indicator": has_validity_raise_indicator(fn, "not_valid_after_utc", ast.LtE),
    "verify_directly_issued_by_present": has_call_name(fn, "verify_directly_issued_by"),
    "basic_constraints_ref_present": any(isinstance(n, ast.Attribute) and n.attr == "BasicConstraints" for n in ast.walk(fn)),
    "key_usage_ref_present": any(isinstance(n, ast.Attribute) and n.attr == "KeyUsage" for n in ast.walk(fn)),
    "eku_client_auth_ref_present": any(isinstance(n, ast.Attribute) and n.attr == "CLIENT_AUTH" for n in ast.walk(fn)),
}
ca_indicators = {}
if os.path.isfile(ca_path):
    with open(ca_path) as f:
        ca_tree = ast.parse(f.read(), filename=ca_path)
    sign_fn = find_func(ca_tree, "sign_agent_csr")
    key_fn = find_func(ca_tree, "_check_key_strength")
    rsa_const_ok = any(
        isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "MIN_RSA_KEY_SIZE" for t in n.targets)
        and isinstance(n.value, ast.Constant) and isinstance(n.value.value, int) and n.value.value >= 2048
        for n in ca_tree.body
    )
    rsa_raise_ind = key_fn is not None and any(
        isinstance(st, ast.If) and block_definitely_terminates(st.body)
        and any(isinstance(n, ast.Attribute) and n.attr == "key_size" for n in ast.walk(st.test))
        for st in ast.walk(key_fn)
    )
    ca_indicators = {
        "rsa_min_2048_indicator": rsa_const_ok and rsa_raise_ind,
        "sha256_sign_arg_present": sign_fn is not None and has_call_name(sign_fn, "SHA256"),
        "basic_constraints_ca_false_arg": sign_fn is not None and has_call_kw_bool(sign_fn, "BasicConstraints", "ca", False),
        "key_usage_digital_signature_true_arg": sign_fn is not None and has_call_kw_bool(sign_fn, "KeyUsage", "digital_signature", True),
        "eku_client_auth_ref_present": sign_fn is not None and any(isinstance(n, ast.Attribute) and n.attr == "CLIENT_AUTH" for n in ast.walk(sign_fn)),
        "san_uri_constructed_present": sign_fn is not None and has_call_name(sign_fn, "UniformResourceIdentifier"),
        "random_serial_number_present": sign_fn is not None and has_call_name(sign_fn, "random_serial_number"),
    }
print(f"AUTH06_AUTH_AST_INDICATORS={auth_indicators}")
print(f"AUTH06_ISSUANCE_AST_INDICATORS={ca_indicators}")
print("AUTH06=NEEDS_VERIFICATION|reason=static_ast_presence_structural_inspection_only_runtime_binding_unproven")
PYEOF
)"
  PY_CERT_RC=$?
  set -e
  printf '%s\n' "$PY_CERT_OUT" >> "${CERT_TXT}"
  if [[ "$PY_CERT_RC" -ne 0 ]]; then
    AUTH01_STATUS="AUDIT_ERROR"
    AUTH02_STATUS="AUDIT_ERROR"
    AUTH06_STATUS="AUDIT_ERROR"
    AUTH01_SEVERITY="Audit Error"
    log_status "certificate_validation" "$PY_CERT_RC" "AUDIT_ERROR ast_analysis_failed"
  else
    AUTH01_STATUS="$(printf '%s\n' "$PY_CERT_OUT" | sed -n 's/^AUTH01=\([^|]*\).*/\1/p' | head -n 1)"
    AUTH02_STATUS="$(printf '%s\n' "$PY_CERT_OUT" | sed -n 's/^AUTH02=\([^|]*\).*/\1/p' | head -n 1)"
    AUTH06_STATUS="$(printf '%s\n' "$PY_CERT_OUT" | sed -n 's/^AUTH06=\([^|]*\).*/\1/p' | head -n 1)"
    [[ -z "$AUTH01_STATUS" ]] && AUTH01_STATUS="AUDIT_ERROR"
    [[ -z "$AUTH02_STATUS" ]] && AUTH02_STATUS="AUDIT_ERROR"
    [[ -z "$AUTH06_STATUS" ]] && AUTH06_STATUS="AUDIT_ERROR"
    case "$AUTH01_STATUS" in
      CONFIRMED) AUTH01_SEVERITY="Medium" ;;
      PASS) AUTH01_SEVERITY="Info / None" ;;
      AUDIT_ERROR) AUTH01_SEVERITY="Audit Error" ;;
      *) AUTH01_SEVERITY="Pending Verification" ;;
    esac
    log_status "certificate_validation" 0 "AUTH-01=${AUTH01_STATUS} AUTH-02=${AUTH02_STATUS} AUTH-06=${AUTH06_STATUS}"
  fi
else
  log_status "certificate_validation" 0 "missing_python3_or_agent_auth"
fi

# --- AUTH-03: Gateway Trust Boundary & YAML NetworkPolicy Discovery (No blanket || true) ---
{
  printf 'AUTH-03: Gateway Trust Boundary & YAML NetworkPolicy Discovery (Field Inspection Only)\n'
  printf 'run_id=%s\n' "$RUN_ID"
} >> "${GW_TXT}"

AUTH03_STATUS="NEEDS_VERIFICATION"
GW_EXCERPT_ERR=0
safe_excerpt "gateway/nginx.conf.template" \
  "ssl_verify_client|ssl_client_certificate|ssl_protocols|ssl_verify_depth|proxy_set_header|proxy_pass|location " \
  "${GW_TXT}" || GW_EXCERPT_ERR=1
safe_excerpt "app/api/agent_ws_routes.py" \
  "_is_trusted_gateway_request|_extract_client_cert_pem|x-kube-insightai-gateway-auth|x-kube-insightai-client-cert|compare_digest|unquote|websocket\.accept" \
  "${GW_TXT}" || GW_EXCERPT_ERR=1

if [[ "$GW_EXCERPT_ERR" -eq 1 ]]; then
  AUTH03_STATUS="AUDIT_ERROR"
fi

if [[ "$HAS_PYTHON3" -eq 1 ]] && [[ -d "${REPO_ROOT}/kubernetes-manifests" ]]; then
  set +e
  PY_GW_OUT="$(python3 - "${REPO_ROOT}/kubernetes-manifests" <<'PYEOF' 2>&1
import os, sys
try:
    import yaml
except ImportError:
    print("YAML_PARSER=UNAVAILABLE")
    print("NOTE: Install PyYAML to inspect Kubernetes NetworkPolicy manifests; status remains NEEDS_VERIFICATION.")
    sys.exit(0)

root = sys.argv[1]
manifests_parsed = 0
policies = []
parse_errors = []
for dp, _, fns in os.walk(root):
    for fn in sorted(fns):
        if not fn.endswith((".yaml", ".yml")):
            continue
        fp = os.path.join(dp, fn)
        rel = os.path.relpath(fp, os.path.dirname(root))
        try:
            with open(fp) as f:
                docs = list(yaml.safe_load_all(f))
            manifests_parsed += 1
        except Exception as exc:
            parse_errors.append(f"{rel}: {type(exc).__name__}: {exc}")
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") == "NetworkPolicy":
                spec = doc.get("spec") or {}
                selector = spec.get("podSelector")
                policy_types = spec.get("policyTypes")
                ingress = spec.get("ingress")
                policies.append({
                    "file": rel,
                    "apiVersion": doc.get("apiVersion"),
                    "name": (doc.get("metadata") or {}).get("name"),
                    "podSelector": selector,
                    "policyTypes": policy_types,
                    "ingress_rules": len(ingress) if isinstance(ingress, list) else 0,
                })

print("YAML_PARSER=PyYAML")
print(f"MANIFESTS_PARSED={manifests_parsed}")
print(f"YAML_PARSE_ERRORS={len(parse_errors)}")
for pe in parse_errors:
    print(f"  PARSE_ERROR: {pe}")
print(f"NETWORK_POLICY_COUNT={len(policies)}")
for pol in policies:
    print(f"  NetworkPolicy: {pol}")
print("NOTE: YAML NetworkPolicy discovery and field inspection only (not effective selector/port enforcement analysis); live cluster unverified.")
PYEOF
)"
  PY_GW_RC=$?
  set -e
  printf '%s\n' "$PY_GW_OUT" >> "${GW_TXT}"

  if [[ "$PY_GW_RC" -ne 0 ]]; then
    AUTH03_STATUS="AUDIT_ERROR"
    log_status "gateway_security" "$PY_GW_RC" "AUDIT_ERROR unexpected_yaml_inspection_execution_error"
  else
    YAML_PARSER_VAL="$(printf '%s\n' "$PY_GW_OUT" | sed -n 's/^YAML_PARSER=\(.*\)/\1/p' | head -n 1)"
    YAML_ERR_CNT="$(printf '%s\n' "$PY_GW_OUT" | sed -n 's/^YAML_PARSE_ERRORS=\([0-9]*\).*/\1/p' | head -n 1)"
    if [[ "$YAML_PARSER_VAL" == "UNAVAILABLE" ]]; then
      [[ "$AUTH03_STATUS" != "AUDIT_ERROR" ]] && AUTH03_STATUS="NEEDS_VERIFICATION"
      log_status "gateway_security" 0 "AUTH-03=${AUTH03_STATUS} yaml_parser=UNAVAILABLE"
    elif [[ -n "$YAML_ERR_CNT" ]] && [[ "$YAML_ERR_CNT" -gt 0 ]]; then
      AUTH03_STATUS="AUDIT_ERROR"
      log_status "gateway_security" 1 "AUTH-03=${AUTH03_STATUS} yaml_parse_errors=${YAML_ERR_CNT}"
    else
      log_status "gateway_security" 0 "AUTH-03=${AUTH03_STATUS} yaml_parser=${YAML_PARSER_VAL:-UNKNOWN}"
    fi
  fi
else
  printf 'YAML_PARSER=SKIPPED_NO_PYTHON3_OR_MANIFEST_DIR\n' >> "${GW_TXT}"
  log_status "gateway_security" 0 "AUTH-03=${AUTH03_STATUS} skipped_no_python3_or_manifest_dir"
fi

# --- AUTH-04: Credential Lifecycle (Strict Query Ownership & Independent Predicates) ---
{
  printf 'AUTH-04: Credential Lifecycle (Strict SQLAlchemy Query Ownership & Independent Predicates)\n'
  printf 'run_id=%s\n' "$RUN_ID"
} >> "${CRED_TXT}"

AUTH04_STATUS="NEEDS_VERIFICATION"
AUTH04_SEVERITY="Pending Verification"
if [[ "$HAS_PYTHON3" -eq 1 ]] && [[ -f "${REPO_ROOT}/app/services/cluster_registry.py" ]]; then
  set +e
  PY_CRED_OUT="$(python3 - "${REPO_ROOT}/app/services/cluster_registry.py" "${REPO_ROOT}/app/services/agent_auth.py" <<'PYEOF'
import ast, os, sys

reg_path, auth_path = sys.argv[1], sys.argv[2]
with open(reg_path) as f:
    reg_src = f.read()
reg_tree = ast.parse(reg_src, filename=reg_path)

def find_func(tree, name):
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name:
            return n
    return None

status_fn = find_func(reg_tree, "get_enrollment_status")
if status_fn is None:
    print("AUTH04_SEVERITY=Pending Verification")
    print("AUTH04=NEEDS_VERIFICATION|reason=get_enrollment_status_not_found")
    sys.exit(0)

def _is_attr_pair(node, obj_name, attr_name):
    return (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == obj_name and node.attr == attr_name)

def iter_function_scope_stmts(stmts):
    # Walk statements belonging strictly to the function's own scope.
    # Do NOT descend into nested FunctionDef, AsyncFunctionDef, ClassDef, or Lambda.
    for st in stmts:
        yield st
        if isinstance(st, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            yield from iter_function_scope_stmts(st.body)
            if hasattr(st, "orelse") and st.orelse:
                yield from iter_function_scope_stmts(st.orelse)
        elif isinstance(st, ast.Try):
            yield from iter_function_scope_stmts(st.body)
            for h in st.handlers:
                yield from iter_function_scope_stmts(h.body)
            if st.orelse:
                yield from iter_function_scope_stmts(st.orelse)
            if st.finalbody:
                yield from iter_function_scope_stmts(st.finalbody)

def _is_verified_utc_now_call(node, module_tree, depth=0):
    if depth > 2 or not isinstance(node, ast.Call):
        return False
    # Explicitly verify datetime.now(timezone.utc) or datetime.utcnow()
    if isinstance(node.func, ast.Attribute):
        owner = node.func.value
        attr = node.func.attr
        owner_is_dt = (
            (isinstance(owner, ast.Name) and owner.id == "datetime")
            or (isinstance(owner, ast.Attribute) and owner.attr == "datetime")
        )
        if owner_is_dt and attr == "utcnow" and not node.args and not node.keywords:
            return True
        if owner_is_dt and attr == "now":
            tz_node = None
            if len(node.args) == 1 and not node.keywords:
                tz_node = node.args[0]
            elif not node.args and len(node.keywords) == 1 and node.keywords[0].arg == "tz":
                tz_node = node.keywords[0].value
            if tz_node is not None:
                if _is_attr_pair(tz_node, "timezone", "utc"):
                    return True
                if isinstance(tz_node, ast.Attribute) and tz_node.attr == "utc" and isinstance(tz_node.value, ast.Attribute) and tz_node.value.attr == "timezone":
                    return True
        return False
    # Local helper call: verify its definition in the same module returns a verified UTC now expression
    if isinstance(node.func, ast.Name) and not node.args and not node.keywords:
        helper_fn = None
        for mod_st in module_tree.body:
            if isinstance(mod_st, ast.FunctionDef) and mod_st.name == node.func.id:
                helper_fn = mod_st
                break
        if helper_fn is not None and len(helper_fn.body) >= 1:
            ret_stmts = [s for s in iter_function_scope_stmts(helper_fn.body) if isinstance(s, ast.Return)]
            if len(ret_stmts) == 1 and ret_stmts[0].value is not None:
                return _is_verified_utc_now_call(ret_stmts[0].value, module_tree, depth + 1)
    return False

def _is_verified_time_operand(node, scope_stmts, assign_line, module_tree):
    if isinstance(node, ast.Call):
        ok = _is_verified_utc_now_call(node, module_tree)
        return ok, ("verified_utc_call" if ok else "unverified_call_expr")
    if isinstance(node, ast.Name):
        var_assigns = [
            s for s in scope_stmts
            if isinstance(s, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == node.id for t in s.targets)
            and getattr(s, "lineno", 0) < assign_line
        ]
        if len(var_assigns) == 0:
            return False, f"unassigned_or_param_time_var:{node.id}"
        if len(var_assigns) > 1:
            return False, f"multiple_assignments_to_time_var:{node.id}"
        rhs_val = var_assigns[0].value
        ok = _is_verified_utc_now_call(rhs_val, module_tree)
        return ok, (f"verified_var_from_utc_call:{node.id}" if ok else f"unverified_var_assignment:{node.id}")
    return False, f"unsupported_time_expr_type:{type(node).__name__}"

# Inspect ONLY assignments belonging to get_enrollment_status() own scope (exclude nested functions/classes)
scope_stmts = list(iter_function_scope_stmts(status_fn.body))
assigns = [
    stmt for stmt in scope_stmts
    if isinstance(stmt, ast.Assign)
    and any(isinstance(t, ast.Name) and t.id == "active_credential" for t in stmt.targets)
]

assign_line = None
query_recognized = False
query_reason = "ok"
where_args = []
unrecognized_where_args = []
cluster_pred = "NOT_EVALUATED"
revocation_pred = "NOT_EVALUATED"
expiry_pred = "NOT_EVALUATED"
expiry_op = None
expiry_rhs = None
expiry_time_detail = None

if len(assigns) == 0:
    query_reason = "active_credential_assignment_not_found"
elif len(assigns) > 1:
    query_reason = f"duplicate_active_credential_assignments:{len(assigns)}"
else:
    stmt = assigns[0]
    assign_line = stmt.lineno
    val = stmt.value
    # Verify exact direct ownership: db.scalar(select(ClusterAgentCredential).where(...))
    if not (isinstance(val, ast.Call) and _is_attr_pair(val.func, "db", "scalar") and len(val.args) == 1 and not val.keywords):
        query_reason = "value_not_direct_db_scalar_single_arg_call"
    else:
        # Unwrap only non-filtering trailing SQLAlchemy calls (.order_by, .limit)
        # while verifying direct chain ownership: db.scalar(select(ClusterAgentCredential).where(...)[.order_by/.limit])
        q = val.args[0]
        allowed_tail = {"order_by", "limit"}
        while isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute) and q.func.attr in allowed_tail:
            q = q.func.value
        if not (isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute) and q.func.attr == "where" and not q.keywords):
            query_reason = "scalar_arg_not_direct_where_call_after_allowed_tail"
        else:
            sel = q.func.value
            if not (isinstance(sel, ast.Call) and isinstance(sel.func, ast.Name) and sel.func.id == "select"
                    and len(sel.args) == 1 and not sel.keywords
                    and isinstance(sel.args[0], ast.Name) and sel.args[0].id == "ClusterAgentCredential"):
                query_reason = "where_receiver_not_direct_select_ClusterAgentCredential"
            else:
                query_recognized = True
                cluster_pred = "ABSENT"
                revocation_pred = "ABSENT"
                expiry_pred = "ABSENT"
                for arg in q.args:
                    seg_txt = ast.get_source_segment(reg_src, arg) or type(arg).__name__
                    where_args.append(seg_txt)
                    matched = False
                    if isinstance(arg, ast.Compare) and len(arg.ops) == 1 and len(arg.comparators) == 1:
                        op, rhs = arg.ops[0], arg.comparators[0]
                        if _is_attr_pair(arg.left, "ClusterAgentCredential", "cluster_id"):
                            matched = True
                            if isinstance(op, ast.Eq) and _is_attr_pair(rhs, "cluster", "id"):
                                cluster_pred = "PRESENT"
                            else:
                                cluster_pred = "UNSUPPORTED"
                        elif _is_attr_pair(arg.left, "ClusterAgentCredential", "expires_at"):
                            matched = True
                            expiry_op = type(op).__name__
                            expiry_rhs = ast.get_source_segment(reg_src, rhs) or type(rhs).__name__
                            if not isinstance(op, ast.Gt):
                                expiry_pred = "UNSUPPORTED_OPERATOR"
                            else:
                                ok_time, expiry_time_detail = _is_verified_time_operand(rhs, scope_stmts, assign_line, reg_tree)
                                expiry_pred = "PRESENT_STRICT_GT_NOW" if ok_time else "UNSUPPORTED_TIME_EXPR"
                    elif (isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute)
                          and arg.func.attr == "is_" and len(arg.args) == 1 and not arg.keywords
                          and _is_attr_pair(arg.func.value, "ClusterAgentCredential", "revoked_at")):
                        matched = True
                        if isinstance(arg.args[0], ast.Constant) and arg.args[0].value is None:
                            revocation_pred = "PRESENT"
                        else:
                            revocation_pred = "UNSUPPORTED"
                    if not matched:
                        unrecognized_where_args.append(seg_txt)

print(f"enrollment_active_credential_line={assign_line}")
print(f"query_assignment_count={len(assigns)}")
print(f"query_structure_recognized={query_recognized}")
print(f"query_structure_reason={query_reason}")
print(f"where_clause_args={where_args}")
print(f"unrecognized_where_args={unrecognized_where_args}")
print(f"predicate_cluster={cluster_pred}")
print(f"predicate_revocation={revocation_pred}")
print(f"predicate_expiry={expiry_pred}")
print(f"expiry_operator={expiry_op}")
print(f"expiry_rhs_expr={expiry_rhs}")
print(f"expiry_time_detail={expiry_time_detail}")

# Separate authentication-path indicator check (NOT source-string proof of enforcement)
auth_rev_ast_ref = False
auth_exp_ast_ref = False
if os.path.isfile(auth_path):
    with open(auth_path) as f:
        auth_src = f.read()
    auth_tree = ast.parse(auth_src, filename=auth_path)
    afn = find_func(auth_tree, "authenticate_agent_certificate")
    if afn is not None:
        for st in ast.walk(afn):
            if isinstance(st, ast.If) and any(isinstance(b, (ast.Raise, ast.Return)) for b in st.body):
                if any(_is_attr_pair(n, "credential", "revoked_at") for n in ast.walk(st.test)):
                    auth_rev_ast_ref = True
                if any(_is_attr_pair(n, "credential", "expires_at") for n in ast.walk(st.test)):
                    auth_exp_ast_ref = True
print(f"auth_path_revoked_ast_indicator={auth_rev_ast_ref} (NOT proven enforcement)")
print(f"auth_path_expires_ast_indicator={auth_exp_ast_ref} (NOT proven enforcement)")
print("NOTE: Status-display defect is separate from authentication bypass; do not label as bypass without direct auth-path proof.")

if not query_recognized:
    print("AUTH04_SEVERITY=Pending Verification")
    print(f"AUTH04=NEEDS_VERIFICATION|reason=query_unrecognized_or_ambiguous:{query_reason}")
elif unrecognized_where_args:
    print("AUTH04_SEVERITY=Pending Verification")
    print(f"AUTH04=NEEDS_VERIFICATION|reason=unrecognized_or_nested_where_expression_present|count={len(unrecognized_where_args)}|cluster={cluster_pred}|revocation={revocation_pred}|expiry={expiry_pred}")
elif expiry_pred == "UNSUPPORTED_OPERATOR":
    print("AUTH04_SEVERITY=Pending Verification")
    print(f"AUTH04=NEEDS_VERIFICATION|reason=unsupported_expiry_operator:{expiry_op}")
elif expiry_pred == "UNSUPPORTED_TIME_EXPR":
    print("AUTH04_SEVERITY=Pending Verification")
    print(f"AUTH04=NEEDS_VERIFICATION|reason=unverified_expiry_time_expr:{expiry_time_detail}")
elif expiry_pred == "ABSENT":
    print("AUTH04_SEVERITY=Provisional / Pending Verification (display defect only; not proven auth bypass)")
    print(f"AUTH04=CONFIRMED|reason=expiry_predicate_absent_in_enrollment_status_query|cluster={cluster_pred}|revocation={revocation_pred}")
elif cluster_pred != "PRESENT" or revocation_pred != "PRESENT":
    print("AUTH04_SEVERITY=Pending Verification")
    print(f"AUTH04=NEEDS_VERIFICATION|reason=expiry_present_other_predicate_missing_or_unsupported|cluster={cluster_pred}|revocation={revocation_pred}")
else:
    print("AUTH04_SEVERITY=Info / None")
    print("AUTH04=PASS|reason=all_three_predicates_present_with_verified_strict_gt_utc_now")
PYEOF
)"
  PY_CRED_RC=$?
  set -e
  printf '%s\n' "$PY_CRED_OUT" >> "${CRED_TXT}"
  if [[ "$PY_CRED_RC" -ne 0 ]]; then
    AUTH04_STATUS="AUDIT_ERROR"
    AUTH04_SEVERITY="Audit Error"
    log_status "credential_lifecycle" "$PY_CRED_RC" "AUDIT_ERROR ast_analysis_failed"
  else
    AUTH04_STATUS="$(printf '%s\n' "$PY_CRED_OUT" | sed -n 's/^AUTH04=\([^|]*\).*/\1/p' | head -n 1)"
    AUTH04_SEVERITY="$(printf '%s\n' "$PY_CRED_OUT" | sed -n 's/^AUTH04_SEVERITY=\(.*\)/\1/p' | head -n 1)"
    [[ -z "$AUTH04_STATUS" ]] && AUTH04_STATUS="AUDIT_ERROR"
    [[ -z "$AUTH04_SEVERITY" ]] && AUTH04_SEVERITY="Pending Verification"
    log_status "credential_lifecycle" 0 "AUTH-04=${AUTH04_STATUS}"
  fi
else
  log_status "credential_lifecycle" 0 "missing_python3_or_cluster_registry"
fi

# --- AUTH-05: WebSocket Revocation (Static Reference/Function Inspection Only) ---
{
  printf 'AUTH-05: Existing WebSocket Session Revocation Lifecycle (Static Reference/Function Inspection Only)\n'
  printf 'run_id=%s\n' "$RUN_ID"
} >> "${WS_TXT}"

AUTH05_STATUS="NEEDS_VERIFICATION"
if [[ "$HAS_PYTHON3" -eq 1 ]] && [[ -d "${REPO_ROOT}/app" ]]; then
  set +e
  PY_WS_OUT="$(python3 - "${REPO_ROOT}/app" <<'PYEOF'
import ast, os, re, sys

app_dir = sys.argv[1]
refs = []
syntax_errors = []
revoke_fn_uses_conn_mgr = False
ws_loop_checks_revocation = False
hb_checks_revocation = False
dispatch_checks_revocation = False
sweep_checks_revocation = False

for dp, _, fns in os.walk(app_dir):
    for fn in sorted(fns):
        if not fn.endswith(".py"):
            continue
        fp = os.path.join(dp, fn)
        rel = os.path.relpath(fp, os.path.dirname(app_dir))
        with open(fp, errors="replace") as f:
            src = f.read()
        for i, line in enumerate(src.splitlines(), 1):
            if re.search(r"revoke_cluster|agent_connection_manager|\.disconnect\(|event_bus|on_revoke|pubsub", line):
                refs.append(f"{rel}:{i}: {line.strip()[:120]}")
        try:
            tree = ast.parse(src, filename=fp)
        except SyntaxError as exc:
            syntax_errors.append(f"{rel}: {exc}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                seg = ast.get_source_segment(src, node) or ""
                if node.name == "revoke_cluster":
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            cname = (
                                sub.func.attr if isinstance(sub.func, ast.Attribute)
                                else sub.func.id if isinstance(sub.func, ast.Name)
                                else ""
                            )
                            if cname in ("disconnect", "close", "close_fn", "publish", "emit"):
                                revoke_fn_uses_conn_mgr = True
                if node.name == "agent_websocket_endpoint":
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.While):
                            wseg = ast.get_source_segment(src, sub) or ""
                            if "revoked_at" in wseg or "authenticate_agent_certificate" in wseg or "expires_at" in wseg:
                                ws_loop_checks_revocation = True
                if node.name == "record_heartbeat":
                    if "revoked_at" in seg or "expires_at" in seg:
                        hb_checks_revocation = True
                if node.name == "dispatch_operation":
                    if "revoked_at" in seg or "expires_at" in seg:
                        dispatch_checks_revocation = True
                if node.name == "sweep_stale_heartbeats":
                    if "revoked_at" in seg or "expires_at" in seg:
                        sweep_checks_revocation = True

print("call_chain_refs (static grep-like reference scan, not complete call-chain proof):")
for r in refs[:40]:
    print(f"  {r}")
print(f"syntax_errors={len(syntax_errors)}")
for se in syntax_errors:
    print(f"  SYNTAX_ERROR: {se}")
print(f"revoke_cluster_disconnect_indicator={revoke_fn_uses_conn_mgr}")
print(f"ws_message_loop_revocation_indicator={ws_loop_checks_revocation}")
print(f"record_heartbeat_revocation_indicator={hb_checks_revocation}")
print(f"dispatch_operation_revocation_indicator={dispatch_checks_revocation}")
print(f"sweep_revocation_indicator={sweep_checks_revocation}")
print("AUTH05=NEEDS_VERIFICATION|reason=static_repository_reference_function_inspection_only_not_complete_call_chain_proof")
PYEOF
)"
  PY_WS_RC=$?
  set -e
  printf '%s\n' "$PY_WS_OUT" >> "${WS_TXT}"
  if [[ "$PY_WS_RC" -ne 0 ]]; then
    AUTH05_STATUS="AUDIT_ERROR"
    log_status "websocket_revocation" "$PY_WS_RC" "AUDIT_ERROR static_scan_failed"
  else
    AUTH05_STATUS="$(printf '%s\n' "$PY_WS_OUT" | sed -n 's/^AUTH05=\([^|]*\).*/\1/p' | head -n 1)"
    [[ -z "$AUTH05_STATUS" ]] && AUTH05_STATUS="AUDIT_ERROR"
    log_status "websocket_revocation" 0 "AUTH-05=${AUTH05_STATUS}"
  fi
else
  log_status "websocket_revocation" 0 "missing_python3_or_app_dir"
fi

# --- Test Discovery (Strict Default: No pytest Execution) ---
{
  printf 'Targeted Authentication & mTLS Test Discovery\n'
  printf 'run_id=%s\n' "$RUN_ID"
  printf 'opt_in_pytest=%s\n' "$OPT_IN_PYTEST"
  printf 'NOTE: Default mode is discovery-only and does NOT execute pytest.\n'
  printf 'NOTE: A limited string scan does NOT prove tests are side-effect-free (pytest caches, bytecode, fixtures, plugins, and indirect DB/external calls remain possible).\n'
} >> "${TEST_TXT}"

TEST_FILES=()
if [[ -d "${REPO_ROOT}/tests" ]]; then
  while IFS= read -r -d '' tf; do
    base="$(basename -- "$tf")"
    if [[ "$base" =~ (auth|mtls|cert|ws|gateway|cluster_registry|enroll|cred|remote_agent) ]]; then
      TEST_FILES+=("${tf#"${REPO_ROOT}/"}")
    fi
  done < <(find "${REPO_ROOT}/tests" -type f -name "test_*.py" -print0 | sort -z)
fi

{
  [[ -f "${REPO_ROOT}/pytest.ini" ]] && printf 'pytest_config=PRESENT (pytest.ini)\n' || printf 'pytest_config=ABSENT\n'
  printf 'conftest_files=%s\n' "$(find "${REPO_ROOT}/tests" -name "conftest.py" 2>/dev/null | wc -l)"
  printf 'discovered_test_files=%s\n' "${#TEST_FILES[@]}"
  for tf in "${TEST_FILES[@]}"; do
    printf '  - %s\n' "$tf"
  done
} >> "${TEST_TXT}"

TEST_SUMMARY_LINE="DISCOVERY_ONLY_NOT_RUN"
if [[ "$OPT_IN_PYTEST" -eq 0 ]]; then
  if [[ "${#TEST_FILES[@]}" -eq 0 ]]; then
    TEST_SUMMARY_LINE="NO_TESTS_DISCOVERED"
  fi
  printf 'pytest_status=%s\nexit_code=NOT_RUN\n' "$TEST_SUMMARY_LINE" >> "${TEST_TXT}"
  log_status "targeted_pytest" 0 "${TEST_SUMMARY_LINE}"
else
  # Explicitly opt-in mode — clearly outside the strict read-only audit guarantee.
  PYTEST_BIN=""
  for cand in "${REPO_ROOT}/.venv/bin/pytest" "${REPO_ROOT}/venv/bin/pytest" "$(command -v pytest 2>/dev/null || true)"; do
    if [[ -n "$cand" ]] && [[ -x "$cand" ]]; then
      PYTEST_BIN="$cand"
      break
    fi
  done
  printf 'WARNING: opt-in --run-pytest enabled; execution is OUTSIDE strict read-only guarantee (may create caches, bytecode, or run fixtures/plugins/side effects).\n' >> "${TEST_TXT}"
  if [[ "${#TEST_FILES[@]}" -eq 0 ]]; then
    TEST_SUMMARY_LINE="NO_TESTS_DISCOVERED"
    printf 'pytest_status=NO_TESTS_DISCOVERED\nexit_code=NOT_RUN\n' >> "${TEST_TXT}"
    log_status "targeted_pytest" 0 "NO_TESTS_DISCOVERED"
  elif [[ -z "$PYTEST_BIN" ]]; then
    TEST_SUMMARY_LINE="UNAVAILABLE"
    printf 'pytest_status=UNAVAILABLE\nexit_code=NOT_RUN\n' >> "${TEST_TXT}"
    log_status "targeted_pytest" 127 "UNAVAILABLE_NOT_COUNTED_AS_PASS"
  else
    printf 'command=%s -o cache_dir=/tmp/pytest_cache_audit -v --tb=short %s\n' "$PYTEST_BIN" "${TEST_FILES[*]}" >> "${TEST_TXT}"
    set +e
    RAW_PYTEST="$(cd -- "${REPO_ROOT}" && "$PYTEST_BIN" -o cache_dir=/tmp/pytest_cache_audit -v --tb=short "${TEST_FILES[@]}" 2>&1)"
    TEST_EXIT=$?
    set -e
    printf '%s\n' "$RAW_PYTEST" | redact_stream | tail -n 80 >> "${TEST_TXT}"
    printf 'exit_code=%s\n' "$TEST_EXIT" >> "${TEST_TXT}"
    TEST_SUMMARY_LINE="$(printf '%s\n' "$RAW_PYTEST" | grep -E "passed|failed|skipped|error" | tail -n 1 || echo "exit_code=${TEST_EXIT}")"
    log_status "targeted_pytest" "$TEST_EXIT" "opt_in_summary=${TEST_SUMMARY_LINE}"
  fi
fi

# --- Write Findings & Executive Summary ---
cat > "${FINDINGS_MD}" <<EOF
# Batch 6 mTLS Security Audit — Findings

*Run ID:* \`${RUN_ID}\`
*Repository:* \`${REPO_ROOT}\` (branch: \`${GIT_BRANCH}\`, commit: \`${GIT_COMMIT}\`)

| Domain | Audit Status | Severity (if isolated) | Confidence | Basis |
| :--- | :--- | :--- | :--- | :--- |
| **AUTH-01** Certificate Subject Identity | \`${AUTH01_STATUS}\` | ${AUTH01_SEVERITY} | Static-Only (Limited CFG) | Statement-level CFG check of CN/OU \`[0]\` indexing; reports \`NEEDS_VERIFICATION\` for nested/ambiguous control flow (\`certificate_validation.txt\`). |
| **AUTH-02** Subject Alternative Name | \`${AUTH02_STATUS}\` | Low / Info | Static-Only (Medium) | AST check of single URI SAN equality with terminating rejection branch (\`certificate_validation.txt\`). |
| **AUTH-03** Gateway Trust Boundary | \`${AUTH03_STATUS}\` | Info / Ops | Medium | YAML \`NetworkPolicy\` discovery and field inspection only (not effective selector/port analysis); live cluster unverified (\`gateway_security.txt\`). |
| **AUTH-04** Credential Lifecycle | \`${AUTH04_STATUS}\` | ${AUTH04_SEVERITY} | Static-Only (Medium) | Strict \`db.scalar(select(ClusterAgentCredential).where(...))\` AST inspection with independent cluster, revocation, and expiry predicates (\`credential_lifecycle.txt\`). |
| **AUTH-05** Existing WebSocket Session Revocation | \`${AUTH05_STATUS}\` | Pending Verification | Static-Only (Low) | Static repository reference/function inspection only, not a complete call-chain proof (\`websocket_revocation.txt\`). |
| **AUTH-06** Certificate Profile Enforcement | \`${AUTH06_STATUS}\` | Pending Verification | Static-Only (Low) | Static AST presence/structural inspection only, not an executable security proof (\`certificate_validation.txt\`). |

*Status definitions:* \`PASS\` = verified by the implemented check; \`CONFIRMED\` = specific issue positively isolated; \`NEEDS_VERIFICATION\` = static evidence incomplete or ambiguous; \`AUDIT_ERROR\` = parser, grep, or execution failure prevented complete inspection.
EOF

cat > "${EXEC_SUMMARY}" <<EOF
# Batch 6 mTLS Security Audit — Executive Summary

* **Run ID:** \`${RUN_ID}\`
* **Repository commit:** \`${GIT_COMMIT}\`
* **Branch:** \`${GIT_BRANCH}\`
* **Working-tree status:** \`$(printf '%s' "$GIT_STATUS" | tr '\n' ';')\`
* **Report directory:** \`${REPORT_DIR}\`
* **Test execution status:** \`${TEST_SUMMARY_LINE}\`

## Six Audit Domain Statuses

* **AUTH-01 (Certificate subject identity):** \`${AUTH01_STATUS}\`
* **AUTH-02 (Subject Alternative Name):** \`${AUTH02_STATUS}\`
* **AUTH-03 (Gateway trust boundary):** \`${AUTH03_STATUS}\`
* **AUTH-04 (Credential lifecycle):** \`${AUTH04_STATUS}\`
* **AUTH-05 (Existing WebSocket session revocation):** \`${AUTH05_STATUS}\`
* **AUTH-06 (Certificate profile enforcement):** \`${AUTH06_STATUS}\`

## Read-Only Scope & Limitations

* **Completion != approval:** \`audit_complete\` in \`audit_status.txt\` indicates only that the script finished executing, **not** that production security approval was achieved.
* **Strict read-only default:** Default execution creates only its own collision-safe UTC timestamped directory under \`reports/batch6_mtls_security/\` and does not execute \`pytest\` or modify application source, tests, DB, certificates, configs, Kubernetes manifests, or prior report directories.
* **Opt-in test execution:** \`--run-pytest\` is explicitly opt-in and sits outside the strict read-only audit guarantee (caches, bytecode, fixtures, plugins, and indirect external/DB side effects may occur).
* **Redaction limitations:** \`redact_stream\` performs best-effort regex redaction only and does not guarantee comprehensive removal of all secrets or sensitive values.
* **Live enforcement unverified:** Live cluster \`NetworkPolicy\` enforcement and host \`.git\` metadata require direct host/cluster inspection.
EOF

log_status "audit_complete" 0 "script_finished_not_security_approval report_dir=${REPORT_DIR}"
printf 'Batch 6 mTLS security audit complete (script finished; not security approval): %s\n' "${REPORT_DIR}"
