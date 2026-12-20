"""Batch 5 runtime contract tests (zero external DB dependencies)."""

import ast
import re
from pathlib import Path

from app.langgraph.incident_memory import (
    build_incident_fingerprint,
    format_historical_incidents_for_prompt,
    redact_text,
)
from app.langgraph.schemas import RelatedIncidentReference


def _extract_orm_columns() -> dict[str, set[str]]:
    db_tree = ast.parse(Path("app/database.py").read_text())
    targets = {
        "AuditEvent",
        "Incident",
        "IncidentInvestigation",
        "IncidentRemediation",
        "ResolutionVerification",
        "IncidentLink",
        "IncidentKnowledgeRecord",
    }
    orm_cols: dict[str, set[str]] = {}
    for node in db_tree.body:
        if isinstance(node, ast.ClassDef) and node.name in targets:
            orm_cols[node.name] = {
                item.target.id
                for item in node.body
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
            }
    return orm_cols


def test_zero_orm_constructor_kwarg_mismatches():
    orm_cols = _extract_orm_columns()
    for fp in (
        "app/services/incident_service.py",
        "app/services/incident_retrieval.py",
        "app/services/resolution_verification.py",
        "app/services/incident_knowledge.py",
        "app/api/incident_routes.py",
        "app/api/remediation_routes.py",
        "app/api/routes.py",
    ):
        tree = ast.parse(Path(fp).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in orm_cols:
                cls = node.func.id
                passed = {kw.arg for kw in node.keywords if kw.arg}
                bad = sorted(passed - orm_cols[cls])
                assert not bad, f"{fp}:L{node.lineno} {cls}(...) unknown kwargs: {bad}"


def test_zero_service_call_signature_mismatches_in_incident_routes():
    service_sigs: dict[str, set[str]] = {}
    for sfp in (
        "app/services/incident_service.py",
        "app/services/resolution_verification.py",
        "app/services/incident_knowledge.py",
    ):
        stree = ast.parse(Path(sfp).read_text())
        for node in stree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                service_sigs[node.name] = {
                    a.arg for a in (node.args.args + node.args.kwonlyargs)
                }

    rtree = ast.parse(Path("app/api/incident_routes.py").read_text())
    for node in ast.walk(rtree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in service_sigs:
            fn = node.func.id
            passed = {kw.arg for kw in node.keywords if kw.arg}
            bad = sorted(passed - service_sigs[fn])
            assert not bad, f"incident_routes.py:L{node.lineno} {fn}(...) unknown kwargs: {bad}"


def test_zero_serializer_column_mismatches_in_incident_routes_and_knowledge():
    orm_cols = _extract_orm_columns()
    for line_no, line in enumerate(Path("app/api/incident_routes.py").read_text().splitlines(), 1):
        for prefix, cls in (
            ("v.", "ResolutionVerification"),
            ("inv.", "IncidentInvestigation"),
            ("rem.", "IncidentRemediation"),
            ("ResolutionVerification.", "ResolutionVerification"),
        ):
            for m in re.finditer(r"\b" + re.escape(prefix) + r"([a-zA-Z_][a-zA-Z0-9_]*)", line):
                attr = m.group(1)
                if attr in ("desc", "asc"):
                    continue
                assert attr in orm_cols[cls], f"incident_routes.py:L{line_no} {cls}.{attr} missing"

    for line_no, line in enumerate(Path("app/services/incident_knowledge.py").read_text().splitlines(), 1):
        for prefix, cls in (
            ("v.", "ResolutionVerification"),
            ("ResolutionVerification.", "ResolutionVerification"),
        ):
            for m in re.finditer(r"\b" + re.escape(prefix) + r"([a-zA-Z_][a-zA-Z0-9_]*)", line):
                attr = m.group(1)
                if attr in ("desc", "asc"):
                    continue
                assert attr in orm_cols[cls], f"incident_knowledge.py:L{line_no} {cls}.{attr} missing"


def test_d1_graph_unpacks_tuple_from_retrieve_related_incidents():
    graph_src = Path("app/langgraph/graph.py").read_text()
    assert "_items, _status = retrieve_related_incidents(" in graph_src
    assert "_ret.get(" not in graph_src


def test_d2_require_schema_passes_engine_bind():
    ir_src = Path("app/api/incident_routes.py").read_text()
    assert "_incident_memory_schema_ready(db.get_bind())" in ir_src


def test_d7_chat_execute_authorizes_proposal_cluster():
    rt_src = Path("app/api/routes.py").read_text()
    idx = rt_src.find("if execution_match:")
    assert idx != -1
    block = rt_src[idx : idx + 1200]
    assert "_authorize_proposal_cluster(" in block
    assert block.index("_authorize_proposal_cluster(") < block.index("proposal.status")


def test_o1_verify_request_supports_idempotency_key():
    ir_src = Path("app/api/incident_routes.py").read_text()
    assert "idempotency_key: str | None = Field(default=None, max_length=128)" in ir_src
    assert "idempotency_key=payload.idempotency_key" in ir_src


def test_runtime_fingerprint_redaction_and_prompt_helpers():
    fp1 = build_incident_fingerprint(
        cluster_id="11111111-1111-1111-1111-111111111111",
        namespace="prod",
        resource_kind="Deployment",
        workload_name="api",
        symptom_codes=["CrashLoopBackOff", "OOMKilled"],
    )
    fp2 = build_incident_fingerprint(
        cluster_id="11111111-1111-1111-1111-111111111111",
        namespace="prod",
        resource_kind="Deployment",
        workload_name="api",
        symptom_codes=["OOMKilled", "CrashLoopBackOff"],
    )
    fp_other = build_incident_fingerprint(
        cluster_id="22222222-2222-2222-2222-222222222222",
        namespace="prod",
        resource_kind="Deployment",
        workload_name="api",
        symptom_codes=["CrashLoopBackOff", "OOMKilled"],
    )
    assert fp1["fingerprint"] == fp2["fingerprint"]
    assert fp1["fingerprint"] != fp_other["fingerprint"]
    assert "[REDACTED]" in redact_text("Bearer secret-token-value-123")
    block = format_historical_incidents_for_prompt([{"incident_id": "inc-1", "title": "OOM"}])
    assert "UNVERIFIED REFERENCE ONLY" in block
    ref = RelatedIncidentReference(incident_id="inc-1", title="OOM")
    assert ref.knowledge_tier == "historical_only"


def test_aud1_graph_retrieve_related_incidents_kwargs_match_signature():
    from app.langgraph.incident_memory import extract_symptom_codes_from_evidence

    # Signature check via AST (avoids requiring sqlalchemy in pure-Python sandbox)
    ret_tree = ast.parse(Path("app/services/incident_retrieval.py").read_text())
    ret_fn = next(n for n in ret_tree.body if isinstance(n, ast.FunctionDef) and n.name == "retrieve_related_incidents")
    sig_params = {a.arg for a in (ret_fn.args.args + ret_fn.args.kwonlyargs)}
    g_tree = ast.parse(Path("app/langgraph/graph.py").read_text())
    found = False
    for node in ast.walk(g_tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "retrieve_related_incidents":
            passed = {kw.arg for kw in node.keywords if kw.arg}
            bad = sorted(passed - sig_params)
            assert not bad, f"graph.py passes unsupported kwargs to retrieve_related_incidents: {bad}"
            assert "symptom_codes" in passed
            assert "evidence_items" not in passed
            found = True
    assert found, "retrieve_related_incidents call not found in graph.py"

    # Runtime deterministic symptom extraction check
    ev = [
        {"tool_name": "get_pod_events", "status": "collected", "summary": "Pod in CrashLoopBackOff with OOMKilled"},
        {"tool_name": "get_pod_logs", "status": "error", "summary": "CrashLoopBackOff should be ignored on error"},
    ]
    codes = extract_symptom_codes_from_evidence(ev)
    assert "CrashLoopBackOff" in codes and "OOMKilled" in codes
    assert codes == sorted(set(codes))


def test_aud2_verify_incident_returns_serialized_payload():
    ir_src = Path("app/api/incident_routes.py").read_text()
    idx = ir_src.find("async def api_verify_incident(")
    assert idx != -1
    body = ir_src[idx : idx + 1200]
    assert 'return {"verification": _serialize_verification(result)}' in body


def test_aud3_confirm_and_retract_enforce_cluster_match_before_mutation():
    ir_src = Path("app/api/incident_routes.py").read_text()
    for fn_name, mut_call in (
        ("async def api_confirm_incident(", "= confirm_incident_resolution("),
        ("async def api_retract_incident(", "= retract_incident("),
    ):
        idx = ir_src.find(fn_name)
        assert idx != -1
        body = ir_src[idx : idx + 1500]
        auth_pos = body.find("get_authorized_incident(")
        mut_pos = body.find(mut_call)
        assert auth_pos != -1 and mut_pos != -1 and auth_pos < mut_pos
        assert "cluster_id=cluster.id" in body[auth_pos:mut_pos]


def test_aud4_frontend_separates_historical_cleanup_from_b4_cache():
    iv_src = Path("frontend/dashboard/investigation-view.js").read_text()
    js_src = Path("frontend/dashboard/dashboard.js").read_text()
    assert "function clearHistoricalIncidentState(" in iv_src
    assert "clearHistoricalIncidentState" in iv_src[iv_src.find("KubeInvestigationView =") :]
    assert "incidentMemoryContextSeq" in js_src
    assert "clearCurrentInvestigation: false" in js_src
    assert "clearCurrentInvestigation: true" in js_src
