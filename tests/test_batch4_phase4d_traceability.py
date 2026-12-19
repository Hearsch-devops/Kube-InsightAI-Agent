"""Batch 4 Phase 4D: Investigation Traceability and Phase 4E frontend static tests."""

from __future__ import annotations

from pathlib import Path

from app.langgraph.evidence import build_evidence_ref_map, normalize_mcp_step_result
from app.langgraph.schemas import InvestigationPlan, InvestigationStep
from app.langgraph.timeline import build_investigation_timeline
from app.langgraph.traceability import build_investigation_trace

CLUSTER = "11111111-1111-4111-8111-111111111111"


def test_duplicate_plan_steps_and_unexecuted_step():
    plan = InvestigationPlan(
        objective="Check two pods",
        cluster_id=CLUSTER,
        namespace="prod",
        steps=[
            InvestigationStep(operation="get_pod_logs", arguments={"pod_name": "a", "namespace": "prod"}),
            InvestigationStep(operation="get_pod_logs", arguments={"pod_name": "b", "namespace": "prod"}),
            InvestigationStep(operation="get_pod_events", arguments={"pod_name": "a", "namespace": "prod"}),
        ],
    )
    items = [
        normalize_mcp_step_result(tool_name="get_pod_logs", arguments={"pod_name": "a", "namespace": "prod"}, cluster_id=CLUSTER, data="log a"),
        normalize_mcp_step_result(tool_name="get_pod_logs", arguments={"pod_name": "b", "namespace": "prod"}, cluster_id=CLUSTER, data="log b"),
    ]
    r1, r2 = list(build_evidence_ref_map(items).keys())
    state = {
        "question": "Check pods",
        "cluster_id": CLUSTER,
        "route": "mcp",
        "investigation_plan": plan,
        "evidence_items": items,
        "answer": f"Observed {r1} and fabricated #88:ghost:Pod/z:collected.",
    }
    tl = build_investigation_timeline(state, investigation_id="inv-1").model_dump(mode="json")
    rca = {
        "observations": [{"observation_id": "O1", "description": "log a", "evidence_refs": [r1]}],
        "hypotheses": [{"hypothesis_id": "H1", "description": "h", "supporting_refs": [r1], "contradicting_refs": [], "unclassified_refs": []}],
    }
    trace = build_investigation_trace(state, investigation_id="inv-1", timeline=tl, explainable_rca=rca)

    p2e = trace.links["plan_to_execution"]
    assert len(p2e) == 3
    assert p2e[0]["executed"] is True and p2e[1]["executed"] is True
    assert p2e[0]["execution_event_id"] != p2e[1]["execution_event_id"]
    assert p2e[2]["executed"] is False and p2e[2]["execution_event_id"] is None

    assert trace.links["evidence_to_findings"][r1]["supporting"] == ["H1"]
    assert r2 in trace.unreferenced_evidence_refs
    assert trace.valid_cited_refs == [r1]
    assert trace.invalid_cited_refs == ["#88:ghost:Pod/z:collected"]

    # 4 independent verification states
    entry = next(v for v in trace.verification_ledger if v["evidence_ref"] == r1)
    assert entry["collected"] is True
    assert entry["reference_validated"] is True
    assert entry["llm_classified"] is True
    assert entry["semantically_verified"] is False


def test_phase4e_frontend_security_and_assistant_cluster_id():
    iv = Path("frontend/dashboard/investigation-view.js").read_text(encoding="utf-8")
    import re
    iv_code = re.sub(r"/\*.*?\*/", "", iv, flags=re.S)
    iv_code = re.sub(r"//.*", "", iv_code)
    assert "innerHTML" not in iv_code
    assert "textContent" in iv
    assert "navigateToInvestigationRef" in iv
    assert "renderInvestigationExperience" in iv

    html = Path("frontend/dashboard/dashboard.html").read_text(encoding="utf-8")
    assert html.count("investigation-view.js") == 1
    assert html.count("investigation-timeline.css") == 1
    assert html.count("evidence-explorer.css") == 1
    assert html.count("explainable-rca.css") == 1
    assert html.count("investigation-trace.css") == 1

    js = Path("frontend/dashboard/dashboard.js").read_text(encoding="utf-8")
    assert "message: userMessage,\n                                        cluster_id: getActiveClusterId()" in js
