"""Batch 3 Phase 3A: Pydantic schema validation and LangGraph baseline routing tests."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.langgraph.schemas import (
    EvidenceItem,
    EvidenceStatus,
    FindingAssessment,
    FindingStatus,
    IntentCategory,
    InvestigationPlan,
    InvestigationStep,
    StructuredIntent,
)


# ---------------------------------------------------------------------------
# 1. Schema validation & serialization tests (standalone, zero graph imports)
# ---------------------------------------------------------------------------


def test_structured_intent_valid_and_serializable():
    intent = StructuredIntent(
        category=IntentCategory.TROUBLESHOOT,
        target_kind="Pod",
        target_name="api-0",
        namespace="prod",
        time_window="2026-11-15T14:00:00Z/2026-11-15T15:00:00Z",
        needs_rca=True,
    )
    dumped = intent.model_dump(mode="json")
    assert dumped["category"] == "troubleshoot"
    assert dumped["target_kind"] == "Pod"
    assert dumped["needs_rca"] is True
    assert dumped["ambiguity_reason"] is None


def test_structured_intent_rejects_invalid_category_and_extra_fields():
    with pytest.raises(ValidationError):
        StructuredIntent(category="deploy_everything")  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        StructuredIntent(category=IntentCategory.GENERAL, api_token="secret")  # type: ignore[call-arg]


def test_investigation_plan_and_step_validation():
    step = InvestigationStep(
        operation="get_pod_events",
        arguments={"namespace": "prod", "pod_name": "api-0"},
        rationale="Check CrashLoopBackOff events.",
    )
    plan = InvestigationPlan(
        objective="Diagnose api-0 restarts",
        cluster_id="cluster-123",
        namespace="prod",
        target_resources=["Pod/api-0"],
        steps=[step],
        constraints={"max_steps": 5},
        expected_output="Categorized RCA summary",
    )
    dumped = plan.model_dump(mode="json")
    assert dumped["steps"][0]["operation"] == "get_pod_events"
    assert dumped["cluster_id"] == "cluster-123"

    with pytest.raises(ValidationError):
        InvestigationStep(operation="invalid op with spaces")

    with pytest.raises(ValidationError):
        InvestigationStep(operation="   ")


def test_evidence_item_status_validation_and_provenance():
    item = EvidenceItem(
        source="mcp_tool",
        tool_name="get_pod_logs",
        cluster_id="cluster-123",
        namespace="prod",
        resource_id="Pod/api-0",
        observed_at="2026-11-15T14:05:00Z",
        summary="Back-off restarting failed container",
        status=EvidenceStatus.COLLECTED,
    )
    assert item.model_dump(mode="json")["status"] == "collected"

    with pytest.raises(ValidationError):
        EvidenceItem(source="mcp_tool", summary="x", status="unknown")  # type: ignore[arg-type]


def test_finding_assessment_status_and_no_numeric_confidence():
    finding = FindingAssessment(
        status=FindingStatus.LIKELY,
        summary="OOMKill caused repeated restarts.",
        supporting_evidence=["get_pod_events:OOMKilled"],
        missing_evidence=["previous container logs"],
    )
    assert finding.model_dump(mode="json")["status"] == "likely"

    with pytest.raises(ValidationError):
        FindingAssessment(
            status=FindingStatus.CONFIRMED,
            summary="bad",
            confidence_score=0.95,  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        FindingAssessment(status="certain", summary="bad")  # type: ignore[arg-type]


def test_mutable_defaults_are_isolated():
    plan_a = InvestigationPlan(objective="A")
    plan_b = InvestigationPlan(objective="B")
    plan_a.target_resources.append("Pod/a")
    plan_a.steps.append(InvestigationStep(operation="list_pods"))
    plan_a.constraints["max_steps"] = 3
    assert plan_b.target_resources == []
    assert plan_b.steps == []
    assert plan_b.constraints == {}

    finding_a = FindingAssessment(status=FindingStatus.INCOMPLETE, summary="A")
    finding_b = FindingAssessment(status=FindingStatus.INCOMPLETE, summary="B")
    finding_a.supporting_evidence.append("ev-1")
    finding_a.missing_evidence.append("ev-2")
    finding_a.conflicting_evidence.append("ev-3")
    assert finding_b.supporting_evidence == []
    assert finding_b.missing_evidence == []
    assert finding_b.conflicting_evidence == []


# ---------------------------------------------------------------------------
# 2. Baseline LangGraph routing helper tests (actual existing behavior)
# ---------------------------------------------------------------------------


def _import_graph_module():
    from app.langgraph import graph as graph_module

    return graph_module


@pytest.mark.parametrize(
    "route",
    ["kubernetes", "mcp", "general", "remediation"],
)
def test_choose_route_supported_values(route):
    g = _import_graph_module()
    assert g.choose_route({"route": route}) == route


def test_choose_route_fallback_to_general():
    g = _import_graph_module()
    assert g.choose_route({}) == "general"


def test_choose_mcp_next_investigation_and_non_investigation():
    g = _import_graph_module()
    assert g.choose_mcp_next({"investigation_intent": True}) == "rca"
    assert g.choose_mcp_next({"investigation_intent": False}) == "end"
    assert g.choose_mcp_next({}) == "end"


def test_extract_log_time_range_iso_and_unrecognized():
    g = _import_graph_module()
    start, end = g.extract_log_time_range(
        "Show logs from 2026-11-15T09:00:00-05:00 to 2026-11-15T10:00:00-05:00"
    )
    assert start == "2026-11-15T14:00:00Z"
    assert end == "2026-11-15T15:00:00Z"

    # End before start returns (None, None)
    assert g.extract_log_time_range(
        "2026-11-15T10:00:00Z to 2026-11-15T09:00:00Z"
    ) == (None, None)

    # Unrecognized expression returns (None, None)
    assert g.extract_log_time_range("show me recent pod logs") == (None, None)


def test_route_question_documentation_and_general():
    g = _import_graph_module()
    doc_res = g.route_question(
        {"question": "According to the SOP, how do I troubleshoot CrashLoopBackOff?"}
    )
    assert doc_res["route"] == "kubernetes"
    assert doc_res["investigation_intent"] is False
    assert doc_res["ownership_intent"] is False

    gen_res = g.route_question({"question": "What is the capital of France?"})
    assert gen_res["route"] == "general"
    assert gen_res["investigation_intent"] is False
    assert gen_res["ownership_intent"] is False


def test_route_question_remediation_and_evidence_based_remediation():
    g = _import_graph_module()
    prop_res = g.route_question(
        {"question": "Restart deployment demo-agent in namespace demo"}
    )
    assert prop_res["route"] == "remediation"
    assert prop_res["investigation_intent"] is False
    assert prop_res["ownership_intent"] is False
    assert isinstance(prop_res.get("remediation_proposal"), dict)

    ev_res = g.route_question(
        {
            "question": (
                "Recommend a remediation for CrashLoopBackOff using live cluster evidence"
            )
        }
    )
    assert ev_res["route"] == "mcp"
    assert ev_res["investigation_intent"] is True
    assert ev_res["ownership_intent"] is False


def test_route_question_ownership_routes_to_mcp():
    g = _import_graph_module()
    res = g.route_question(
        {"question": "Who owns pod api-0 in namespace prod?"}
    )
    assert res["route"] == "mcp"
    assert res["ownership_intent"] is True
