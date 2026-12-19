"""Batch 4 Phase 4A: Investigation Timeline tests (fixed timestamp semantics)."""

from __future__ import annotations

import json

from app.langgraph.evidence import assess_evidence, normalize_mcp_step_result
from app.langgraph.schemas import (
    IntentCategory,
    InvestigationPlan,
    InvestigationStep,
    StructuredIntent,
    TimelineStatus,
)
from app.langgraph.timeline import build_investigation_timeline

CLUSTER = "11111111-1111-4111-8111-111111111111"


def _sample_state():
    return {
        "question": "Why is api-0 crashing?",
        "cluster_id": CLUSTER,
        "requested_namespace": "prod",
        "route": "mcp",
        "structured_intent": StructuredIntent(
            category=IntentCategory.TROUBLESHOOT,
            target_kind="Pod",
            target_name="api-0",
            namespace="prod",
            needs_rca=True,
        ),
        "investigation_plan": InvestigationPlan(
            objective="Investigate api-0",
            cluster_id=CLUSTER,
            namespace="prod",
            steps=[
                InvestigationStep(operation="get_pod_events", arguments={"pod_name": "api-0", "namespace": "prod", "token": "sec-1"}),
                InvestigationStep(operation="get_pod_logs", arguments={"pod_name": "api-0", "namespace": "prod"}),
            ],
        ),
        "evidence_items": [
            normalize_mcp_step_result(
                tool_name="get_pod_events",
                arguments={"pod_name": "api-0", "namespace": "prod"},
                cluster_id=CLUSTER,
                data=[{"reason": "OOMKilled"}],
                observed_at="2026-12-19T10:00:01Z",
            ),
            normalize_mcp_step_result(
                tool_name="get_pod_logs",
                arguments={"pod_name": "api-0", "namespace": "prod"},
                cluster_id=CLUSTER,
                data="OOMKilled",
                observed_at="2026-12-19T10:00:02Z",
            ),
        ],
        "answer": "OOMKilled observed.",
    }


def test_observation_timestamp_not_copied_to_execution_timestamps():
    tl = build_investigation_timeline(_sample_state())
    exec_ev = next(e for e in tl.events if e.event_type == "executed_operation")
    assert exec_ev.observed_at == "2026-12-19T10:00:01Z"
    assert exec_ev.started_at is None
    assert exec_ev.completed_at is None
    assert exec_ev.duration_ms is None


def test_stage_ordering_and_redaction():
    tl = build_investigation_timeline(
        _sample_state(),
        investigation_id="inv-1",
        started_at="2026-12-19T10:00:00Z",
        completed_at="2026-12-19T10:00:03Z",
    )
    assert [e.sequence for e in tl.events] == list(range(1, len(tl.events) + 1))
    assert tl.events[-1].duration_ms == 3000.0
    assert "sec-1" not in json.dumps(tl.model_dump(mode="json"))


def test_planned_unexecuted_and_legacy_empty():
    s = _sample_state()
    s["evidence_items"] = [s["evidence_items"][0]]
    tl = build_investigation_timeline(s)
    assert tl.status == TimelineStatus.PARTIAL
    assert any(e.event_type == "planned_operation" and e.operation == "get_pod_logs" for e in tl.events)

    empty_tl = build_investigation_timeline({})
    assert empty_tl.events[0].status == TimelineStatus.UNAVAILABLE
