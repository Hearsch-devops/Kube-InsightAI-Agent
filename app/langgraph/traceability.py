"""Deterministic Investigation Traceability index builder for Batch 4, Phase 4D.

Builds a thin, read-only link index connecting:
Question → Intent → Plan → Execution → Evidence → Assessment → RCA → Final Answer.

Never duplicates raw evidence payloads and keeps four verification states strictly
independent: ``collected``, ``reference_validated``, ``llm_classified``, and
``semantically_verified``.
"""

from __future__ import annotations

from typing import Any

from app.langgraph.evidence import build_evidence_ref_map, extract_claimed_evidence_refs
from app.langgraph.schemas import (
    EvidenceItem,
    EvidenceStatus,
    FindingAssessment,
    InvestigationPlan,
    InvestigationTrace,
    StructuredIntent,
)


def build_investigation_trace(
    state: dict[str, Any] | None,
    *,
    investigation_id: str | None = None,
    timeline: dict[str, Any] | None = None,
    explainable_rca: dict[str, Any] | None = None,
) -> InvestigationTrace:
    """Build a thin deterministic InvestigationTrace link index."""
    safe_state = state if isinstance(state, dict) else {}
    cluster_id = safe_state.get("cluster_id")
    namespace = safe_state.get("requested_namespace") or safe_state.get("namespace")
    route = safe_state.get("route")
    answer = str(safe_state.get("answer") or "")
    error_text = safe_state.get("error_message") or safe_state.get("error")

    raw_items = safe_state.get("evidence_items")
    evidence_items: list[EvidenceItem] = (
        [item for item in raw_items if isinstance(item, EvidenceItem)]
        if isinstance(raw_items, list)
        else []
    )
    ref_map = build_evidence_ref_map(evidence_items)

    # Extract timeline execution events in order (preserving duplicates by occurrence).
    exec_events: list[dict[str, Any]] = []
    if isinstance(timeline, dict) and isinstance(timeline.get("events"), list):
        exec_events = [
            ev
            for ev in timeline["events"]
            if isinstance(ev, dict) and ev.get("event_type") == "executed_operation"
        ]

    # Plan-to-execution links (occurrence-order matching handles duplicate operations).
    plan_to_execution: list[dict[str, Any]] = []
    raw_plan = safe_state.get("investigation_plan")
    available_exec = list(exec_events)
    if isinstance(raw_plan, InvestigationPlan) and raw_plan.steps:
        for idx, step in enumerate(raw_plan.steps, start=1):
            matched_ev = None
            for ev in available_exec:
                if ev.get("operation") == step.operation:
                    matched_ev = ev
                    available_exec.remove(ev)
                    break
            plan_to_execution.append(
                {
                    "step_id": f"plan-{idx}",
                    "operation": step.operation,
                    "executed": matched_ev is not None,
                    "execution_event_id": matched_ev.get("event_id") if matched_ev else None,
                    "status": matched_ev.get("status") if matched_ev else "pending",
                }
            )

    # Execution-to-evidence links
    execution_to_evidence = [
        {
            "event_id": ev.get("event_id"),
            "operation": ev.get("operation"),
            "evidence_refs": list(ev.get("evidence_refs") or []),
            "observed_at": ev.get("observed_at"),
            "status": ev.get("status"),
        }
        for ev in exec_events
    ]

    # Evidence-to-finding reverse links (source of truth: explainable_rca hypotheses)
    evidence_to_findings: dict[str, dict[str, list[str]]] = {
        ref: {"supporting": [], "contradicting": [], "unclassified": []}
        for ref in ref_map
    }
    llm_classified_refs: set[str] = set()
    if isinstance(explainable_rca, dict) and isinstance(explainable_rca.get("hypotheses"), list):
        for hyp in explainable_rca["hypotheses"]:
            if not isinstance(hyp, dict):
                continue
            hid = str(hyp.get("hypothesis_id") or "")
            if not hid:
                continue
            for ref in hyp.get("supporting_refs") or []:
                if ref in evidence_to_findings:
                    evidence_to_findings[ref]["supporting"].append(hid)
                    llm_classified_refs.add(ref)
            for ref in hyp.get("contradicting_refs") or []:
                if ref in evidence_to_findings:
                    evidence_to_findings[ref]["contradicting"].append(hid)
                    llm_classified_refs.add(ref)
            for ref in hyp.get("unclassified_refs") or []:
                if ref in evidence_to_findings:
                    evidence_to_findings[ref]["unclassified"].append(hid)

    # Final answer citations
    answer_refs = extract_claimed_evidence_refs(answer)
    valid_cited = [ref for ref in answer_refs if ref in ref_map]
    invalid_cited = [ref for ref in answer_refs if ref not in ref_map]

    # Unreferenced valid evidence items
    unreferenced = [
        ref
        for ref, buckets in evidence_to_findings.items()
        if not buckets["supporting"]
        and not buckets["contradicting"]
        and not buckets["unclassified"]
        and ref not in valid_cited
    ]

    # Independent 4-state verification ledger
    verification_ledger = [
        {
            "evidence_ref": ref,
            "collected": item.status == EvidenceStatus.COLLECTED,
            "reference_validated": True,
            "llm_classified": ref in llm_classified_refs,
            "semantically_verified": False,
            "status": item.status.value,
        }
        for ref, item in ref_map.items()
    ]

    # Canonical 8-stage status map derived from real execution outcomes.
    has_intent = isinstance(safe_state.get("structured_intent"), StructuredIntent) or bool(route)
    has_plan = bool(plan_to_execution)
    has_exec = bool(exec_events)
    has_evidence = bool(evidence_items)
    has_assessment = isinstance(safe_state.get("finding_assessment"), FindingAssessment)
    has_rca = isinstance(explainable_rca, dict) and bool(
        explainable_rca.get("observations") or explainable_rca.get("hypotheses")
    )
    if error_text and not answer:
        answer_status = "failed"
    elif answer:
        answer_status = "completed"
    else:
        answer_status = "unavailable"

    if has_exec:
        ev_statuses = {ev.get("status") for ev in exec_events}
        if "failed" in ev_statuses or "empty" in ev_statuses or "skipped" in ev_statuses:
            exec_status = "partial" if "completed" in ev_statuses else ("failed" if "failed" in ev_statuses else "empty")
        else:
            exec_status = "completed"
    else:
        exec_status = "skipped" if not has_plan else "unavailable"

    stage_status = {
        "question": "completed" if safe_state.get("question") else "unavailable",
        "intent": "completed" if has_intent else "unavailable",
        "planning": "completed" if has_plan else "skipped",
        "execution": exec_status,
        "evidence": "completed" if has_evidence else ("empty" if has_plan else "unavailable"),
        "assessment": "completed" if has_assessment else "unavailable",
        "rca": "completed" if has_rca else ("unavailable" if not answer else "partial"),
        "final_answer": answer_status,
    }

    return InvestigationTrace(
        investigation_id=investigation_id,
        context={
            "cluster_id": cluster_id,
            "namespace": namespace,
            "route": route,
        },
        stage_status=stage_status,
        links={
            "plan_to_execution": plan_to_execution,
            "execution_to_evidence": execution_to_evidence,
            "evidence_to_findings": evidence_to_findings,
            "answer_cited_refs": valid_cited,
        },
        verification_ledger=verification_ledger,
        unreferenced_evidence_refs=unreferenced,
        valid_cited_refs=valid_cited,
        invalid_cited_refs=invalid_cited,
        is_provisional=True,
    )


__all__ = ["build_investigation_trace"]
