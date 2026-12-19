"""Deterministic Investigation Timeline builder for Batch 4, Phase 4A.

Fixes the observation vs. execution timestamp semantics:
- ``EvidenceItem.observed_at`` is stored strictly in ``TimelineEvent.observed_at``.
- ``started_at``, ``completed_at``, and ``duration_ms`` are populated ONLY when
  actual execution timestamps exist; never fabricated from observation timestamps.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from app.langgraph.evidence import build_evidence_ref_map, redact_secrets_in_obj
from app.langgraph.schemas import (
    EvidenceItem,
    EvidenceStatus,
    FindingAssessment,
    InvestigationPlan,
    InvestigationTimeline,
    StructuredIntent,
    TimelineEvent,
    TimelineStatus,
    VerifiedFinding,
)

PROVISIONAL_VERIFICATION_LIMITATION = (
    "Provisional deterministic verification validates evidence reference integrity "
    "and collection status only; it does not prove semantic entailment or causality."
)


def _compute_duration_ms(started_at: str | None, completed_at: str | None) -> float | None:
    if not started_at or not completed_at:
        return None
    try:
        start = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        end = datetime.fromisoformat(completed_at.replace("Z", "+00:00"))
        delta_ms = (end - start).total_seconds() * 1000.0
        return round(delta_ms, 2) if delta_ms >= 0 else None
    except ValueError:
        return None


def _evidence_status_to_timeline(status: EvidenceStatus) -> TimelineStatus:
    if status == EvidenceStatus.COLLECTED:
        return TimelineStatus.COMPLETED
    if status == EvidenceStatus.EMPTY:
        return TimelineStatus.EMPTY
    if status == EvidenceStatus.SKIPPED:
        return TimelineStatus.SKIPPED
    return TimelineStatus.FAILED


def _safe_str(value: Any, max_len: int = 300) -> str | None:
    if value is None:
        return None
    text = str(redact_secrets_in_obj(str(value))).strip()
    if not text:
        return None
    return text if len(text) <= max_len else text[:max_len] + "...[truncated]"


def build_investigation_timeline(
    state: dict[str, Any] | None,
    *,
    investigation_id: str | None = None,
    started_at: str | None = None,
    completed_at: str | None = None,
) -> InvestigationTimeline:
    """Build a sanitized chronological InvestigationTimeline from LangGraph result state."""
    safe_state = state if isinstance(state, dict) else {}
    cluster_id = _safe_str(safe_state.get("cluster_id"), 128)
    namespace = _safe_str(safe_state.get("requested_namespace") or safe_state.get("namespace"), 128)
    question = _safe_str(safe_state.get("question"), 500)
    route = _safe_str(safe_state.get("route"), 64)
    error_text = _safe_str(safe_state.get("error_message") or safe_state.get("error"), 300)

    events: list[TimelineEvent] = []
    limitations: list[str] = []
    seq = 0

    def add_event(
        *,
        stage: str,
        event_type: str,
        label: str,
        description: str,
        status: TimelineStatus,
        operation: str | None = None,
        evidence_refs: list[str] | None = None,
        observed_at: str | None = None,
        ev_started_at: str | None = None,
        ev_completed_at: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        nonlocal seq
        seq += 1
        safe_details = redact_secrets_in_obj(details or {})
        events.append(
            TimelineEvent(
                event_id=f"ev-{seq:02d}-{stage}",
                sequence=seq,
                stage=stage,
                event_type=event_type,
                label=label,
                description=description,
                status=status,
                operation=operation,
                evidence_refs=list(evidence_refs or []),
                observed_at=observed_at,
                started_at=ev_started_at,
                completed_at=ev_completed_at,
                duration_ms=_compute_duration_ms(ev_started_at, ev_completed_at),
                details=safe_details if isinstance(safe_details, dict) else {},
            )
        )

    # 1. Question Received
    add_event(
        stage="question_received",
        event_type="stage",
        label="Question Received",
        description=question or "Investigation request received.",
        status=TimelineStatus.COMPLETED if question else TimelineStatus.UNAVAILABLE,
        ev_started_at=started_at,
        details={
            "investigation_id": investigation_id,
            "cluster_id": cluster_id,
            "namespace": namespace,
        },
    )

    # 2. Intent Analysis
    raw_intent = safe_state.get("structured_intent")
    intent_details: dict[str, Any] = {}
    if isinstance(raw_intent, StructuredIntent):
        intent_details = {
            "category": raw_intent.category.value,
            "target_kind": raw_intent.target_kind,
            "target_name": raw_intent.target_name,
            "namespace": raw_intent.namespace,
            "needs_rca": raw_intent.needs_rca,
        }
        if not namespace and raw_intent.namespace:
            namespace = raw_intent.namespace
        intent_desc = f"Detected intent '{raw_intent.category.value}'"
        if raw_intent.target_name:
            intent_desc += f" targeting {raw_intent.target_kind or 'resource'}/{raw_intent.target_name}"
        intent_status = TimelineStatus.COMPLETED
    elif route:
        intent_details = {"route": route}
        if safe_state.get("analysis"):
            intent_details["analysis"] = _safe_str(safe_state.get("analysis"), 300)
        intent_desc = f"Routed request to '{route}' workflow."
        intent_status = TimelineStatus.COMPLETED
    else:
        intent_desc = "Intent analysis metadata was not available."
        intent_status = TimelineStatus.UNAVAILABLE

    add_event(
        stage="intent_analysis",
        event_type="stage",
        label="Intent Analysis",
        description=intent_desc,
        status=intent_status,
        details=intent_details,
    )

    # 3. Investigation Planning (distinct from execution)
    raw_plan = safe_state.get("investigation_plan")
    planned_operations: list[str] = []
    if isinstance(raw_plan, InvestigationPlan) and raw_plan.steps:
        planned_operations = [step.operation for step in raw_plan.steps]
        if not namespace and raw_plan.namespace:
            namespace = raw_plan.namespace
        add_event(
            stage="investigation_planning",
            event_type="planned_operation",
            label="Investigation Plan Generated",
            description=f"Planned {len(raw_plan.steps)} read-only operation(s): {', '.join(planned_operations)}.",
            status=TimelineStatus.COMPLETED,
            details={
                "objective": raw_plan.objective,
                "cluster_id": raw_plan.cluster_id or cluster_id,
                "namespace": raw_plan.namespace or namespace,
                "planned_steps": [
                    {
                        "step_id": f"plan-{idx}",
                        "operation": step.operation,
                        "arguments": redact_secrets_in_obj(step.arguments),
                        "rationale": step.rationale,
                    }
                    for idx, step in enumerate(raw_plan.steps, start=1)
                ],
            },
        )
    else:
        add_event(
            stage="investigation_planning",
            event_type="stage",
            label="Investigation Planning",
            description="No structured investigation plan was generated for this request.",
            status=TimelineStatus.SKIPPED,
            details={"plan_generated": False},
        )

    # 4. Evidence Collection (observed_at kept strictly separate from execution timestamps!)
    raw_items = safe_state.get("evidence_items")
    evidence_items: list[EvidenceItem] = (
        [item for item in raw_items if isinstance(item, EvidenceItem)]
        if isinstance(raw_items, list)
        else []
    )
    executed_operations: list[str] = []
    has_failed_step = False
    has_partial_or_empty = False

    if evidence_items:
        ref_list = list(build_evidence_ref_map(evidence_items).keys())
        for idx, item in enumerate(evidence_items, start=1):
            ev_ref = ref_list[idx - 1]
            ev_status = _evidence_status_to_timeline(item.status)
            op_name = item.tool_name or item.source
            executed_operations.append(op_name)
            if ev_status == TimelineStatus.FAILED:
                has_failed_step = True
            elif ev_status in (TimelineStatus.EMPTY, TimelineStatus.SKIPPED):
                has_partial_or_empty = True

            desc = _safe_str(item.summary, 280) or f"Operation '{op_name}' returned {item.status.value}."
            details: dict[str, Any] = {
                "source": item.source,
                "tool_name": item.tool_name,
                "cluster_id": item.cluster_id or cluster_id,
                "namespace": item.namespace or namespace,
                "resource_id": item.resource_id,
                "evidence_status": item.status.value,
                "observation_timestamp": item.observed_at,
                "execution_timestamps_available": False,
            }
            if item.error_detail:
                details["error_detail"] = _safe_str(item.error_detail, 260)

            add_event(
                stage="evidence_collection",
                event_type="executed_operation",
                label=f"Execute {op_name}",
                description=desc,
                status=ev_status,
                operation=op_name,
                evidence_refs=[ev_ref],
                observed_at=item.observed_at,
                ev_started_at=None,
                ev_completed_at=None,
                details=details,
            )

        remaining_planned = list(planned_operations)
        for op in executed_operations:
            if op in remaining_planned:
                remaining_planned.remove(op)
        for unexecuted_op in remaining_planned:
            has_partial_or_empty = True
            add_event(
                stage="evidence_collection",
                event_type="planned_operation",
                label=f"Planned (Not Executed): {unexecuted_op}",
                description=f"Operation '{unexecuted_op}' was planned but has no recorded execution result.",
                status=TimelineStatus.PENDING,
                operation=unexecuted_op,
                details={"executed": False},
            )
    elif planned_operations:
        has_partial_or_empty = True
        for unexecuted_op in planned_operations:
            add_event(
                stage="evidence_collection",
                event_type="planned_operation",
                label=f"Planned (Not Executed): {unexecuted_op}",
                description=f"Operation '{unexecuted_op}' was planned but not recorded in collected evidence.",
                status=TimelineStatus.PENDING,
                operation=unexecuted_op,
                details={"executed": False},
            )

    # 5. Evidence Assessment (provisional reference-validation disclosure)
    raw_assessment = safe_state.get("finding_assessment")
    raw_verified = safe_state.get("verified_findings")
    if isinstance(raw_assessment, FindingAssessment):
        limitations.append(PROVISIONAL_VERIFICATION_LIMITATION)
        assess_status = TimelineStatus.COMPLETED
        if raw_assessment.status.value in ("incomplete", "unsupported", "conflicting"):
            assess_status = TimelineStatus.PARTIAL
            has_partial_or_empty = True

        verified_summary: list[dict[str, Any]] = []
        if isinstance(raw_verified, list):
            for vf in raw_verified:
                if isinstance(vf, VerifiedFinding):
                    verified_summary.append(
                        {
                            "finding_id": vf.finding_id,
                            "status": vf.status.value,
                            "confidence": vf.confidence.value,
                            "verification_scope": vf.verification_scope,
                            "semantic_verification_performed": vf.semantic_verification_performed,
                        }
                    )

        add_event(
            stage="evidence_assessment",
            event_type="assessment",
            label="Evidence Assessment (Provisional)",
            description=_safe_str(raw_assessment.summary, 300)
            or "Evidence completeness assessed (reference validation only).",
            status=assess_status,
            evidence_refs=list(raw_assessment.supporting_evidence),
            details={
                "assessment_status": raw_assessment.status.value,
                "supporting_count": len(raw_assessment.supporting_evidence),
                "missing_evidence": list(raw_assessment.missing_evidence),
                "conflicting_evidence": list(raw_assessment.conflicting_evidence),
                "semantic_verification_performed": False,
                "provisional_findings": verified_summary,
                "note": PROVISIONAL_VERIFICATION_LIMITATION,
            },
        )

    # 6. RCA Generation
    answer_present = bool(_safe_str(safe_state.get("answer"), 10))
    if route == "mcp" or isinstance(raw_assessment, FindingAssessment):
        if error_text and not answer_present:
            rca_status = TimelineStatus.FAILED
            rca_desc = f"RCA generation failed: {error_text}"
        elif answer_present:
            rca_status = TimelineStatus.COMPLETED
            rca_desc = "RCA response generated from collected evidence."
        else:
            rca_status = TimelineStatus.SKIPPED
            rca_desc = "No RCA response text was produced."

        linked_finding_ids = (
            [vf.finding_id for vf in raw_verified if isinstance(vf, VerifiedFinding)]
            if isinstance(raw_verified, list)
            else []
        )
        add_event(
            stage="rca_generation",
            event_type="rca",
            label="RCA Generation",
            description=rca_desc,
            status=rca_status,
            details={
                "linked_findings": linked_finding_ids,
                "has_error": bool(error_text),
            },
        )

    # 7. Final Answer / Investigation Completed
    if error_text and not answer_present:
        overall_status = TimelineStatus.FAILED
        final_desc = f"Investigation failed: {error_text}"
    elif has_failed_step or has_partial_or_empty or error_text:
        overall_status = TimelineStatus.PARTIAL
        final_desc = "Investigation completed with partial, empty, skipped, or failed steps."
    else:
        overall_status = TimelineStatus.COMPLETED
        final_desc = "Investigation completed."

    add_event(
        stage="investigation_completed",
        event_type="completion",
        label="Investigation Completed",
        description=final_desc,
        status=overall_status,
        ev_started_at=started_at,
        ev_completed_at=completed_at,
        details={
            "overall_status": overall_status.value,
            "planned_count": len(planned_operations),
            "executed_count": len(executed_operations),
            "cluster_id": cluster_id,
        },
    )

    return InvestigationTimeline(
        investigation_id=investigation_id,
        cluster_id=cluster_id,
        namespace=namespace,
        status=overall_status,
        planned_operations=planned_operations,
        executed_operations=executed_operations,
        events=events,
        started_at=started_at,
        completed_at=completed_at,
        limitations=limitations,
    )


__all__ = ["PROVISIONAL_VERIFICATION_LIMITATION", "build_investigation_timeline"]
