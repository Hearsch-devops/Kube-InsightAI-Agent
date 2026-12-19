"""Deterministic Evidence Explorer payload builder for Batch 4, Phase 4B.

Projects existing normalized ``EvidenceItem`` records, ``FindingAssessment``,
``ExplainableRcaPayload``, and ``InvestigationTimeline`` into a bounded,
redacted JSON-serializable catalogue sharing canonical ``#<idx>:<tool>:<scope>:<status>``
references. Never introduces a new MCP client, DB migration, or LLM call.
"""

from __future__ import annotations

from typing import Any

from app.langgraph.evidence import build_evidence_ref_map, redact_secrets_in_obj
from app.langgraph.schemas import EvidenceItem, EvidenceStatus, FindingAssessment

MAX_EXPLORER_ITEMS = 50
MAX_EXPLORER_TEXT_CHARS = 2_000

_PROVISIONAL_NOTE = (
    "Provisional deterministic verification validates evidence reference integrity "
    "and collection status only; it does not prove semantic entailment or causality."
)


def _truncate_text(value: str | None, limit: int = MAX_EXPLORER_TEXT_CHARS) -> tuple[str | None, bool]:
    if value is None:
        return None, False
    cleaned = str(redact_secrets_in_obj(str(value)))
    if len(cleaned) <= limit:
        return cleaned, False
    return cleaned[:limit] + "...[truncated]", True


def build_evidence_explorer_payload(
    state: dict[str, Any] | None,
    *,
    investigation_id: str | None = None,
    timeline: dict[str, Any] | None = None,
    explainable_rca: dict[str, Any] | None = None,
    max_items: int = MAX_EXPLORER_ITEMS,
    max_text_chars: int = MAX_EXPLORER_TEXT_CHARS,
) -> dict[str, Any]:
    """Build a bounded, redacted Evidence Explorer payload using canonical evidence refs."""
    safe_state = state if isinstance(state, dict) else {}
    cluster_id = safe_state.get("cluster_id")
    namespace = safe_state.get("requested_namespace") or safe_state.get("namespace")

    raw_items = safe_state.get("evidence_items")
    all_items: list[EvidenceItem] = (
        [item for item in raw_items if isinstance(item, EvidenceItem)]
        if isinstance(raw_items, list)
        else []
    )
    total_count = len(all_items)
    displayed_items = all_items[:max_items]
    items_truncated = total_count > len(displayed_items)

    # Canonical reference map built over ALL items so numbering never shifts.
    ref_map = build_evidence_ref_map(all_items)
    all_refs = list(ref_map.keys())

    # Reverse map: evidence_ref -> timeline event_ids
    ref_to_timeline_events: dict[str, list[str]] = {}
    if isinstance(timeline, dict) and isinstance(timeline.get("events"), list):
        for ev in timeline["events"]:
            if not isinstance(ev, dict):
                continue
            ev_id = ev.get("event_id")
            if not ev_id:
                continue
            for ref in ev.get("evidence_refs") or []:
                if isinstance(ref, str) and ref:
                    ref_to_timeline_events.setdefault(ref, []).append(str(ev_id))

    # Reverse map: evidence_ref -> finding relationship buckets
    ref_links: dict[str, dict[str, list[str]]] = {}
    if isinstance(explainable_rca, dict) and isinstance(explainable_rca.get("hypotheses"), list):
        for hyp in explainable_rca["hypotheses"]:
            if not isinstance(hyp, dict):
                continue
            hid = str(hyp.get("hypothesis_id") or "")
            if not hid:
                continue
            for ref in hyp.get("supporting_refs") or []:
                ref_links.setdefault(ref, {"supporting": [], "contradicting": [], "unclassified": []})["supporting"].append(hid)
            for ref in hyp.get("contradicting_refs") or []:
                ref_links.setdefault(ref, {"supporting": [], "contradicting": [], "unclassified": []})["contradicting"].append(hid)
            for ref in hyp.get("unclassified_refs") or []:
                ref_links.setdefault(ref, {"supporting": [], "contradicting": [], "unclassified": []})["unclassified"].append(hid)

    # Counts over all items (never hide failures behind truncation)
    counts = {"total": total_count, "collected": 0, "empty": 0, "error": 0, "skipped": 0}
    for item in all_items:
        counts[item.status.value] = counts.get(item.status.value, 0) + 1

    truncated_fields: list[str] = []
    serialized_items: list[dict[str, Any]] = []
    for idx, item in enumerate(displayed_items):
        ev_ref = all_refs[idx]
        safe_summary, summary_trunc = _truncate_text(item.summary, max_text_chars)
        safe_error, error_trunc = _truncate_text(item.error_detail, max_text_chars)
        safe_relevance, _ = _truncate_text(item.relevance, 500)
        if summary_trunc:
            truncated_fields.append(f"{ev_ref}:summary")
        if error_trunc:
            truncated_fields.append(f"{ev_ref}:error_detail")

        links = ref_links.get(ev_ref, {"supporting": [], "contradicting": [], "unclassified": []})
        if links["contradicting"]:
            rel_state = "contradicting"
        elif links["supporting"]:
            rel_state = "supporting"
        elif links["unclassified"]:
            rel_state = "cited_unclassified"
        else:
            rel_state = "unreferenced"

        serialized_items.append(
            {
                "evidence_ref": ev_ref,
                "source": item.source,
                "tool_name": item.tool_name,
                "cluster_id": item.cluster_id or cluster_id,
                "namespace": item.namespace or namespace,
                "resource_id": item.resource_id,
                "observed_at": item.observed_at,
                "status": item.status.value,
                "relevance": safe_relevance,
                "summary": safe_summary or "",
                "summary_truncated": summary_trunc,
                "error_detail": safe_error,
                "error_truncated": error_trunc,
                "timeline_event_ids": ref_to_timeline_events.get(ev_ref, []),
                "finding_links": links,
                "relationship_state": rel_state,
            }
        )

    assessment = safe_state.get("finding_assessment")
    missing_evidence = (
        list(assessment.missing_evidence)
        if isinstance(assessment, FindingAssessment)
        else []
    )
    conflicting_evidence = (
        list(assessment.conflicting_evidence)
        if isinstance(assessment, FindingAssessment)
        else []
    )

    counts["missing_count"] = len(missing_evidence)
    counts["conflicting_count"] = len(conflicting_evidence)

    return {
        "investigation_id": investigation_id,
        "cluster_id": cluster_id,
        "namespace": namespace,
        "summary": counts,
        "total_items": total_count,
        "displayed_items": len(serialized_items),
        "items": serialized_items,
        "diagnostics": {
            "missing_evidence": redact_secrets_in_obj(missing_evidence),
            "conflicting_evidence": redact_secrets_in_obj(conflicting_evidence),
        },
        "truncation": {
            "truncated": items_truncated or bool(truncated_fields),
            "items_truncated": items_truncated,
            "original_item_count": total_count,
            "displayed_item_count": len(serialized_items),
            "max_items": max_items,
            "max_text_chars": max_text_chars,
            "truncated_fields": truncated_fields,
        },
        "limitations": [_PROVISIONAL_NOTE],
    }


__all__ = ["MAX_EXPLORER_ITEMS", "MAX_EXPLORER_TEXT_CHARS", "build_evidence_explorer_payload"]
