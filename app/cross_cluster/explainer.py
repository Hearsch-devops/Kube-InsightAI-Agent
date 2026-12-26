"""Phase 5: Grounded, read-only AI explanation contracts and deterministic baseline builder.

Separates observed facts from hypotheses, explicitly reports missing evidence,
fences untrusted Kubernetes text against prompt injection, and strips any
hallucinated evidence IDs not present in the source comparison.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import AbstractSet

from app.ai_evolution.multi_agent.contracts import fence_untrusted_text
from app.cross_cluster.comparator import ComparisonResult, ComparisonStatus, DriftFinding
from app.cross_cluster.resource_diff import ResourceComparisonResult
from app.cross_cluster.security_diff import SecurityComparisonResult


@dataclass(frozen=True, slots=True)
class CrossClusterExplanation:
    """Immutable grounded explanation strictly separating facts, hypotheses, and gaps."""

    observed_facts: tuple[str, ...]
    hypotheses: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    confidence: str  # "high" | "medium" | "low"
    supporting_evidence_ids: tuple[str, ...]
    safe_next_steps: tuple[str, ...]
    contains_synthetic_data: bool


def _collect_all_findings(
    comparison: ComparisonResult,
    resource_result: ResourceComparisonResult | None,
    security_result: SecurityComparisonResult | None,
) -> tuple[DriftFinding, ...]:
    items = list(comparison.findings)
    if resource_result is not None:
        items.extend(resource_result.findings)
    if security_result is not None:
        items.extend(security_result.findings)
    return tuple(items)


def _collect_allowed_evidence_ids(
    comparison: ComparisonResult,
    resource_result: ResourceComparisonResult | None,
    security_result: SecurityComparisonResult | None,
) -> frozenset[str]:
    ids: set[str] = set()
    for f in _collect_all_findings(comparison, resource_result, security_result):
        ids.update(f.evidence_ids_a)
        ids.update(f.evidence_ids_b)
    return frozenset(ids)


def build_fenced_explanation_prompt(
    comparison: ComparisonResult,
    *,
    resource_result: ResourceComparisonResult | None = None,
    security_result: SecurityComparisonResult | None = None,
) -> str:
    """Construct a prompt-injection-fenced read-only analysis prompt for an LLM explainer."""
    findings = _collect_all_findings(comparison, resource_result, security_result)
    raw_lines = [
        f"comparison_status={comparison.comparison_status.value}",
        f"contains_synthetic_data={comparison.contains_synthetic_data}",
        f"stale_a={comparison.stale_snapshot_a} stale_b={comparison.stale_snapshot_b}",
    ]
    for f in findings[:50]:
        ev = ",".join((*f.evidence_ids_a, *f.evidence_ids_b))
        raw_lines.append(
            f"[{f.severity.value}] {f.category.value} {f.field_path}: "
            f"A={f.cluster_a_value!r} vs B={f.cluster_b_value!r} evidence=({ev})"
        )
    fenced = fence_untrusted_text(
        "\n".join(raw_lines),
        source="cross_cluster_comparison",
        max_chars=4000,
    )
    return (
        "Analyze ONLY the fenced cross-cluster comparison evidence below.\n"
        "Separate observed_facts from hypotheses. Do NOT claim causality without evidence.\n"
        "Do NOT invent evidence IDs or Kubernetes observations. List all missing_evidence.\n"
        "Recommend ONLY safe, read-only investigation steps (no autonomous mutations).\n\n"
        f"{fenced}"
    )


def validate_explanation_grounding(
    explanation: CrossClusterExplanation,
    *,
    allowed_evidence_ids: AbstractSet[str],
    comparison_status: ComparisonStatus,
    has_missing_evidence: bool,
) -> CrossClusterExplanation:
    """Drop ungrounded evidence IDs and downgrade confidence when evidence is incomplete."""
    verified_ids = tuple(
        eid for eid in explanation.supporting_evidence_ids if eid in allowed_evidence_ids
    )
    dropped = len(verified_ids) != len(explanation.supporting_evidence_ids)
    conf = explanation.confidence
    if comparison_status != ComparisonStatus.COMPLETE or has_missing_evidence or dropped:
        conf = "low"
    return CrossClusterExplanation(
        observed_facts=explanation.observed_facts,
        hypotheses=explanation.hypotheses,
        missing_evidence=explanation.missing_evidence,
        confidence=conf,
        supporting_evidence_ids=verified_ids,
        safe_next_steps=explanation.safe_next_steps,
        contains_synthetic_data=explanation.contains_synthetic_data,
    )


def build_deterministic_explanation(
    comparison: ComparisonResult,
    *,
    resource_result: ResourceComparisonResult | None = None,
    security_result: SecurityComparisonResult | None = None,
) -> CrossClusterExplanation:
    """Pure deterministic, LLM-free baseline explanation strictly grounded in findings."""
    findings = _collect_all_findings(comparison, resource_result, security_result)
    missing_items = list(comparison.missing_evidence)
    if resource_result is not None:
        missing_items.extend(resource_result.missing_evidence)
    if security_result is not None:
        missing_items.extend(security_result.missing_evidence)

    facts: list[str] = []
    hypotheses: list[str] = []
    steps: list[str] = [
        "Verify recent rollout history and pod events on the degraded cluster (read-only).",
        "Confirm whether observed configuration and version differences are intentional.",
    ]

    for f in findings:
        label = f"{f.field_path}: cluster A={f.cluster_a_value!r} vs cluster B={f.cluster_b_value!r}"
        if f.candidate_only:
            label += " (name_only candidate match)"
        facts.append(label)

    paths = {f.field_path for f in findings}
    if any("image" in p for p in paths):
        hypotheses.append("Image or digest skew between clusters may contribute to behavioral differences.")
    if any("cpu_request" in p or "memory_" in p or "restart_pressure" in p for p in paths):
        hypotheses.append("Lower resource requests/limits or higher restart pressure may be associated with instability.")
    if any("allow_privilege_escalation" in p or "has_network_policy" in p or "dangerous_capabilities" in p for p in paths):
        hypotheses.append("Security posture or network-policy drift introduces operational or security risk differences.")

    missing_texts = tuple(f"{m.cluster_id}:{m.section} ({m.status}) - {m.reason}" for m in missing_items)
    allowed_ids = _collect_allowed_evidence_ids(comparison, resource_result, security_result)

    raw = CrossClusterExplanation(
        observed_facts=tuple(facts),
        hypotheses=tuple(hypotheses),
        missing_evidence=missing_texts,
        confidence="medium" if comparison.comparison_status == ComparisonStatus.COMPLETE else "low",
        supporting_evidence_ids=tuple(sorted(allowed_ids)),
        safe_next_steps=tuple(steps),
        contains_synthetic_data=comparison.contains_synthetic_data,
    )
    return validate_explanation_grounding(
        raw,
        allowed_evidence_ids=allowed_ids,
        comparison_status=comparison.comparison_status,
        has_missing_evidence=bool(missing_texts),
    )
