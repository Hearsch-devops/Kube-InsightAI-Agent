"""Historical incident intelligence built on Batch 5 Incident Memory contracts.

Reuses existing Incident/ResolutionVerification semantics (never infers success
merely from command execution — requires authoritative post-remediation status).
Enforces strict cluster authorization scoping.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Sequence

from app.ai_evolution.config import AIEvolutionConfig


class ResolutionOutcome(str, Enum):
    VERIFIED_SUCCESS = "verified_success"
    VERIFIED_FAILURE = "verified_failure"
    PARTIAL = "partial"
    UNKNOWN = "unknown"  # Used whenever authoritative post-remediation verification is absent.


@dataclass(frozen=True)
class HistoricalIncidentRecord:
    incident_id: str
    cluster_id: str
    namespace: str
    resource_kind: str
    workload_name: str
    category: str
    symptom_codes: tuple[str, ...]
    error_patterns: tuple[str, ...]
    root_cause_summary: str
    supporting_evidence_refs: tuple[str, ...]
    approved_actions: tuple[str, ...]
    executed_actions: tuple[str, ...]
    # Must come strictly from authoritative resolution_verifications.aggregate_status_after:
    # 'recovered' | 'partially_recovered' | 'unresolved' | 'inconclusive' | 'pending' | ''
    authoritative_verification_status: str = ""
    recurred: bool = False
    created_at: str = ""


@dataclass(frozen=True)
class HistoricalMatch:
    incident_id: str
    cluster_id: str
    similarity_score: float
    match_explanation: str
    is_historical_context_only: bool  # Always True — never presented as confirmed cause of new incident.
    original_symptoms: tuple[str, ...]
    original_root_cause: str
    evidence_refs: tuple[str, ...]
    previously_attempted_actions: tuple[str, ...]
    resolution_outcome: ResolutionOutcome
    recurred: bool
    differences_from_current: tuple[str, ...]


@dataclass(frozen=True)
class RecurrenceSummary:
    cluster_id: str
    resource_identity: str
    occurrence_count: int
    recurring_root_causes: tuple[str, ...]
    ineffective_actions: tuple[str, ...]
    verified_effective_actions: tuple[str, ...]
    unknown_outcome_actions: tuple[str, ...]


def derive_authoritative_outcome(verification_status: str) -> ResolutionOutcome:
    """Map authoritative Batch 5 verification status to outcome; default strictly to UNKNOWN."""
    normalized = (verification_status or "").strip().lower()
    if normalized == "recovered":
        return ResolutionOutcome.VERIFIED_SUCCESS
    if normalized == "partially_recovered":
        return ResolutionOutcome.PARTIAL
    if normalized == "unresolved":
        return ResolutionOutcome.VERIFIED_FAILURE
    return ResolutionOutcome.UNKNOWN


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    union = a | b
    return 0.0 if not union else len(a & b) / len(union)


class HistoricalIncidentMatcher:
    """Cluster-scoped similarity matcher & recurrence analyzer over historical records."""

    def __init__(self, config: AIEvolutionConfig | None = None) -> None:
        self._config = config or AIEvolutionConfig()

    def find_similar(
        self,
        *,
        authorized_cluster_ids: frozenset[str],
        target_cluster_id: str,
        target_namespace: str,
        target_resource_kind: str,
        target_workload: str,
        target_category: str,
        target_symptoms: Sequence[str],
        target_error_patterns: Sequence[str] = (),
        candidates: Sequence[HistoricalIncidentRecord],
    ) -> list[HistoricalMatch]:
        if target_cluster_id not in authorized_cluster_ids:
            raise PermissionError(f"Caller is not authorized to query cluster '{target_cluster_id}'.")

        cur_sym = {s.strip().lower() for s in target_symptoms if s and s.strip()}
        cur_err = {e.strip().lower() for e in target_error_patterns if e and e.strip()}
        matches: list[HistoricalMatch] = []

        for rec in candidates:
            # Strict authorization boundary: never leak unauthorized cluster incidents.
            if rec.cluster_id not in authorized_cluster_ids:
                continue

            score = 0.0
            reasons: list[str] = []
            diffs: list[str] = []

            if rec.cluster_id == target_cluster_id:
                score += 0.15
                reasons.append("same_cluster")
            else:
                diffs.append(f"different_cluster:{rec.cluster_id}")

            if rec.namespace == target_namespace:
                score += 0.1
                reasons.append("same_namespace")
            else:
                diffs.append(f"different_namespace:{rec.namespace}")

            if rec.workload_name == target_workload and rec.resource_kind == target_resource_kind:
                score += 0.2
                reasons.append("same_workload")
            elif rec.resource_kind == target_resource_kind:
                score += 0.05
                reasons.append("same_resource_kind")
                diffs.append(f"different_workload:{rec.workload_name}")
            else:
                diffs.append(f"different_resource:{rec.resource_kind}/{rec.workload_name}")

            if rec.category.lower() == target_category.lower():
                score += 0.15
                reasons.append("same_category")
            else:
                diffs.append(f"different_category:{rec.category}")

            sym_sim = _jaccard(cur_sym, {s.strip().lower() for s in rec.symptom_codes})
            score += 0.25 * sym_sim
            if sym_sim > 0:
                reasons.append(f"symptom_overlap:{sym_sim:.2f}")

            err_sim = _jaccard(cur_err, {e.strip().lower() for e in rec.error_patterns})
            score += 0.15 * err_sim
            if err_sim > 0:
                reasons.append(f"error_overlap:{err_sim:.2f}")

            score = round(min(1.0, score), 4)
            if score < self._config.min_similarity_score:
                continue

            matches.append(
                HistoricalMatch(
                    incident_id=rec.incident_id,
                    cluster_id=rec.cluster_id,
                    similarity_score=score,
                    match_explanation=", ".join(reasons) or "weak_overlap",
                    is_historical_context_only=True,
                    original_symptoms=rec.symptom_codes,
                    original_root_cause=rec.root_cause_summary,
                    evidence_refs=rec.supporting_evidence_refs,
                    previously_attempted_actions=rec.executed_actions,
                    resolution_outcome=derive_authoritative_outcome(rec.authoritative_verification_status),
                    recurred=rec.recurred,
                    differences_from_current=tuple(diffs),
                )
            )

        matches.sort(key=lambda m: (-m.similarity_score, m.incident_id))
        return matches[: self._config.max_historical_results]

    def summarize_recurrence(
        self,
        *,
        cluster_id: str,
        namespace: str,
        workload_name: str,
        candidates: Sequence[HistoricalIncidentRecord],
    ) -> RecurrenceSummary:
        scoped = [
            r for r in candidates
            if r.cluster_id == cluster_id and r.namespace == namespace and r.workload_name == workload_name
        ]
        rc_counts: dict[str, int] = {}
        effective: set[str] = set()
        ineffective: set[str] = set()
        unknown: set[str] = set()

        for rec in scoped:
            if rec.root_cause_summary:
                rc_counts[rec.root_cause_summary] = rc_counts.get(rec.root_cause_summary, 0) + 1
            outcome = derive_authoritative_outcome(rec.authoritative_verification_status)
            for act in rec.executed_actions:
                if outcome == ResolutionOutcome.VERIFIED_SUCCESS and not rec.recurred:
                    effective.add(act)
                elif outcome == ResolutionOutcome.VERIFIED_FAILURE or rec.recurred:
                    ineffective.add(act)
                else:
                    unknown.add(act)

        recurring_rcs = tuple(sorted(k for k, v in rc_counts.items() if v >= 2))
        return RecurrenceSummary(
            cluster_id=cluster_id,
            resource_identity=f"{namespace}/{workload_name}",
            occurrence_count=len(scoped),
            recurring_root_causes=recurring_rcs,
            ineffective_actions=tuple(sorted(ineffective)),
            verified_effective_actions=tuple(sorted(effective - ineffective)),
            unknown_outcome_actions=tuple(sorted(unknown - effective - ineffective)),
        )
