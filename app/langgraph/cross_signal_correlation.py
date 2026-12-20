"""Phase 6D: Safe, pure-Python cross-signal correlation scoring foundation.

Implements ONLY the independently specified Phase 6D components that remain
correct without unresolved contracts #7 (lifecycle-coverage attestation) and
#8 (warning-metadata provenance / tri-state mapping):
- Deterministic weighted scoring with fixed weights:
    temporal_proximity:   0.25
    ownership_dependency: 0.30
    signal_consistency:   0.25
    source_independence:  0.10
    evidence_quality:     0.10
- Missing features contribute 0.0 (no weight renormalization)
- Explicit disclosure of available_weight_ratio
- Contradiction penalty: 0.15 per independent underlying contradiction,
  capped at 0.45
- Clamping to [0.0, 1.0], rounding to 6 decimal places, deterministic tie-breaking
- Strict evidence-category separation (current, out_of_window,
  failed_or_unavailable, batch5_historical, candidate_hypothesis, verified_outcome)
- Batch 5 historical evidence cannot automatically confirm a current causal hypothesis
- Negative OOM classification remains UNCLASSIFIED without exact container
  incarnation match, candidate-window overlap, and authoritative complete
  lifecycle-coverage attestation (#7)
- Warning metadata preserves tri-state True / False / None (never coerced to False);
  no unratified 0.90, 0.92, 0.80, or 0.85 multipliers are applied (#8)
- Five deferred mechanism templates remain excluded from scoring & presentation (#9)

Pure Python stdlib only. No DB, network, LLM, MCP, workers, or ML dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math
from typing import Any, Mapping, Sequence

# --- Approved Fixed Scoring Weights ---

FACTOR_WEIGHTS: dict[str, float] = {
    "temporal_proximity": 0.25,
    "ownership_dependency": 0.30,
    "signal_consistency": 0.25,
    "source_independence": 0.10,
    "evidence_quality": 0.10,
}

CONTRADICTION_PENALTY_PER_ITEM = 0.15
CONTRADICTION_PENALTY_CAP = 0.45
SCORE_ROUND_DIGITS = 6

# --- Deferred Mechanism Templates (#9 — EXCLUDED) ---

DEFERRED_MECHANISM_TEMPLATES: frozenset[str] = frozenset(
    {
        "node_pressure_eviction",
        "image_pull_failure",
        "readiness_or_endpoint_unhealthy",
        "hpa_ceiling_saturation",
        "pvc_pending_or_under_provisioned",
    }
)


class EvidenceCategory(str, Enum):
    CURRENT = "current"
    OUT_OF_WINDOW = "out_of_window"
    FAILED_OR_UNAVAILABLE = "failed_or_unavailable"
    BATCH5_HISTORICAL = "batch5_historical"
    CANDIDATE_HYPOTHESIS = "candidate_hypothesis"
    VERIFIED_OUTCOME = "verified_outcome"


def _clamp_unit(value: float) -> float:
    if isinstance(value, bool) or not math.isfinite(value):
        raise ValueError(f"Expected finite float, got {value!r}.")
    return max(0.0, min(1.0, float(value)))


def _round_score(value: float) -> float:
    rounded = round(_clamp_unit(value), SCORE_ROUND_DIGITS)
    return 0.0 if rounded == 0.0 else rounded


def is_mechanism_template_deferred(template_name: str) -> bool:
    """Return True if a mechanism template is explicitly excluded (#9)."""
    return template_name in DEFERRED_MECHANISM_TEMPLATES


def preserve_warning_tristate(value: Any) -> bool | None:
    """Preserve True / False / None warning semantics (#8).

    Never converts missing/unknown metadata into False.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise ValueError(f"Warning metadata must be bool or None, got {type(value).__name__}.")


@dataclass(frozen=True)
class ContainerIncarnation:
    """Strict three-part container incarnation identity."""

    pod_uid: str | None
    container_name: str | None
    container_id: str | None

    def is_complete(self) -> bool:
        return all(
            isinstance(v, str) and bool(v.strip())
            for v in (self.pod_uid, self.container_name, self.container_id)
        )

    def matches(self, other: ContainerIncarnation) -> bool:
        return (
            self.is_complete()
            and other.is_complete()
            and self.pod_uid == other.pod_uid
            and self.container_name == other.container_name
            and self.container_id == other.container_id
        )


def classify_negative_oom_evidence(
    *,
    observed_incarnation: ContainerIncarnation,
    candidate_incarnation: ContainerIncarnation,
    window_overlaps: bool | None,
    has_authoritative_full_lifecycle_attestation: bool = False,
) -> dict[str, Any]:
    """Classify negative OOM evidence conservatively pending Gate 0 #7.

    Without authoritative, complete lifecycle-coverage attestation, exact
    container-incarnation matching, and candidate-window overlap, classification
    MUST remain UNCLASSIFIED. A successful list_pods call is never attestation.
    """
    if not has_authoritative_full_lifecycle_attestation:
        return {
            "classification": "UNCLASSIFIED",
            "reason": "authoritative_lifecycle_attestation_unavailable",
            "is_confirmed_contradiction": False,
        }
    if not observed_incarnation.matches(candidate_incarnation):
        return {
            "classification": "UNCLASSIFIED",
            "reason": "container_incarnation_mismatch_or_incomplete",
            "is_confirmed_contradiction": False,
        }
    if window_overlaps is not True:
        return {
            "classification": "UNCLASSIFIED",
            "reason": "candidate_window_overlap_unconfirmed",
            "is_confirmed_contradiction": False,
        }
    return {
        "classification": "CONFIRMED_NEGATIVE_OOM_CONTRADICTION",
        "reason": "exact_incarnation_overlap_and_attested_coverage",
        "is_confirmed_contradiction": True,
    }


def score_correlation_candidate(
    *,
    candidate_id: str,
    mechanism_template: str | None,
    evidence_category: EvidenceCategory,
    factor_scores: Mapping[str, float | None],
    independent_contradiction_count: int = 0,
    has_warnings: bool | None = None,
    is_truncated: bool | None = None,
) -> dict[str, Any]:
    """Score a correlation candidate deterministically without weight renormalization.

    - Excludes the five deferred Phase 6D mechanism templates (#9).
    - Prevents Batch 5 historical evidence from confirming current causality.
    - Preserves tri-state warning & truncation metadata (#8) with NO unratified
      0.90 / 0.92 / 0.80 / 0.85 multipliers.
    """
    if mechanism_template and is_mechanism_template_deferred(mechanism_template):
        return {
            "candidate_id": candidate_id,
            "mechanism_template": mechanism_template,
            "status": "excluded_deferred_template",
            "evidence_category": evidence_category.value,
            "score": None,
            "available_weight_ratio": 0.0,
        }

    if independent_contradiction_count < 0 or isinstance(independent_contradiction_count, bool):
        raise ValueError("independent_contradiction_count must be a non-negative integer.")

    warning_state = preserve_warning_tristate(has_warnings)
    truncated_state = preserve_warning_tristate(is_truncated)

    weighted_sum = 0.0
    available_weight = 0.0
    contributions: dict[str, float] = {}

    for factor_name, weight in FACTOR_WEIGHTS.items():
        raw = factor_scores.get(factor_name)
        if raw is None:
            contributions[factor_name] = 0.0
            continue
        clamped = _clamp_unit(raw)
        available_weight += weight
        contrib = weight * clamped
        weighted_sum += contrib
        contributions[factor_name] = round(contrib, SCORE_ROUND_DIGITS)

    penalty = min(
        CONTRADICTION_PENALTY_CAP,
        CONTRADICTION_PENALTY_PER_ITEM * independent_contradiction_count,
    )
    final_score = _round_score(weighted_sum - penalty)

    return {
        "candidate_id": candidate_id,
        "mechanism_template": mechanism_template,
        "status": "scored",
        "evidence_category": evidence_category.value,
        "confirms_current_causality": False,
        "historical_reference_only": evidence_category == EvidenceCategory.BATCH5_HISTORICAL,
        "score": final_score,
        "raw_weighted_score": round(weighted_sum, SCORE_ROUND_DIGITS),
        "available_weight_ratio": round(available_weight, SCORE_ROUND_DIGITS),
        "contradiction_count": independent_contradiction_count,
        "contradiction_penalty": round(penalty, SCORE_ROUND_DIGITS),
        "factor_contributions": contributions,
        "has_warnings": warning_state,
        "is_truncated": truncated_state,
        "warning_multiplier_applied": None,
    }


def rank_correlation_candidates(
    candidates: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Rank scored candidates deterministically (score desc, candidate_id asc)."""
    scored = [dict(c) for c in candidates if c.get("status") == "scored" and c.get("score") is not None]
    scored.sort(key=lambda c: (-float(c["score"]), str(c.get("candidate_id", ""))))
    return scored
