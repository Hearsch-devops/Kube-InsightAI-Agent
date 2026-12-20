"""Focused unit tests for safe unblocked Phase 6D cross-signal correlation foundation."""

import pytest

from app.langgraph.cross_signal_correlation import (
    DEFERRED_MECHANISM_TEMPLATES,
    ContainerIncarnation,
    EvidenceCategory,
    classify_negative_oom_evidence,
    rank_correlation_candidates,
    score_correlation_candidate,
)


def test_fixed_weights_no_renormalization_and_contradiction_cap():
    res = score_correlation_candidate(
        candidate_id="c1",
        mechanism_template="oom_kill",
        evidence_category=EvidenceCategory.CURRENT,
        factor_scores={
            "temporal_proximity": 1.0,
            "ownership_dependency": 1.0,
            "signal_consistency": None,
            "source_independence": 1.0,
            "evidence_quality": None,
        },
        independent_contradiction_count=5,
        has_warnings=None,
        is_truncated=None,
    )
    assert res["status"] == "scored"
    assert res["available_weight_ratio"] == 0.65
    assert res["raw_weighted_score"] == 0.65
    assert res["contradiction_penalty"] == 0.45
    assert res["score"] == 0.2
    assert res["has_warnings"] is None
    assert res["is_truncated"] is None
    assert res["warning_multiplier_applied"] is None
    assert res["confirms_current_causality"] is False


def test_batch5_historical_cannot_confirm_current_causality():
    res = score_correlation_candidate(
        candidate_id="hist-1",
        mechanism_template="oom_kill",
        evidence_category=EvidenceCategory.BATCH5_HISTORICAL,
        factor_scores={
            "temporal_proximity": 1.0,
            "ownership_dependency": 1.0,
            "signal_consistency": 1.0,
            "source_independence": 1.0,
            "evidence_quality": 1.0,
        },
    )
    assert res["historical_reference_only"] is True
    assert res["confirms_current_causality"] is False


def test_negative_oom_stays_unclassified_without_attestation():
    inc = ContainerIncarnation(pod_uid="uid-1", container_name="app", container_id="cid-1")
    unattested = classify_negative_oom_evidence(
        observed_incarnation=inc,
        candidate_incarnation=inc,
        window_overlaps=True,
        has_authoritative_full_lifecycle_attestation=False,
    )
    assert unattested["classification"] == "UNCLASSIFIED"
    assert unattested["is_confirmed_contradiction"] is False

    incomplete = ContainerIncarnation(pod_uid="uid-1", container_name="app", container_id=None)
    missing_cid = classify_negative_oom_evidence(
        observed_incarnation=incomplete,
        candidate_incarnation=inc,
        window_overlaps=True,
        has_authoritative_full_lifecycle_attestation=True,
    )
    assert missing_cid["classification"] == "UNCLASSIFIED"


def test_deferred_mechanism_templates_excluded():
    assert len(DEFERRED_MECHANISM_TEMPLATES) == 5
    for tmpl in sorted(DEFERRED_MECHANISM_TEMPLATES):
        res = score_correlation_candidate(
            candidate_id=f"cand-{tmpl}",
            mechanism_template=tmpl,
            evidence_category=EvidenceCategory.CURRENT,
            factor_scores={"temporal_proximity": 1.0},
        )
        assert res["status"] == "excluded_deferred_template"
        assert res["score"] is None


def test_deterministic_tie_breaking_and_tristate_validation():
    c_b = score_correlation_candidate(
        candidate_id="b",
        mechanism_template="oom_kill",
        evidence_category=EvidenceCategory.CURRENT,
        factor_scores={"temporal_proximity": 1.0},
    )
    c_a = score_correlation_candidate(
        candidate_id="a",
        mechanism_template="oom_kill",
        evidence_category=EvidenceCategory.CURRENT,
        factor_scores={"temporal_proximity": 1.0},
    )
    ranked = rank_correlation_candidates([c_b, c_a])
    assert [r["candidate_id"] for r in ranked] == ["a", "b"]

    with pytest.raises(ValueError, match="bool or None"):
        score_correlation_candidate(
            candidate_id="bad-warn",
            mechanism_template="oom_kill",
            evidence_category=EvidenceCategory.CURRENT,
            factor_scores={},
            has_warnings="false",  # type: ignore[arg-type]
        )
