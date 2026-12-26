"""Phase 5 tests for cross-cluster incident correlation, snapshot trends, and grounded explainer."""

from __future__ import annotations

import unittest

from app.cross_cluster import (
    ComparisonStatus,
    CrossClusterExplanation,
    CrossClusterIncidentRef,
    FingerprintKeyConfig,
    IdentityConfidence,
    analyze_snapshot_history,
    build_deterministic_explanation,
    build_fenced_explanation_prompt,
    compare_cluster_snapshots,
    compare_security_policies,
    compare_workload_resources,
    correlate_cross_cluster_incidents,
    validate_explanation_grounding,
)
from tests.fixtures.cross_cluster import load_synthetic_snapshot

_KEY = FingerprintKeyConfig(key_bytes=b"0123456789abcdef0123456789abcdef", key_version="v1")


class TestPhase5CorrelationAndExplainer(unittest.TestCase):
    def test_correlates_across_distinct_clusters_and_skips_same_cluster(self):
        refs = [
            CrossClusterIncidentRef(
                cluster_id="cluster-a",
                incident_id="inc-1",
                workload_key="std/checkout/payments-api/prod/backend",
                identity_confidence=IdentityConfidence.LABEL_STANDARD,
                signature="OOMKilled",
                first_seen_at="2026-12-26T00:00:00Z",
                event_reasons=("BackOff", "OOMKilled"),
                image="example/app:v2.3.8",
            ),
            # Same cluster -> must NOT correlate with inc-1
            CrossClusterIncidentRef(
                cluster_id="cluster-a",
                incident_id="inc-2",
                workload_key="std/checkout/payments-api/prod/backend",
                identity_confidence=IdentityConfidence.LABEL_STANDARD,
                signature="OOMKilled",
                first_seen_at="2026-12-26T00:05:00Z",
                event_reasons=("BackOff", "OOMKilled"),
                image="example/app:v2.3.8",
            ),
            # Distinct cluster inside time window -> correlates strongly
            CrossClusterIncidentRef(
                cluster_id="cluster-b",
                incident_id="inc-3",
                workload_key="std/checkout/payments-api/prod/backend",
                identity_confidence=IdentityConfidence.LABEL_STANDARD,
                signature="OOMKilled",
                first_seen_at="2026-12-26T00:10:00Z",
                event_reasons=("BackOff", "OOMKilled"),
                image="example/app:v2.3.8",
            ),
        ]
        corrs = correlate_cross_cluster_incidents(refs, max_time_delta_seconds=3600)
        self.assertEqual(len(corrs), 2)
        for c in corrs:
            self.assertEqual(c.cluster_ids, ("cluster-a", "cluster-b"))
            self.assertGreaterEqual(c.correlation_score, 0.9)
            self.assertFalse(c.candidate_only)

    def test_snapshot_history_tracks_drift_and_deltas_without_health_score(self):
        s1 = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-a",
            key_config=_KEY,
            snapshot_id="s1",
            collected_at="2026-12-26T00:00:00Z",
        )
        s2 = load_synthetic_snapshot(
            "cluster_b_degraded.json",
            cluster_id="cluster-a",
            key_config=_KEY,
            snapshot_id="s2",
            collected_at="2026-12-26T00:15:00Z",
        )
        trend = analyze_snapshot_history(
            [s2, s1], workload_key="std/checkout/payments-api/prod/backend"
        )
        self.assertEqual(trend.snapshot_count, 2)
        self.assertEqual(trend.content_hash_changes, 1)
        self.assertEqual(trend.restart_delta, 9)
        self.assertEqual(trend.ready_replica_delta, -2)

    def test_fenced_prompt_and_grounding_validator_strip_hallucinated_ids(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="cluster-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="cluster-b", key_config=_KEY)
        comp = compare_cluster_snapshots(sa, sb)
        res_diff = compare_workload_resources(sa, sb)
        sec_diff = compare_security_policies(sa, sb)

        prompt = build_fenced_explanation_prompt(comp, resource_result=res_diff, security_result=sec_diff)
        self.assertIn('<untrusted_k8s_data source="cross_cluster_comparison">', prompt)
        self.assertIn("Do NOT claim causality without evidence", prompt)

        exp = build_deterministic_explanation(comp, resource_result=res_diff, security_result=sec_diff)
        self.assertTrue(exp.contains_synthetic_data)
        self.assertTrue(len(exp.observed_facts) >= 5)
        self.assertTrue(len(exp.hypotheses) >= 2)
        self.assertTrue(len(exp.safe_next_steps) >= 1)

        # Inject hallucinated evidence ID -> must be stripped & confidence downgraded to "low"
        bad = CrossClusterExplanation(
            observed_facts=("fact",),
            hypotheses=("hyp",),
            missing_evidence=(),
            confidence="high",
            supporting_evidence_ids=(exp.supporting_evidence_ids[0], "ev-hallucinated0000"),
            safe_next_steps=("read-only check",),
            contains_synthetic_data=True,
        )
        checked = validate_explanation_grounding(
            bad,
            allowed_evidence_ids=set(exp.supporting_evidence_ids),
            comparison_status=ComparisonStatus.COMPLETE,
            has_missing_evidence=False,
        )
        self.assertNotIn("ev-hallucinated0000", checked.supporting_evidence_ids)
        self.assertEqual(checked.confidence, "low")


if __name__ == "__main__":
    unittest.main()
