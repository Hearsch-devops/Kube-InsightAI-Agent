"""Phase 3 tests for deterministic cross-cluster workload and config drift comparison."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from app.cross_cluster import (
    CollectionStatus,
    ComparisonStatus,
    DataSource,
    DriftCategory,
    DriftSeverity,
    FingerprintKeyConfig,
    IdentityConfidence,
    build_snapshot_from_raw,
    compare_cluster_snapshots,
)
from tests.fixtures.cross_cluster import load_synthetic_snapshot

_KEY_V1 = FingerprintKeyConfig(key_bytes=b"0123456789abcdef0123456789abcdef", key_version="v1")
_KEY_V2 = FingerprintKeyConfig(key_bytes=b"fedcba9876543210fedcba9876543210", key_version="v2")


class TestPhase3CrossClusterComparator(unittest.TestCase):
    def test_identical_clusters_report_zero_drift_and_equivalent_state(self):
        sa = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-a",
            key_config=_KEY_V1,
            snapshot_id="sa-1",
            collected_at="2026-12-26T00:00:00Z",
        )
        sb = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-b",
            key_config=_KEY_V1,
            snapshot_id="sb-1",
            collected_at="2026-12-26T00:00:00Z",
        )
        res = compare_cluster_snapshots(
            sa, sb, now=datetime(2026, 12, 26, 0, 5, 0, tzinfo=timezone.utc)
        )
        self.assertEqual(res.comparison_status, ComparisonStatus.COMPLETE)
        self.assertTrue(res.equivalent_state)
        self.assertEqual(len(res.findings), 0)
        self.assertTrue(res.contains_synthetic_data)
        self.assertFalse(res.stale_snapshot_a)
        self.assertFalse(res.stale_snapshot_b)

    def test_cluster_a_vs_b_detects_version_health_resource_security_and_config_drift(self):
        sa = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-a",
            key_config=_KEY_V1,
            snapshot_id="sa-1",
            collected_at="2026-12-26T00:00:00Z",
        )
        sb = load_synthetic_snapshot(
            "cluster_b_degraded.json",
            cluster_id="cluster-b",
            key_config=_KEY_V1,
            snapshot_id="sb-1",
            collected_at="2026-12-26T00:00:00Z",
        )
        res = compare_cluster_snapshots(
            sa, sb, now=datetime(2026, 12, 26, 0, 5, 0, tzinfo=timezone.utc)
        )
        self.assertFalse(res.equivalent_state)
        self.assertEqual(res.comparison_status, ComparisonStatus.COMPLETE)
        paths = {f.field_path for f in res.findings}
        self.assertIn("kubernetes_version", paths)
        self.assertIn("workload.ready_replicas", paths)
        self.assertIn("workload.restart_count_total", paths)
        self.assertIn("container.api.image", paths)
        self.assertIn("container.api.image_digest", paths)
        self.assertIn("container.api.cpu_request", paths)
        self.assertIn("container.api.allow_privilege_escalation", paths)
        self.assertIn("container.api.env.LOG_LEVEL.value_fingerprint", paths)
        self.assertIn("configmap.apps/payments-config.value_fingerprint", paths)

        # Ensure critical privilege escalation flip is flagged CRITICAL
        priv = next(f for f in res.findings if f.field_path == "container.api.allow_privilege_escalation")
        self.assertEqual(priv.severity, DriftSeverity.CRITICAL)
        self.assertEqual(priv.category, DriftCategory.SECURITY_CONTEXT)

        # Ensure no raw secret literal values leak in any finding
        for f in res.findings:
            self.assertNotIn("debug-secret-literal-value", f.cluster_b_value or "")
            self.assertNotIn("retry=false", f.cluster_b_value or "")

    def test_hmac_key_version_mismatch_records_missing_evidence(self):
        sa = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-a",
            key_config=_KEY_V1,
            collected_at="2026-12-26T00:00:00Z",
        )
        sb = load_synthetic_snapshot(
            "cluster_b_degraded.json",
            cluster_id="cluster-b",
            key_config=_KEY_V2,
            collected_at="2026-12-26T00:00:00Z",
        )
        res = compare_cluster_snapshots(sa, sb)
        self.assertEqual(res.comparison_status, ComparisonStatus.PARTIAL)
        reasons = [m.status for m in res.missing_evidence]
        self.assertIn("key_version_mismatch", reasons)

    def test_failed_required_section_is_inconclusive_never_equivalent(self):
        sa = build_snapshot_from_raw(
            cluster_id="cluster-a",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            workloads_status=CollectionStatus.COMPLETE,
        )
        sb = build_snapshot_from_raw(
            cluster_id="cluster-b",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            workloads_status=CollectionStatus.TIMEOUT,
        )
        res = compare_cluster_snapshots(sa, sb)
        self.assertEqual(res.comparison_status, ComparisonStatus.INCONCLUSIVE_MISSING_EVIDENCE)
        self.assertFalse(res.equivalent_state)

    def test_name_only_flagged_candidate_only_and_collisions_reported(self):
        sa = build_snapshot_from_raw(
            cluster_id="c-a",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[{"kind": "Deployment", "namespace": "apps", "name": "api", "desired_replicas": 2}],
        )
        sb = build_snapshot_from_raw(
            cluster_id="c-b",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[{"kind": "Deployment", "namespace": "apps", "name": "api", "desired_replicas": 4}],
        )
        res = compare_cluster_snapshots(sa, sb)
        f = next(x for x in res.findings if x.field_path == "workload.desired_replicas")
        self.assertEqual(f.identity_confidence, IdentityConfidence.NAME_ONLY)
        self.assertTrue(f.candidate_only)

        # Collision inside cluster A must emit IDENTITY finding instead of silently overwriting.
        sc = build_snapshot_from_raw(
            cluster_id="c-a",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[
                {"kind": "Deployment", "namespace": "ns-1", "name": "api", "labels": {"app": "shared"}},
                {"kind": "Deployment", "namespace": "ns-2", "name": "api", "labels": {"app": "shared"}},
            ],
        )
        sd = build_snapshot_from_raw(
            cluster_id="c-b",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[
                {"kind": "Deployment", "namespace": "ns-1", "name": "api", "labels": {"app": "shared"}},
            ],
        )
        res_col = compare_cluster_snapshots(sc, sd)
        col_f = next(x for x in res_col.findings if x.category == DriftCategory.IDENTITY)
        self.assertIn("ambiguous_collision", col_f.note or "")


if __name__ == "__main__":
    unittest.main()
