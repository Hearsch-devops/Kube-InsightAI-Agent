"""Phase 7: End-to-end 13-scenario synthetic integration, security, and failure-injection suite.

Pure stdlib unittest suite (also discovered by pytest in CI) exercising Phases 1-6.
All synthetic fixtures are explicitly labeled DataSource.SYNTHETIC_FIXTURE.
Real remote mTLS enrollment, live transport routing, and second-cluster E2E remain pending.
"""

from __future__ import annotations

import asyncio
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.cross_cluster import (
    CollectionStatus,
    ComparisonStatus,
    CrossClusterExplanation,
    CrossClusterIncidentRef,
    DataSource,
    DriftCategory,
    DriftSeverity,
    FingerprintKeyConfig,
    IdentityConfidence,
    SensitiveDataViolationError,
    SnapshotOverallStatus,
    assert_not_secret_input,
    build_deterministic_explanation,
    build_fenced_explanation_prompt,
    build_snapshot_from_raw,
    canonical_json_bytes,
    collect_cluster_snapshot,
    compare_cluster_snapshots,
    compare_security_policies,
    compare_workload_resources,
    correlate_cross_cluster_incidents,
    is_snapshot_stale,
    validate_explanation_grounding,
)
from tests.fixtures.cross_cluster import load_raw_fixture, load_synthetic_snapshot

REPO_ROOT = Path(__file__).resolve().parent.parent
_KEY = FingerprintKeyConfig(key_bytes=b"0123456789abcdef0123456789abcdef", key_version="v1")


class _ScriptedRouter:
    def __init__(self, responses: dict[str, object], connection_method: str = "agent"):
        self._responses = responses
        self._connection_method = connection_method

    async def __call__(self, db, *, cluster_id, operation, parameters=None, current_user=None, **kwargs):
        item = self._responses.get(operation)
        if isinstance(item, Exception):
            raise item
        if item is None:
            return {
                "success": True,
                "cluster_id": str(cluster_id),
                "connection_method": self._connection_method,
                "operation": operation,
                "data": [],
            }
        return item


class TestPhase7CrossClusterMatrix(unittest.TestCase):
    def test_01_identical_clusters(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a", key_config=_KEY, collected_at="2026-12-26T00:00:00Z")
        sb = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-b", key_config=_KEY, collected_at="2026-12-26T00:00:00Z")
        res = compare_cluster_snapshots(sa, sb, now=datetime(2026, 12, 26, 0, 1, 0, tzinfo=timezone.utc))
        self.assertTrue(res.equivalent_state)
        self.assertEqual(res.comparison_status, ComparisonStatus.COMPLETE)
        self.assertEqual(len(res.findings), 0)

    def test_02_image_and_digest_drift(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="c-b", key_config=_KEY)
        res = compare_cluster_snapshots(sa, sb)
        paths = {f.field_path for f in res.findings}
        self.assertIn("container.api.image", paths)
        self.assertIn("container.api.image_digest", paths)

    def test_03_config_drift_zero_literal_leak(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="c-b", key_config=_KEY)
        res = compare_cluster_snapshots(sa, sb)
        blob = canonical_json_bytes(res)
        self.assertNotIn(b"debug-secret-literal-value", blob)
        self.assertNotIn(b"retry=false", blob)
        self.assertIn("configmap.apps/payments-config.value_fingerprint", {f.field_path for f in res.findings})

    def test_04_resource_differences(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="c-b", key_config=_KEY)
        r = compare_workload_resources(sa, sb)
        self.assertTrue(any(f.field_path == "container.api.cpu_request_quantified" for f in r.findings))
        self.assertTrue(any(f.field_path == "workload.restart_pressure" and f.severity == DriftSeverity.CRITICAL for f in r.findings))

    def test_05_security_policy_differences(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="c-b", key_config=_KEY)
        s = compare_security_policies(sa, sb)
        self.assertTrue(any("service_account_name" in f.field_path and f.severity == DriftSeverity.CRITICAL for f in s.findings))
        self.assertTrue(any("dangerous_capabilities" in f.field_path for f in s.findings))

    def test_06_missing_observations_distinguished(self):
        sa = build_snapshot_from_raw(
            cluster_id="c-a",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            workloads_status=CollectionStatus.COMPLETE,
            config_maps_status=CollectionStatus.EMPTY,
            security_policies_status=CollectionStatus.UNSUPPORTED_OPERATION,
            events_status=CollectionStatus.UNAVAILABLE,
        )
        self.assertEqual(sa.overall_status, SnapshotOverallStatus.PARTIAL)
        statuses = {m.section: m.status for m in sa.manifest}
        self.assertEqual(statuses["config_maps"], CollectionStatus.EMPTY)
        self.assertEqual(statuses["security_policies"], CollectionStatus.UNSUPPORTED_OPERATION)
        self.assertEqual(statuses["events"], CollectionStatus.UNAVAILABLE)

    def test_07_remote_connection_failure_never_healthy(self):
        router = _ScriptedRouter({"list_deployments": ConnectionError("remote agent disconnected")})
        snap = asyncio.run(
            collect_cluster_snapshot(db=None, cluster_id="c-remote", current_user=object(), router_fn=router)
        )
        self.assertEqual(snap.overall_status, SnapshotOverallStatus.FAILED)
        self.assertEqual(snap.data_source, DataSource.LIVE_AGENT)

    def test_08_stale_snapshot_preserves_original_status(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a", collected_at="2026-12-25T00:00:00Z", max_age_seconds=60)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="c-b", collected_at="2026-12-26T00:00:00Z", max_age_seconds=60)
        now = datetime(2026, 12, 26, 0, 0, 10, tzinfo=timezone.utc)
        self.assertTrue(is_snapshot_stale(sa, now=now))
        self.assertEqual(sa.overall_status, SnapshotOverallStatus.COMPLETE)
        comp = compare_cluster_snapshots(sa, sb, now=now)
        self.assertTrue(comp.stale_snapshot_a)
        self.assertFalse(comp.stale_snapshot_b)

    def test_09_kubernetes_version_skew(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a")
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="c-b")
        res = compare_cluster_snapshots(sa, sb)
        v = next(f for f in res.findings if f.field_path == "kubernetes_version")
        self.assertEqual(v.cluster_a_value, "v1.30.4")
        self.assertEqual(v.cluster_b_value, "v1.29.8")

    def test_10_workload_identity_mismatch_and_collision(self):
        sa = build_snapshot_from_raw(
            cluster_id="c-a",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[{"kind": "Deployment", "name": "api", "labels": {"app.kubernetes.io/name": "billing"}}],
        )
        sb = build_snapshot_from_raw(
            cluster_id="c-b",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[{"kind": "Deployment", "name": "api", "labels": {}}],
        )
        res = compare_cluster_snapshots(sa, sb)
        # Distinct workload_keys -> NOT silently equated by name alone.
        presence = [f for f in res.findings if f.field_path == "workload.presence"]
        self.assertEqual(len(presence), 2)
        self.assertTrue(any(f.candidate_only for f in presence))

    def test_11_cross_cluster_incident_correlation(self):
        refs = [
            CrossClusterIncidentRef(
                cluster_id="c-a",
                incident_id="i-1",
                workload_key="std/checkout/payments-api/prod/backend",
                identity_confidence=IdentityConfidence.LABEL_STANDARD,
                signature="CrashLoopBackOff",
                first_seen_at="2026-12-26T00:00:00Z",
                event_reasons=("BackOff",),
            ),
            CrossClusterIncidentRef(
                cluster_id="c-b",
                incident_id="i-2",
                workload_key="std/checkout/payments-api/prod/backend",
                identity_confidence=IdentityConfidence.LABEL_STANDARD,
                signature="CrashLoopBackOff",
                first_seen_at="2026-12-26T00:04:00Z",
                event_reasons=("BackOff",),
            ),
        ]
        corrs = correlate_cross_cluster_incidents(refs)
        self.assertEqual(len(corrs), 1)
        self.assertEqual(corrs[0].cluster_ids, ("c-a", "c-b"))

    def test_12_isolation_and_no_production_fixture_imports(self):
        cc_dir = REPO_ROOT / "app" / "cross_cluster"
        for py_file in cc_dir.glob("*.py"):
            src = py_file.read_text(encoding="utf-8")
            self.assertNotIn("tests.fixtures", src, f"Production module imports fixtures: {py_file}")
        with self.assertRaises(SensitiveDataViolationError):
            assert_not_secret_input(kind="Secret")
        routes_src = (REPO_ROOT / "app" / "api" / "cross_cluster_routes.py").read_text(encoding="utf-8")
        self.assertIn("_authorize_cluster(db, body.cluster_a_id, current_user)", routes_src)
        self.assertIn("_authorize_cluster(db, body.cluster_b_id, current_user)", routes_src)

    def test_13_adversarial_evidence_and_hallucination_guard(self):
        raw_b = load_raw_fixture("cluster_b_degraded.json")
        self.assertNotIn("data_source", raw_b)
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="c-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="c-b", key_config=_KEY)
        self.assertEqual(sb.data_source, DataSource.SYNTHETIC_FIXTURE)
        self.assertNotIn("supersecret123", sb.events[0].sanitized_message)

        comp = compare_cluster_snapshots(sa, sb)
        prompt = build_fenced_explanation_prompt(comp)
        self.assertIn('<untrusted_k8s_data source="cross_cluster_comparison">', prompt)

        exp = build_deterministic_explanation(comp)
        tampered = CrossClusterExplanation(
            observed_facts=exp.observed_facts,
            hypotheses=exp.hypotheses,
            missing_evidence=(),
            confidence="high",
            supporting_evidence_ids=(*exp.supporting_evidence_ids, "ev-forged99999999"),
            safe_next_steps=exp.safe_next_steps,
            contains_synthetic_data=True,
        )
        validated = validate_explanation_grounding(
            tampered,
            allowed_evidence_ids=set(exp.supporting_evidence_ids),
            comparison_status=ComparisonStatus.COMPLETE,
            has_missing_evidence=False,
        )
        self.assertNotIn("ev-forged99999999", validated.supporting_evidence_ids)
        self.assertEqual(validated.confidence, "low")


if __name__ == "__main__":
    unittest.main()
