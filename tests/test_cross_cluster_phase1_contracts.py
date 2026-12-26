"""Phase 1 unit and security tests for Cross-Cluster Intelligence contracts."""

from __future__ import annotations

import json
import unittest
from dataclasses import FrozenInstanceError, fields
from datetime import datetime, timezone

from app.cross_cluster import (
    MAX_SNAPSHOT_BYTES,
    CollectionStatus,
    DataSource,
    EnvSourceType,
    ErrorCode,
    FingerprintKeyConfig,
    IdentityConfidence,
    PayloadLimitExceededError,
    SensitiveDataViolationError,
    SnapshotOverallStatus,
    ValueComparisonStatus,
    assert_not_secret_input,
    build_evidence_ids,
    build_resource_ref,
    build_snapshot_from_raw,
    build_workload_key,
    canonical_json_bytes,
    is_snapshot_stale,
    project_env_var,
    sanitize_error,
    to_canonical_primitive,
)
from tests.fixtures.cross_cluster import load_synthetic_snapshot

_TEST_KEY_V1 = FingerprintKeyConfig(key_bytes=b"0123456789abcdef0123456789abcdef", key_version="v1")
_TEST_KEY_V2 = FingerprintKeyConfig(key_bytes=b"fedcba9876543210fedcba9876543210", key_version="v2")


class TestPhase1CrossClusterContracts(unittest.TestCase):
    def test_deep_immutability_and_no_health_score(self):
        snap = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-a",
            key_config=_TEST_KEY_V1,
            snapshot_id="snap-a-1",
            collected_at="2026-12-25T13:00:00Z",
        )
        field_names = {f.name for f in fields(snap)}
        self.assertNotIn("health_score", field_names)
        self.assertNotIn("health_breakdown", field_names)
        with self.assertRaises(FrozenInstanceError):
            snap.cluster_id = "tampered"  # type: ignore[misc]
        self.assertIsInstance(snap.workloads, tuple)
        self.assertIsInstance(snap.manifest, tuple)
        self.assertIsInstance(snap.security_policies[0].metadata_flags, tuple)

    def test_env_var_projection_never_stores_literal_values(self):
        proj = project_env_var({"name": "API_MODE", "value": "MY_RAW_LITERAL_999"}, key_config=_TEST_KEY_V1)
        env_fields = {f.name for f in fields(proj)}
        self.assertNotIn("value", env_fields)
        self.assertTrue(proj.value_present)
        self.assertFalse(proj.value_retrieved)
        self.assertEqual(proj.source_type, EnvSourceType.LITERAL_REDACTED)
        self.assertEqual(proj.value_comparison_status, ValueComparisonStatus.AVAILABLE)
        self.assertIsNotNone(proj.value_fingerprint)
        self.assertEqual(proj.value_fingerprint_key_version, "v1")
        self.assertNotIn(b"MY_RAW_LITERAL_999", canonical_json_bytes(proj))

        secret_proj = project_env_var(
            {"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "pw"}}},
            key_config=_TEST_KEY_V1,
        )
        self.assertTrue(secret_proj.value_present)
        self.assertFalse(secret_proj.value_retrieved)
        self.assertIsNone(secret_proj.value_fingerprint)
        self.assertEqual(secret_proj.value_comparison_status, ValueComparisonStatus.NOT_APPLICABLE_SECRET_REF)

    def test_configmap_metadata_vs_hmac_value_fingerprint(self):
        cm_base = [{"namespace": "apps", "name": "cfg", "data": {"timeout": "100"}}]
        cm_changed = [{"namespace": "apps", "name": "cfg", "data": {"timeout": "CONFIGMAP_CANARY_VALUE_XYZ"}}]

        s_no_key = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_config_maps=cm_base,
            config_maps_status=CollectionStatus.COMPLETE,
            key_config=None,
        )
        self.assertIsNone(s_no_key.config_maps[0].value_fingerprint)
        self.assertEqual(
            s_no_key.config_maps[0].value_comparison_status,
            ValueComparisonStatus.UNAVAILABLE_NO_KEY,
        )

        s1 = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_config_maps=cm_base,
            config_maps_status=CollectionStatus.COMPLETE,
            key_config=_TEST_KEY_V1,
        )
        s2 = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_config_maps=cm_changed,
            config_maps_status=CollectionStatus.COMPLETE,
            key_config=_TEST_KEY_V1,
        )
        # Same keys -> identical metadata_fingerprint; different values -> different value_fingerprint.
        self.assertEqual(s1.config_maps[0].metadata_fingerprint, s2.config_maps[0].metadata_fingerprint)
        self.assertNotEqual(s1.config_maps[0].value_fingerprint, s2.config_maps[0].value_fingerprint)
        self.assertNotIn(b"CONFIGMAP_CANARY_VALUE_XYZ", canonical_json_bytes(s2))
        self.assertNotIn(_TEST_KEY_V1.key_bytes, canonical_json_bytes(s2))
        self.assertNotIn("data", {f.name for f in fields(s2.config_maps[0])})

        # Key rotation changes version and digest.
        s3 = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_config_maps=cm_base,
            config_maps_status=CollectionStatus.COMPLETE,
            key_config=_TEST_KEY_V2,
        )
        self.assertEqual(s3.config_maps[0].value_fingerprint_key_version, "v2")
        self.assertNotEqual(s1.config_maps[0].value_fingerprint, s3.config_maps[0].value_fingerprint)

    def test_secret_resource_and_operation_hard_rejected(self):
        with self.assertRaises(SensitiveDataViolationError):
            assert_not_secret_input(kind="Secret")
        with self.assertRaises(SensitiveDataViolationError):
            assert_not_secret_input(source_operation="list_secrets")
        with self.assertRaises(SensitiveDataViolationError):
            build_snapshot_from_raw(
                cluster_id="c1",
                data_source=DataSource.SYNTHETIC_FIXTURE,
                raw_workloads=[{"kind": "Secret", "name": "creds"}],
            )

    def test_workload_identity_precedence_and_collision_preservation(self):
        k_std, c_std = build_workload_key(
            kind="Deployment",
            name="api",
            labels={
                "app.kubernetes.io/part-of": "checkout",
                "app.kubernetes.io/name": "Payments API",
                "app.kubernetes.io/instance": "Prod",
                "app.kubernetes.io/component": "Backend",
            },
        )
        self.assertEqual(c_std, IdentityConfidence.LABEL_STANDARD)
        self.assertEqual(k_std, "std/checkout/payments-api/prod/backend")

        k_leg, c_leg = build_workload_key(kind="Deployment", name="api", labels={"app": "legacy-svc"})
        self.assertEqual(c_leg, IdentityConfidence.LABEL_LEGACY)
        self.assertEqual(k_leg, "legacy/legacy-svc")

        k_name, c_name = build_workload_key(kind="Deployment", name="orphan-svc", labels={})
        self.assertEqual(c_name, IdentityConfidence.NAME_ONLY)
        self.assertEqual(k_name, "name/deployment/orphan-svc")

        # Duplicate workload_key entries in same snapshot are both preserved deterministically.
        dup_snap = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[
                {"kind": "Deployment", "namespace": "ns-b", "name": "api", "labels": {"app": "dup"}},
                {"kind": "Deployment", "namespace": "ns-a", "name": "api", "labels": {"app": "dup"}},
            ],
        )
        self.assertEqual(len(dup_snap.workloads), 2)
        self.assertEqual(dup_snap.workloads[0].identity.namespace, "ns-a")
        self.assertEqual(dup_snap.workloads[1].identity.namespace, "ns-b")

    def test_evidence_identity_separation(self):
        ref_a = build_resource_ref(cluster_id="c1", namespace="apps", kind="Deployment", name="api")
        d1, id1 = build_evidence_ids(
            snapshot_id="snap-1", cluster_id="c1", source_operation="list_deployments", resource_ref=ref_a, item_index=0
        )
        d2, id2 = build_evidence_ids(
            snapshot_id="snap-2", cluster_id="c1", source_operation="list_deployments", resource_ref=ref_a, item_index=0
        )
        self.assertEqual(len(d1), 64)
        self.assertEqual(id1, f"ev-{d1[:16]}")
        self.assertNotEqual(d1, d2)
        self.assertNotEqual(id1, id2)

    def test_dual_hashes_and_trusted_fixture_provenance_override(self):
        snap_a1 = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-a",
            key_config=_TEST_KEY_V1,
            snapshot_id="snap-a-1",
            collected_at="2026-12-25T13:00:00Z",
        )
        # Cluster B fixture JSON contains forged "data_source": "live_agent"; loader MUST override.
        snap_b = load_synthetic_snapshot(
            "cluster_b_degraded.json",
            cluster_id="cluster-b",
            key_config=_TEST_KEY_V1,
            snapshot_id="snap-b-1",
            collected_at="2026-12-25T13:00:00Z",
        )
        self.assertEqual(snap_b.data_source, DataSource.SYNTHETIC_FIXTURE)
        self.assertNotIn(b"debug-secret-literal-value", canonical_json_bytes(snap_b))
        self.assertNotIn("supersecret123", snap_b.events[0].sanitized_message)

        # Equivalent state across different cluster_ids yields equal state_fingerprint, different content_hash.
        snap_a_clone = load_synthetic_snapshot(
            "cluster_a_healthy.json",
            cluster_id="cluster-z",
            key_config=_TEST_KEY_V1,
            snapshot_id="snap-z-1",
            collected_at="2026-12-25T14:00:00Z",
        )
        self.assertEqual(snap_a1.state_fingerprint, snap_a_clone.state_fingerprint)
        self.assertNotEqual(snap_a1.content_hash, snap_a_clone.content_hash)
        self.assertNotEqual(snap_a1.state_fingerprint, snap_b.state_fingerprint)

    def test_collection_status_precedence_and_orthogonal_staleness(self):
        s_failed = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            workloads_status=CollectionStatus.MALFORMED_RESPONSE,
            config_maps_status=CollectionStatus.COMPLETE,
            collected_at="2026-12-25T10:00:00Z",
            max_age_seconds=300,
        )
        self.assertEqual(s_failed.overall_status, SnapshotOverallStatus.FAILED)

        s_partial = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            workloads_status=CollectionStatus.COMPLETE,
            config_maps_status=CollectionStatus.UNSUPPORTED_OPERATION,
            collected_at="2026-12-25T10:00:00Z",
            max_age_seconds=300,
        )
        self.assertEqual(s_partial.overall_status, SnapshotOverallStatus.PARTIAL)

        s_complete = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            workloads_status=CollectionStatus.COMPLETE,
            config_maps_status=CollectionStatus.EMPTY,
            security_policies_status=CollectionStatus.EMPTY,
            events_status=CollectionStatus.EMPTY,
            collected_at="2026-12-25T10:00:00Z",
            max_age_seconds=300,
        )
        self.assertEqual(s_complete.overall_status, SnapshotOverallStatus.COMPLETE)
        # Staleness is orthogonal: original overall_status remains COMPLETE.
        later = datetime(2026, 12, 25, 11, 0, 0, tzinfo=timezone.utc)
        self.assertTrue(is_snapshot_stale(s_complete, now=later))
        self.assertEqual(s_complete.overall_status, SnapshotOverallStatus.COMPLETE)

    def test_error_sanitization_and_payload_bounds(self):
        code, msg = sanitize_error("unlisted_weird_code", "connect failed password=abc123")
        self.assertEqual(code, ErrorCode.UNKNOWN_ERROR)
        self.assertNotIn("abc123", msg or "")

        many_workloads = [
            {"kind": "Deployment", "namespace": "apps", "name": f"svc-{i:03d}"}
            for i in range(205)
        ]
        s_trunc = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=many_workloads,
        )
        wl_manifest = next(m for m in s_trunc.manifest if m.section == "workloads")
        self.assertEqual(wl_manifest.original_item_count, 205)
        self.assertEqual(wl_manifest.retained_item_count, 200)
        self.assertTrue(wl_manifest.truncated)
        self.assertEqual(s_trunc.overall_status, SnapshotOverallStatus.PARTIAL)

        # Oversized single snapshot check
        huge_events = [
            {"namespace": "apps", "reason": "Err", "involved_name": f"pod-{i}", "message": "x" * 500}
            for i in range(200)
        ]
        s_ok = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_events=huge_events,
            events_status=CollectionStatus.COMPLETE,
        )
        self.assertLessEqual(s_ok.payload_bytes, MAX_SNAPSHOT_BYTES)
        # Ensure JSON serializable with zero dicts/lists leaked on dataclass fields
        json.dumps(to_canonical_primitive(s_ok))


if __name__ == "__main__":
    unittest.main()
