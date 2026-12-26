"""Phase 2 tests for read-only snapshot collection through routed MCP interface."""

from __future__ import annotations

import asyncio
import unittest

from app.cross_cluster import (
    CollectionStatus,
    DataSource,
    ErrorCode,
    FingerprintKeyConfig,
    SnapshotOverallStatus,
    canonical_json_bytes,
    collect_cluster_snapshot,
)
from tests.fixtures.cross_cluster import load_raw_fixture

_TEST_KEY = FingerprintKeyConfig(key_bytes=b"0123456789abcdef0123456789abcdef", key_version="v1")


class _FakeRouter:
    """Mock matching app.services.cluster_mcp_router.route_mcp_operation signature."""

    def __init__(self, responses: dict[str, object], *, connection_method: str = "agent"):
        self._responses = responses
        self._connection_method = connection_method
        self.calls: list[tuple[str, str]] = []

    async def __call__(
        self,
        db,
        *,
        cluster_id,
        operation,
        parameters=None,
        current_user=None,
        local_caller=None,
        conn_manager=None,
        timeout_seconds=None,
    ):
        self.calls.append((str(cluster_id), operation))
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


class TestPhase2SnapshotCollector(unittest.TestCase):
    def test_collects_synthetic_cluster_a_and_marks_unallowlisted_ops(self):
        raw_a = load_raw_fixture("cluster_a_healthy.json")
        router = _FakeRouter(
            {
                "list_deployments": {
                    "success": True,
                    "cluster_id": "cluster-a",
                    "connection_method": "local",
                    "operation": "list_deployments",
                    "data": {"deployments": raw_a["workloads"]},
                },
                "list_statefulsets": {
                    "success": True,
                    "cluster_id": "cluster-a",
                    "connection_method": "local",
                    "operation": "list_statefulsets",
                    "data": {"statefulsets": []},
                },
                "list_events": {
                    "success": True,
                    "cluster_id": "cluster-a",
                    "connection_method": "local",
                    "operation": "list_events",
                    "data": {"events": []},
                },
            },
            connection_method="local",
        )
        snap = asyncio.run(
            collect_cluster_snapshot(
                db=None,
                cluster_id="cluster-a",
                current_user=object(),
                namespace="apps",
                key_config=_TEST_KEY,
                router_fn=router,
                snapshot_id="snap-p2-a",
                collected_at="2026-12-26T00:00:00Z",
                _synthetic_test_mode=True,
            )
        )
        self.assertEqual(snap.data_source, DataSource.SYNTHETIC_FIXTURE)
        self.assertEqual(len(snap.workloads), 1)
        self.assertEqual(snap.workloads[0].identity.workload_key, "std/checkout/payments-api/prod/backend")
        # ConfigMaps & SecurityPolicies stay UNSUPPORTED_OPERATION -> PARTIAL (never falsely COMPLETE).
        manifest_map = {m.section: m for m in snap.manifest}
        self.assertEqual(manifest_map["workloads"].status, CollectionStatus.COMPLETE)
        self.assertEqual(manifest_map["events"].status, CollectionStatus.EMPTY)
        self.assertEqual(manifest_map["config_maps"].status, CollectionStatus.UNSUPPORTED_OPERATION)
        self.assertEqual(manifest_map["security_policies"].status, CollectionStatus.UNSUPPORTED_OPERATION)
        self.assertEqual(snap.overall_status, SnapshotOverallStatus.PARTIAL)
        # Ensure zero unallowlisted ops were invoked.
        ops_called = [op for _, op in router.calls]
        self.assertEqual(ops_called, ["list_deployments", "list_statefulsets", "list_events"])

    def test_remote_timeout_fails_required_section_never_healthy(self):
        router = _FakeRouter(
            {
                "list_deployments": TimeoutError("Remote agent request timed out"),
                "list_events": {
                    "success": True,
                    "cluster_id": "cluster-b",
                    "connection_method": "agent",
                    "operation": "list_events",
                    "data": {"events": []},
                },
            },
            connection_method="agent",
        )
        snap = asyncio.run(
            collect_cluster_snapshot(
                db=None,
                cluster_id="cluster-b",
                current_user=object(),
                router_fn=router,
                snapshot_id="snap-p2-b-timeout",
                collected_at="2026-12-26T00:00:00Z",
            )
        )
        self.assertEqual(snap.overall_status, SnapshotOverallStatus.FAILED)
        wl_m = next(m for m in snap.manifest if m.section == "workloads")
        self.assertEqual(wl_m.status, CollectionStatus.TIMEOUT)
        self.assertEqual(wl_m.error_code, ErrorCode.TIMEOUT)
        self.assertEqual(snap.data_source, DataSource.LIVE_AGENT)

    def test_malformed_response_is_classified_not_empty(self):
        router = _FakeRouter(
            {
                "list_deployments": {
                    "success": True,
                    "cluster_id": "cluster-b",
                    "connection_method": "agent",
                    "operation": "list_deployments",
                    "data": {"unexpected_shape": "boom"},
                },
            },
            connection_method="agent",
        )
        snap = asyncio.run(
            collect_cluster_snapshot(
                db=None,
                cluster_id="cluster-b",
                current_user=object(),
                router_fn=router,
            )
        )
        self.assertEqual(snap.overall_status, SnapshotOverallStatus.FAILED)
        wl_m = next(m for m in snap.manifest if m.section == "workloads")
        self.assertEqual(wl_m.status, CollectionStatus.MALFORMED_RESPONSE)
        self.assertEqual(wl_m.error_code, ErrorCode.MALFORMED_RESPONSE)

    def test_permission_denied_and_secret_redaction_in_events(self):
        raw_b = load_raw_fixture("cluster_b_degraded.json")
        router = _FakeRouter(
            {
                "list_deployments": {
                    "success": False,
                    "cluster_id": "cluster-b",
                    "connection_method": "agent",
                    "operation": "list_deployments",
                    "error": "Cluster access denied",
                    "error_code": "permission_denied",
                },
                "list_events": {
                    "success": True,
                    "cluster_id": "cluster-b",
                    "connection_method": "agent",
                    "operation": "list_events",
                    "data": {"events": raw_b["events"]},
                },
            },
            connection_method="agent",
        )
        snap = asyncio.run(
            collect_cluster_snapshot(
                db=None,
                cluster_id="cluster-b",
                current_user=object(),
                router_fn=router,
                _synthetic_test_mode=True,
            )
        )
        wl_m = next(m for m in snap.manifest if m.section == "workloads")
        self.assertEqual(wl_m.status, CollectionStatus.PERMISSION_DENIED)
        self.assertEqual(snap.overall_status, SnapshotOverallStatus.FAILED)
        self.assertNotIn(b"supersecret123", canonical_json_bytes(snap))


if __name__ == "__main__":
    unittest.main()
