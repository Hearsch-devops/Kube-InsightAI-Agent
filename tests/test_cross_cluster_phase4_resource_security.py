"""Phase 4 unit tests for quantitative resource & security-policy cross-cluster diffs."""

from __future__ import annotations

import unittest

from app.cross_cluster import (
    CollectionStatus,
    DataSource,
    DriftSeverity,
    FingerprintKeyConfig,
    build_snapshot_from_raw,
    compare_security_policies,
    compare_workload_resources,
    parse_cpu_millicores,
    parse_memory_mib,
)
from tests.fixtures.cross_cluster import load_synthetic_snapshot

_KEY = FingerprintKeyConfig(key_bytes=b"0123456789abcdef0123456789abcdef", key_version="v1")


class TestPhase4ResourceAndSecurityDiff(unittest.TestCase):
    def test_quantity_parsers(self):
        self.assertEqual(parse_cpu_millicores("500m"), 500.0)
        self.assertEqual(parse_cpu_millicores("1.5"), 1500.0)
        self.assertIsNone(parse_cpu_millicores(None))
        self.assertIsNone(parse_cpu_millicores("invalid"))
        self.assertEqual(parse_memory_mib("512Mi"), 512.0)
        self.assertEqual(parse_memory_mib("1Gi"), 1024.0)
        self.assertIsNone(parse_memory_mib("bad"))

    def test_cluster_a_vs_b_resource_and_restart_pressure(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="cluster-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="cluster-b", key_config=_KEY)
        res = compare_workload_resources(sa, sb)
        paths = {f.field_path for f in res.findings}
        self.assertIn("workload.restart_pressure", paths)
        self.assertIn("container.api.cpu_request_quantified", paths)
        self.assertIn("container.api.memory_limit_quantified", paths)
        restart_f = next(f for f in res.findings if f.field_path == "workload.restart_pressure")
        self.assertEqual(restart_f.severity, DriftSeverity.CRITICAL)
        self.assertEqual(restart_f.note, "restart_delta=+9")
        cpu_f = next(f for f in res.findings if f.field_path == "container.api.cpu_request_quantified")
        self.assertEqual(cpu_f.severity, DriftSeverity.WARNING)
        self.assertIn("-50.0%", cpu_f.note or "")

    def test_missing_resource_specs_recorded_not_zeroed(self):
        sa = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[{"kind": "Deployment", "name": "api", "containers": [{"name": "c", "image": "x:1"}]}],
        )
        sb = build_snapshot_from_raw(
            cluster_id="c2",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            raw_workloads=[{"kind": "Deployment", "name": "api", "containers": [{"name": "c", "image": "x:1"}]}],
        )
        res = compare_workload_resources(sa, sb)
        self.assertTrue(any(m.status == "missing_resource_spec" for m in res.missing_evidence))
        self.assertTrue(any(m.status == "missing_metric" for m in res.missing_evidence))

    def test_security_policy_diff_catches_default_sa_netpol_and_net_admin(self):
        sa = load_synthetic_snapshot("cluster_a_healthy.json", cluster_id="cluster-a", key_config=_KEY)
        sb = load_synthetic_snapshot("cluster_b_degraded.json", cluster_id="cluster-b", key_config=_KEY)
        res = compare_security_policies(sa, sb)
        by_path = {f.field_path: f for f in res.findings}
        self.assertIn("security_policy.NetworkPolicy/apps/payments-netpol.service_account_name", by_path)
        self.assertEqual(
            by_path["security_policy.NetworkPolicy/apps/payments-netpol.service_account_name"].severity,
            DriftSeverity.CRITICAL,
        )
        self.assertIn("security_policy.NetworkPolicy/apps/payments-netpol.has_network_policy", by_path)
        self.assertEqual(
            by_path["security_policy.NetworkPolicy/apps/payments-netpol.has_network_policy"].severity,
            DriftSeverity.CRITICAL,
        )
        self.assertIn("container.api.dangerous_capabilities", by_path)
        self.assertEqual(by_path["container.api.dangerous_capabilities"].cluster_b_value, "NET_ADMIN")

    def test_unsupported_security_section_records_missing_evidence(self):
        sa = build_snapshot_from_raw(
            cluster_id="c1",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            security_policies_status=CollectionStatus.UNSUPPORTED_OPERATION,
        )
        sb = build_snapshot_from_raw(
            cluster_id="c2",
            data_source=DataSource.SYNTHETIC_FIXTURE,
            security_policies_status=CollectionStatus.EMPTY,
        )
        res = compare_security_policies(sa, sb)
        self.assertTrue(any(m.section == "security_policies" and m.status == "unsupported_operation" for m in res.missing_evidence))


if __name__ == "__main__":
    unittest.main()
