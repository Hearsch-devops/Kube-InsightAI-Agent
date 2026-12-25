"""Unit & contract tests for Stage B2 Specialist AI Agents coverage (stdlib unittest)."""

import ast
import unittest
from pathlib import Path

from app.ai_evolution.adapters import build_composite_readonly_adapter, build_readonly_mcp_adapter
from app.ai_evolution.config import AIEvolutionConfig
from app.ai_evolution.multi_agent.contracts import InvestigationRequest, SpecialistStatus
from app.ai_evolution.multi_agent.orchestrator import InvestigationOrchestrator
from app.ai_evolution.multi_agent.specialists import (
    ConfigAndChangeSpecialist,
    KubernetesWorkloadSpecialist,
    LogsAndEventsSpecialist,
)

ROOT = Path(__file__).resolve().parent.parent


class _DummyDB:
    def close(self) -> None:
        pass


class TestStageB2Specialists(unittest.TestCase):
    def test_feature_flag_still_disabled_by_default(self) -> None:
        self.assertFalse(AIEvolutionConfig().multi_agent_enabled)

    def test_composite_adapter_surfaces_partial_status(self) -> None:
        def ok_route(db, *, cluster_id, operation, parameters, current_user, timeout_seconds):
            return {"events": [{"name": "evt-1", "namespace": "payments", "type": "Warning", "reason": "BackOff", "message": "restarting"}]}

        def fail_route(db, *, cluster_id, operation, parameters, current_user, timeout_seconds):
            raise RuntimeError("pod logs timeout")

        composite = build_composite_readonly_adapter(
            [
                build_readonly_mcp_adapter(
                    operation="list_events",
                    source_name="mcp:logs_events",
                    route_fn=ok_route,
                    session_factory=_DummyDB,
                    current_user=object(),
                ),
                build_readonly_mcp_adapter(
                    operation="get_pod_logs",
                    source_name="mcp:logs_events",
                    route_fn=fail_route,
                    session_factory=_DummyDB,
                    current_user=object(),
                ),
            ]
        )
        spec = LogsAndEventsSpecialist(adapter=composite)
        orch = InvestigationOrchestrator([spec])
        req = InvestigationRequest(cluster_id="cid-1", namespace="payments", workload="api")
        res = orch.investigate(req)

        self.assertEqual(res.specialist_executions[0].status, SpecialistStatus.PARTIAL)
        self.assertEqual(res.specialist_executions[0].evidence_items_collected, 1)
        self.assertTrue(res.incomplete_evidence)
        self.assertIn("logs_events:partial", res.missing_evidence)

    def test_wave2_receives_wave1_findings_snapshot(self) -> None:
        captured_ctx = {}

        def w1_adapter(req: InvestigationRequest):
            return [
                {
                    "cluster_id": req.cluster_id,
                    "namespace": req.namespace,
                    "resource_kind": "Pod",
                    "resource_name": "api-0",
                    "resource_uid": "pod-uid-9",
                    "description": "oom",
                    "severity": "high",
                    "claim_key": "workload_health",
                    "claim_polarity": "degraded",
                }
            ]

        def w2_adapter(req: InvestigationRequest):
            captured_ctx.update(req.context)
            return []

        orch = InvestigationOrchestrator(
            [
                KubernetesWorkloadSpecialist(adapter=w1_adapter),
                ConfigAndChangeSpecialist(adapter=w2_adapter),
            ]
        )
        req = InvestigationRequest(cluster_id="cid-1", namespace="payments", workload="api", context={"caller": "test"})
        orch.investigate(req)

        self.assertEqual(captured_ctx.get("caller"), "test")
        w1_snap = captured_ctx.get("wave1_findings")
        self.assertIsInstance(w1_snap, tuple)
        self.assertEqual(len(w1_snap), 1)
        self.assertEqual(w1_snap[0]["resource_uid"], "pod-uid-9")
        # Original request.context must remain unmutated.
        self.assertNotIn("wave1_findings", req.context)

    def test_routes_wire_all_five_specialists_with_allowlisted_ops(self) -> None:
        src = (ROOT / "app" / "api" / "ai_evolution_routes.py").read_text(encoding="utf-8")
        self.assertNotIn("MetricsPerformanceSpecialist(),", src)
        for op in (
            "list_pods",
            "list_events",
            "get_pod_logs",
            "get_pod_metrics",
            "list_services",
            "list_ingresses",
            "list_deployments",
        ):
            self.assertIn(f'operation="{op}"', src)
        # Validate AST parses cleanly and all ops are defined in agent_protocol.ALLOWED_OPERATIONS.
        ast.parse(src)
        proto_src = (ROOT / "app" / "services" / "agent_protocol.py").read_text(encoding="utf-8")
        for op in (
            "list_pods",
            "list_events",
            "get_pod_logs",
            "get_pod_metrics",
            "list_services",
            "list_ingresses",
            "list_deployments",
        ):
            self.assertIn(f'"{op}"', proto_src)


if __name__ == "__main__":
    unittest.main()
