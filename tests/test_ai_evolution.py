"""Pure-stdlib unittest suite for AI Evolution (Phases A, B, and C).

No third-party dependencies required (runs in minimal sandboxes without
pytest, sqlalchemy, or httpx).
"""

from __future__ import annotations

import sys
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Ensure `app.*` resolves from the extracted AI Evolution package root.
PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from app.ai_evolution.config import AIEvolutionConfig
from app.ai_evolution.historical import (
    HistoricalIncidentMatcher,
    HistoricalIncidentRecord,
    ResolutionOutcome,
    derive_authoritative_outcome,
)
from app.ai_evolution.multi_agent import (
    ConfigAndChangeSpecialist,
    EvidenceKind,
    InvestigationOrchestrator,
    InvestigationRequest,
    KubernetesWorkloadSpecialist,
    LogsAndEventsSpecialist,
    MetricsPerformanceSpecialist,
    NetworkDependencySpecialist,
    SpecialistFinding,
    SpecialistStatus,
    detect_conflicts,
    redact_sensitive_text,
)
from app.ai_evolution.predictive import (
    ALGORITHM_VERSION,
    MetricSeriesInput,
    PredictionCategory,
    PredictionLifecycle,
    PredictiveIntelligenceEngine,
    RiskLevel,
    evaluate_prediction_outcome,
    transition_prediction_lifecycle,
)


class TestConfigAndRedaction(unittest.TestCase):
    def test_feature_flags_default_disabled(self) -> None:
        cfg = AIEvolutionConfig()
        self.assertFalse(cfg.multi_agent_enabled)
        self.assertFalse(cfg.predictive_enabled)
        self.assertFalse(cfg.historical_enabled)

    def test_redact_sensitive_text_masks_secrets(self) -> None:
        raw = (
            "DB=postgresql://svc_agent:SuperSecret99@db:5432/app "
            "token=abcd1234 password=my_pass "
            "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
        )
        safe = redact_sensitive_text(raw)
        self.assertNotIn("SuperSecret99", safe)
        self.assertNotIn("abcd1234", safe)
        self.assertNotIn("my_pass", safe)
        self.assertNotIn("MIIE", safe)
        self.assertIn("[REDACTED]", safe)
        self.assertIn("[REDACTED_PRIVATE_KEY]", safe)

    def test_investigation_request_requires_cluster_id(self) -> None:
        with self.assertRaises(ValueError):
            InvestigationRequest(cluster_id="", namespace="prod", workload="api")


class TestPhaseAMultiAgent(unittest.TestCase):
    def _build_orchestrator(self, **kwargs) -> InvestigationOrchestrator:
        cfg = AIEvolutionConfig(
            multi_agent_enabled=True,
            max_specialist_concurrency=3,
            specialist_timeout_seconds=1.5,
            max_specialist_retries=1,
            max_evidence_items=20,
        )
        k8s = KubernetesWorkloadSpecialist(
            lambda req: [
                {
                    "cluster_id": req.cluster_id,
                    "severity": "critical",
                    "description": "Pod CrashLoopBackOff with 8 restarts.",
                    "evidence_kind": "observed_fact",
                    "evidence_refs": ["mcp:pod/api-0"],
                    "confidence": 0.92,
                    "recommended_next_step": "Inspect previous container logs.",
                    "claim_key": "workload_status",
                    "claim_polarity": "degraded",
                },
                {
                    # Cross-cluster record must be dropped defensively.
                    "cluster_id": "other-cluster",
                    "severity": "critical",
                    "description": "Should never leak across clusters.",
                },
            ]
        )
        logs = LogsAndEventsSpecialist(
            lambda req: [
                {
                    "cluster_id": req.cluster_id,
                    "severity": "warning",
                    "description": "OOMKilled event recorded.",
                    "evidence_kind": "observed_fact",
                    "evidence_refs": ["mcp:event/oom-1"],
                    "confidence": 0.85,
                    "claim_key": "workload_status",
                    "claim_polarity": "healthy",  # Intentional contradiction
                }
            ]
        )
        metrics = MetricsPerformanceSpecialist(
            lambda req: [
                {
                    "cluster_id": req.cluster_id,
                    "severity": "info",
                    "description": "Memory ratio trend hypothesis",
                    "evidence_kind": "hypothesis",
                    "evidence_refs": [],  # Unsupported hypothesis -> capped <= 0.4
                    "confidence": 0.95,
                }
            ]
        )
        net = NetworkDependencySpecialist(lambda req: [])
        cfg_spec = ConfigAndChangeSpecialist(
            lambda req: [
                {
                    "cluster_id": req.cluster_id,
                    "severity": "warning",
                    "description": "Env password=leaked_value changed in rev 4.",
                    "evidence_kind": "derived_finding",
                    "evidence_refs": ["mcp:rs/api-v4"],
                    "confidence": 0.78,
                }
            ]
        )
        return InvestigationOrchestrator([k8s, logs, metrics, net, cfg_spec], config=cfg, **kwargs)

    def test_orchestrator_parallel_wave_conflict_isolation_and_redaction(self) -> None:
        orch = self._build_orchestrator()
        req = InvestigationRequest(
            cluster_id="cluster-prod-a",
            namespace="payments",
            workload="api-server",
            incident_type="crashloop",
            symptom_codes=("CrashLoopBackOff", "OOMKilled"),
        )
        res = orch.investigate(req)

        # Human verification is mandatory; no autonomous remediation.
        self.assertTrue(res.human_verification_required)
        # Cross-cluster finding was dropped.
        for f in res.findings:
            self.assertEqual(f.cluster_id, "cluster-prod-a")
            self.assertNotIn("Should never leak", f.description)
            self.assertNotIn("leaked_value", f.description)
        # Unsupported hypothesis confidence capped <= 0.4.
        hyp = [f for f in res.findings if f.evidence_kind == EvidenceKind.HYPOTHESIS]
        self.assertTrue(hyp)
        self.assertLessEqual(hyp[0].confidence, 0.4)
        # Conflict detected and preserved.
        self.assertEqual(len(res.conflicts), 1)
        self.assertEqual(res.conflicts[0].claim_key, "workload_status")
        self.assertEqual(res.conflicts[0].resolution_status, "unresolved")
        # Confidence penalized due to unresolved conflict.
        self.assertLess(res.confidence, 0.92)
        # Wave 2 config_change executed after wave 1.
        exec_ids = [e.specialist_id for e in res.specialist_executions]
        self.assertIn("config_change", exec_ids)
        self.assertEqual(exec_ids[-1], "config_change")

    def test_specialist_failure_and_timeout_produce_incomplete_evidence(self) -> None:
        def failing(_req: InvestigationRequest):
            raise RuntimeError("MCP unavailable")

        def slow(_req: InvestigationRequest):
            time.sleep(0.5)
            return []

        cfg = AIEvolutionConfig(
            specialist_timeout_seconds=0.1,
            max_specialist_retries=1,
        )
        orch = InvestigationOrchestrator(
            [KubernetesWorkloadSpecialist(failing), LogsAndEventsSpecialist(slow)],
            config=cfg,
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        res = orch.investigate(req)
        self.assertTrue(res.incomplete_evidence)
        statuses = {e.specialist_id: e.status for e in res.specialist_executions}
        self.assertEqual(statuses["k8s_workload"], SpecialistStatus.FAILED)
        self.assertIn(statuses["logs_events"], {SpecialistStatus.TIMED_OUT, SpecialistStatus.SUCCEEDED})

    def test_cancellation_stops_specialists(self) -> None:
        cancel = threading.Event()
        cancel.set()
        orch = self._build_orchestrator()
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        res = orch.investigate(req, cancel_event=cancel)
        self.assertTrue(res.incomplete_evidence)
        self.assertTrue(all(e.status == SpecialistStatus.CANCELLED for e in res.specialist_executions))

    def test_detect_conflicts_standalone(self) -> None:
        f1 = SpecialistFinding(
            finding_id="f1",
            specialist_id="s1",
            cluster_id="c1",
            namespace="ns",
            resource_identity="ns/app",
            category="net",
            severity="info",
            description="DNS healthy",
            evidence_kind=EvidenceKind.OBSERVED_FACT,
            supporting_evidence_refs=("r1",),
            evidence_source="mcp:net",
            observation_timestamp="2026-12-22T00:00:00Z",
            evidence_freshness="fresh",
            confidence=0.8,
            claim_key="dns_health",
            claim_polarity="healthy",
        )
        f2 = SpecialistFinding(
            finding_id="f2",
            specialist_id="s2",
            cluster_id="c1",
            namespace="ns",
            resource_identity="ns/app",
            category="logs",
            severity="warning",
            description="DNS timeout",
            evidence_kind=EvidenceKind.OBSERVED_FACT,
            supporting_evidence_refs=("r2",),
            evidence_source="mcp:logs",
            observation_timestamp="2026-12-22T00:00:00Z",
            evidence_freshness="fresh",
            confidence=0.8,
            claim_key="dns_health",
            claim_polarity="degraded",
        )
        conflicts = detect_conflicts([f1, f2])
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(set(conflicts[0].specialists), {"s1", "s2"})


class TestPhaseBPredictive(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
        self.engine = PredictiveIntelligenceEngine(AIEvolutionConfig(predictive_enabled=True))

    def test_insufficient_data_on_short_series(self) -> None:
        base_ts = self.now.timestamp() - 300
        samples = tuple((base_ts + i * 30, 0.5) for i in range(5))
        series = MetricSeriesInput(
            cluster_id="c1",
            resource_identity="prod/api",
            metric_name="memory_ratio",
            category=PredictionCategory.RESOURCE_EXHAUSTION,
            samples=samples,
            limit_value=1.0,
        )
        rec = self.engine.evaluate_series(series, expected_cluster_id="c1", now_epoch=self.now.timestamp())
        self.assertEqual(rec.status, "insufficient_data")
        self.assertEqual(rec.algorithm_version, ALGORITHM_VERSION)

    def test_stale_data_detected(self) -> None:
        old_ts = self.now.timestamp() - 1800
        samples = tuple((old_ts + i * 30, 0.4 + i * 0.01) for i in range(15))
        series = MetricSeriesInput(
            cluster_id="c1",
            resource_identity="prod/api",
            metric_name="memory_ratio",
            category=PredictionCategory.RESOURCE_EXHAUSTION,
            samples=samples,
            limit_value=1.0,
        )
        rec = self.engine.evaluate_series(series, expected_cluster_id="c1", now_epoch=self.now.timestamp())
        self.assertEqual(rec.status, "stale_data")

    def test_rising_memory_series_produces_valid_risk_record(self) -> None:
        base_ts = self.now.timestamp() - 1200
        samples = tuple((base_ts + i * 60, 0.45 + i * 0.025) for i in range(20))
        series = MetricSeriesInput(
            cluster_id="c1",
            resource_identity="prod/api",
            metric_name="memory_ratio",
            category=PredictionCategory.RESOURCE_EXHAUSTION,
            samples=samples,
            limit_value=1.0,
        )
        rec = self.engine.evaluate_series(series, expected_cluster_id="c1", horizon_seconds=1800, now_epoch=self.now.timestamp())
        self.assertEqual(rec.status, "ok")
        self.assertGreater(rec.risk_score, 0.0)
        self.assertIn(rec.risk_level, {RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL})

    def test_lifecycle_transitions_and_outcome_evaluation(self) -> None:
        base_ts = self.now.timestamp() - 1200
        samples = tuple((base_ts + i * 60, 0.5 + i * 0.02) for i in range(20))
        rec = self.engine.evaluate_series(
            MetricSeriesInput(
                cluster_id="c1",
                resource_identity="prod/api",
                metric_name="mem",
                category=PredictionCategory.RESOURCE_EXHAUSTION,
                samples=samples,
                limit_value=1.0,
            ),
            expected_cluster_id="c1",
            now_epoch=self.now.timestamp(),
        )
        escalated = transition_prediction_lifecycle(rec, new_risk_score=rec.risk_score + 20.0, now_utc=self.now)
        self.assertEqual(escalated.lifecycle, PredictionLifecycle.ESCALATED)

        expired = transition_prediction_lifecycle(rec, now_utc=self.now + timedelta(hours=5))
        self.assertEqual(expired.lifecycle, PredictionLifecycle.EXPIRED)

        dismissed = transition_prediction_lifecycle(rec, dismissed=True, now_utc=self.now)
        self.assertEqual(dismissed.lifecycle, PredictionLifecycle.DISMISSED)

        ev = evaluate_prediction_outcome(rec, incident_occurred=None)
        self.assertEqual(ev.evaluation_status, "inconclusive")


class TestPhaseCHistorical(unittest.TestCase):
    def setUp(self) -> None:
        self.matcher = HistoricalIncidentMatcher(AIEvolutionConfig(historical_enabled=True))
        self.candidates = [
            HistoricalIncidentRecord(
                incident_id="inc-1",
                cluster_id="c1",
                namespace="payments",
                resource_kind="Deployment",
                workload_name="api-server",
                category="oom",
                symptom_codes=("OOMKilled", "HighMemory"),
                error_patterns=("exit code 137",),
                root_cause_summary="Memory leak in batch parser.",
                supporting_evidence_refs=("ev-1",),
                approved_actions=("increase_memory_limit",),
                executed_actions=("increase_memory_limit",),
                authoritative_verification_status="recovered",
                recurred=False,
            ),
            HistoricalIncidentRecord(
                incident_id="inc-2",
                cluster_id="c1",
                namespace="payments",
                resource_kind="Deployment",
                workload_name="api-server",
                category="oom",
                symptom_codes=("OOMKilled",),
                error_patterns=("exit code 137",),
                root_cause_summary="Unbounded cache growth.",
                supporting_evidence_refs=("ev-2",),
                approved_actions=("restart_pod",),
                executed_actions=("restart_pod",),
                authoritative_verification_status="",  # No verification -> UNKNOWN
                recurred=False,
            ),
            HistoricalIncidentRecord(
                incident_id="inc-secret",
                cluster_id="c-unauthorized",
                namespace="payments",
                resource_kind="Deployment",
                workload_name="api-server",
                category="oom",
                symptom_codes=("OOMKilled", "HighMemory"),
                error_patterns=("exit code 137",),
                root_cause_summary="Unauthorized cluster incident.",
                supporting_evidence_refs=("ev-3",),
                approved_actions=(),
                executed_actions=(),
                authoritative_verification_status="recovered",
            ),
        ]

    def test_derive_authoritative_outcome_defaults_unknown(self) -> None:
        self.assertEqual(derive_authoritative_outcome("recovered"), ResolutionOutcome.VERIFIED_SUCCESS)
        self.assertEqual(derive_authoritative_outcome("partially_recovered"), ResolutionOutcome.PARTIAL)
        self.assertEqual(derive_authoritative_outcome("unresolved"), ResolutionOutcome.VERIFIED_FAILURE)
        self.assertEqual(derive_authoritative_outcome(""), ResolutionOutcome.UNKNOWN)
        self.assertEqual(derive_authoritative_outcome("pending"), ResolutionOutcome.UNKNOWN)

    def test_find_similar_enforces_cluster_authorization_and_historical_flag(self) -> None:
        with self.assertRaises(PermissionError):
            self.matcher.find_similar(
                authorized_cluster_ids=frozenset({"c1"}),
                target_cluster_id="c-unauthorized",
                target_namespace="payments",
                target_resource_kind="Deployment",
                target_workload="api-server",
                target_category="oom",
                target_symptoms=("OOMKilled",),
                candidates=self.candidates,
            )

        matches = self.matcher.find_similar(
            authorized_cluster_ids=frozenset({"c1"}),
            target_cluster_id="c1",
            target_namespace="payments",
            target_resource_kind="Deployment",
            target_workload="api-server",
            target_category="oom",
            target_symptoms=("OOMKilled", "HighMemory"),
            target_error_patterns=("exit code 137",),
            candidates=self.candidates,
        )
        matched_ids = {m.incident_id for m in matches}
        self.assertIn("inc-1", matched_ids)
        self.assertNotIn("inc-secret", matched_ids)
        for m in matches:
            self.assertTrue(m.is_historical_context_only)
            self.assertTrue(m.match_explanation)

    def test_summarize_recurrence_separates_verified_and_unknown(self) -> None:
        summary = self.matcher.summarize_recurrence(
            cluster_id="c1",
            namespace="payments",
            workload_name="api-server",
            candidates=self.candidates,
        )
        self.assertEqual(summary.occurrence_count, 2)
        self.assertIn("increase_memory_limit", summary.verified_effective_actions)
        self.assertIn("restart_pod", summary.unknown_outcome_actions)



class TestRemediationHardening(unittest.TestCase):
    def test_slow_wave1_specialist_does_not_block_past_deadline(self) -> None:
        finished = threading.Event()

        def hang(_req: InvestigationRequest):
            time.sleep(0.8)
            finished.set()
            return []

        cfg = AIEvolutionConfig(
            multi_agent_enabled=True,
            specialist_timeout_seconds=0.1,
            max_investigation_seconds=0.3,
            max_specialist_retries=0,
        )
        orch = InvestigationOrchestrator([KubernetesWorkloadSpecialist(hang)], config=cfg)
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        t0 = time.monotonic()
        res = orch.investigate(req)
        elapsed = time.monotonic() - t0
        # Caller MUST return promptly (< 0.55s) even though hang sleeps 0.8s.
        self.assertLess(elapsed, 0.55)
        self.assertTrue(res.incomplete_evidence)
        self.assertEqual(res.specialist_executions[0].status, SpecialistStatus.TIMED_OUT)

    def test_wave2_specialist_receives_non_blocking_timeout(self) -> None:
        def fast_w1(_req: InvestigationRequest):
            return [
                {
                    "cluster_id": _req.cluster_id,
                    "severity": "info",
                    "description": "w1 ok",
                    "evidence_kind": "observed_fact",
                }
            ]

        def hang_w2(_req: InvestigationRequest):
            time.sleep(0.8)
            return []

        cfg = AIEvolutionConfig(
            multi_agent_enabled=True,
            specialist_timeout_seconds=0.1,
            max_investigation_seconds=0.4,
            max_specialist_retries=0,
        )
        orch = InvestigationOrchestrator(
            [KubernetesWorkloadSpecialist(fast_w1), ConfigAndChangeSpecialist(hang_w2)],
            config=cfg,
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        t0 = time.monotonic()
        res = orch.investigate(req)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.6)
        statuses = {e.specialist_id: e.status for e in res.specialist_executions}
        self.assertEqual(statuses["k8s_workload"], SpecialistStatus.SUCCEEDED)
        self.assertEqual(statuses["config_change"], SpecialistStatus.TIMED_OUT)

    def test_concurrent_investigation_limit_enforced(self) -> None:
        from app.ai_evolution.multi_agent.orchestrator import InvestigationConcurrencyLimitError

        sem = threading.BoundedSemaphore(1)
        sem.acquire()  # Simulate 1 already active investigation
        try:
            orch = InvestigationOrchestrator(
                [KubernetesWorkloadSpecialist(lambda r: [])],
                config=AIEvolutionConfig(multi_agent_enabled=True),
                investigation_semaphore=sem,
                semaphore_wait_seconds=0.05,
            )
            req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
            with self.assertRaises(InvestigationConcurrencyLimitError):
                orch.investigate(req)
        finally:
            sem.release()

    def test_batch6_compatibility_disclosure_and_batch_cap(self) -> None:
        from app.ai_evolution.predictive.engine import (
            BATCH6_COMPATIBILITY_STATUS,
            BATCH6_DEFERRED_ITEMS,
            MAX_METRICS_PER_INVESTIGATION,
            evaluate_batch_bounded,
        )

        self.assertEqual(BATCH6_COMPATIBILITY_STATUS, "partial")
        self.assertTrue(len(BATCH6_DEFERRED_ITEMS) >= 4)
        engine = PredictiveIntelligenceEngine(AIEvolutionConfig(predictive_enabled=True))
        now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        samples = tuple((now - 600 + i * 30, 0.5) for i in range(15))
        series_list = [
            MetricSeriesInput(
                cluster_id="c1",
                resource_identity=f"ns/app-{i}",
                metric_name="mem",
                category=PredictionCategory.RESOURCE_EXHAUSTION,
                samples=samples,
                limit_value=1.0,
            )
            for i in range(MAX_METRICS_PER_INVESTIGATION + 5)
        ]
        res = evaluate_batch_bounded(engine, series_list, expected_cluster_id="c1", now_epoch=now)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["metrics_evaluated"], MAX_METRICS_PER_INVESTIGATION)

    def test_readonly_mcp_adapter_returns_unavailable_without_fabricating(self) -> None:
        from app.ai_evolution.adapters import build_readonly_mcp_adapter

        adapter = build_readonly_mcp_adapter(operation="get_pods", source_name="mcp:workload")
        req = InvestigationRequest(cluster_id="c1", namespace="prod", workload="api")
        items = adapter(req)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["freshness"], "unavailable")
        self.assertEqual(items[0]["confidence"], 0.0)

    def test_role_privileges_sql_contains_least_privilege_grants_only(self) -> None:
        sql_path = PKG_ROOT / "database" / "security" / "03_role_privileges.sql"
        sql = sql_path.read_text()
        for tbl in (
            "specialist_runs",
            "specialist_findings",
            "predictive_risk_records",
            "prediction_evaluations",
        ):
            self.assertIn(f"REVOKE ALL ON public.{tbl} FROM PUBLIC;", sql)
            self.assertIn(f"GRANT SELECT, INSERT", sql)
            self.assertNotIn(f"DELETE ON public.{tbl}", sql)
        self.assertNotIn("GRANT ALL", sql)

    def test_migration_defines_uuid_cluster_fks_and_uniques(self) -> None:
        mig_path = PKG_ROOT / "alembic" / "versions" / "20261222_0004_ai_evolution_tables.py"
        src_mig = mig_path.read_text()
        self.assertIn('down_revision: Union[str, Sequence[str], None] = "20261221_0003"', src_mig)
        self.assertIn('sa.ForeignKey("clusters.id", ondelete="CASCADE")', src_mig)
        self.assertIn("uq_specialist_runs_cluster_corr_spec", src_mig)
        self.assertIn("uq_prediction_evaluations_pred_time", src_mig)

    def test_routes_forbid_extra_fields_and_uniform_404(self) -> None:
        route_path = PKG_ROOT / "app" / "api" / "ai_evolution_routes.py"
        rsrc = route_path.read_text()
        self.assertIn("ClusterValidationError", rsrc)
        self.assertIn('ConfigDict(extra="forbid")', rsrc)
        self.assertIn("_UNIFORM_CLUSTER_NOT_FOUND", rsrc)
        self.assertNotIn("body.candidates", rsrc)
        self.assertNotIn("x_authorized_clusters", rsrc)
        self.assertIn("retrieve_authorized_historical_records", rsrc)


class TestFiveMandatoryCorrections(unittest.TestCase):
    def test_01_route_mcp_operations_match_allowed_operations(self) -> None:
        import re
        routes_src = (PKG_ROOT / "app" / "api" / "ai_evolution_routes.py").read_text()
        ops = re.findall(r'operation="([^"]+)"', routes_src)
        self.assertTrue(ops)
        allowed = {
            "list_pods", "list_events", "list_services", "list_deployments",
            "list_ingresses", "list_namespaces", "get_cluster_metrics", "get_pod_metrics",
            "get_pod_logs",
        }
        for op in ops:
            self.assertIn(op, allowed, f"Disallowed MCP operation: {op}")

    def test_02_adapter_uses_per_task_session_and_closes_it(self) -> None:
        from app.ai_evolution.adapters import build_readonly_mcp_adapter

        created_sessions = []

        class FakeSession:
            def __init__(self):
                self.closed = False
                created_sessions.append(self)

            def close(self):
                self.closed = True

        def fake_route(db, **kwargs):
            return {"summary": "ok"}

        adapter = build_readonly_mcp_adapter(
            operation="list_pods",
            source_name="mcp:workload",
            route_fn=fake_route,
            session_factory=FakeSession,
            current_user=object(),
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        items = adapter(req)
        self.assertEqual(len(created_sessions), 1)
        self.assertTrue(created_sessions[0].closed)
        self.assertEqual(items[0]["freshness"], "fresh")

    def test_03_db_repository_excludes_null_completed_at_and_uses_nulls_last(self) -> None:
        db_src = (PKG_ROOT / "app" / "ai_evolution" / "historical" / "db_repository.py").read_text()
        self.assertIn("ResolutionVerification.completed_at.is_not(None)", db_src)
        self.assertIn(".nulls_last()", db_src)

    def test_04_abandoned_ids_bounded_deque_and_permit_held_during_work(self) -> None:
        from collections import deque
        from app.ai_evolution.multi_agent import orchestrator as orch_mod

        self.assertIsInstance(orch_mod._GLOBAL_TRACKER.abandoned_ids, deque)
        self.assertEqual(orch_mod._GLOBAL_TRACKER.abandoned_ids.maxlen, 256)

        gate = threading.Event()

        def blocked(_req: InvestigationRequest):
            gate.wait(timeout=0.4)
            return []

        cap = 1
        sem = threading.BoundedSemaphore(cap)
        cfg = AIEvolutionConfig(
            multi_agent_enabled=True,
            specialist_timeout_seconds=0.05,
            max_investigation_seconds=0.2,
            max_specialist_retries=0,
        )
        orch = InvestigationOrchestrator(
            [KubernetesWorkloadSpecialist(blocked)],
            config=cfg,
            worker_permits=sem,
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        res = orch.investigate(req)
        self.assertEqual(res.specialist_executions[0].status, SpecialistStatus.TIMED_OUT)
        # While blocked thread is still running, the dedicated permit MUST remain held (0 free).
        self.assertFalse(sem.acquire(blocking=False))
        gate.set()
        deadline = time.monotonic() + 0.5
        acquired = False
        while time.monotonic() < deadline:
            if sem.acquire(blocking=False):
                acquired = True
                break
            time.sleep(0.01)
        self.assertTrue(acquired, "Worker permit was not released after blocked thread exited.")
        sem.release()

    def test_05_evaluate_batch_bounded_enforces_byte_limit(self) -> None:
        import json
        from app.ai_evolution.predictive import engine as eng_mod

        orig_limit = eng_mod.MAX_SUMMARY_ENVELOPE_BYTES
        try:
            # Force even the minimum non-empty list to exceed budget -> triggers minimal fallback.
            eng_mod.MAX_SUMMARY_ENVELOPE_BYTES = 180
            engine = PredictiveIntelligenceEngine(AIEvolutionConfig(predictive_enabled=True))
            now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc).timestamp()
            samples = tuple((now - 600 + i * 30, 0.5) for i in range(15))
            series = [
                MetricSeriesInput(
                    cluster_id="c1",
                    resource_identity="ns/app-0",
                    metric_name="mem",
                    category=PredictionCategory.RESOURCE_EXHAUSTION,
                    samples=samples,
                    limit_value=1.0,
                )
            ]
            out = eng_mod.evaluate_batch_bounded(engine, series, expected_cluster_id="c1", now_epoch=now)
            self.assertTrue(out["envelope_truncated"])
            self.assertTrue(out["envelope_budget_exceeded"])
            self.assertEqual(out["records"], [])
            self.assertLessEqual(len(json.dumps(out).encode("utf-8")), 260)
        finally:
            eng_mod.MAX_SUMMARY_ENVELOPE_BYTES = orig_limit

    def test_06_evaluate_batch_bounded_multibyte_unicode_budget(self) -> None:
        import json
        from app.ai_evolution.predictive import engine as eng_mod

        engine = PredictiveIntelligenceEngine(AIEvolutionConfig(predictive_enabled=True))
        now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc).timestamp()
        samples = tuple((now - 600 + i * 30, 0.4 + i * 0.02) for i in range(15))
        series = [
            MetricSeriesInput(
                cluster_id="c1",
                resource_identity="ns/svc-" + ("日本語🚀" * 120) + f"-{i}",
                metric_name="mem",
                category=PredictionCategory.RESOURCE_EXHAUSTION,
                samples=samples,
                limit_value=1.0,
            )
            for i in range(25)
        ]
        out = eng_mod.evaluate_batch_bounded(engine, series, expected_cluster_id="c1", now_epoch=now)
        encoded = json.dumps(out, default=str).encode("utf-8")
        self.assertLessEqual(len(encoded), eng_mod.MAX_SUMMARY_ENVELOPE_BYTES)
        self.assertTrue(out["envelope_truncated"])


class TestWorkerPermitLifecycle(unittest.TestCase):
    def _remaining_permits(self, sem: threading.BoundedSemaphore, capacity: int) -> int:
        acquired = 0
        while sem.acquire(blocking=False):
            acquired += 1
        for _ in range(acquired):
            sem.release()
        self.assertLessEqual(acquired, capacity)
        return acquired

    def test_01_normal_completion_releases_exactly_one_permit(self) -> None:
        cap = 2
        sem = threading.BoundedSemaphore(cap)
        cfg = AIEvolutionConfig(multi_agent_enabled=True, max_specialist_retries=0)
        orch = InvestigationOrchestrator(
            [KubernetesWorkloadSpecialist(lambda r: [])],
            config=cfg,
            worker_permits=sem,
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        res = orch.investigate(req)
        self.assertEqual(res.specialist_executions[0].status, SpecialistStatus.SUCCEEDED)
        self.assertEqual(self._remaining_permits(sem, cap), cap)

    def test_02_running_worker_timeout_retains_permit_until_exit(self) -> None:
        cap = 1
        sem = threading.BoundedSemaphore(cap)
        started = threading.Event()
        gate = threading.Event()

        def slow(_req: InvestigationRequest):
            started.set()
            gate.wait(timeout=0.5)
            return []

        cfg = AIEvolutionConfig(
            multi_agent_enabled=True,
            specialist_timeout_seconds=0.06,
            max_investigation_seconds=0.2,
            max_specialist_retries=0,
        )
        orch = InvestigationOrchestrator(
            [KubernetesWorkloadSpecialist(slow)],
            config=cfg,
            worker_permits=sem,
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        res = orch.investigate(req)
        self.assertTrue(started.is_set())
        self.assertEqual(res.specialist_executions[0].status, SpecialistStatus.TIMED_OUT)
        # While still executing, the permit MUST remain held (0 available).
        self.assertEqual(self._remaining_permits(sem, cap), 0)
        gate.set()
        time.sleep(0.08)
        self.assertEqual(self._remaining_permits(sem, cap), cap)

    def test_03_queued_future_cancelled_before_start_releases_permit_once(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from app.ai_evolution.multi_agent.orchestrator import _PermitGuard

        cap = 2
        sem = threading.BoundedSemaphore(cap)
        blocker_release = threading.Event()
        pool = ThreadPoolExecutor(max_workers=1)
        try:
            # Occupy the sole worker thread so the next future stays queued.
            pool.submit(blocker_release.wait, 0.5)
            self.assertTrue(sem.acquire(blocking=False))
            guard = _PermitGuard(sem)
            queued = pool.submit(lambda: guard.release())
            queued.add_done_callback(lambda f, g=guard: g.release() if f.cancelled() else None)
            self.assertTrue(queued.cancel())
            self.assertTrue(queued.cancelled())
            self.assertTrue(guard.released)
            # Permit was released strictly once -> remaining == cap - 1 (wait, only 1 acquired).
            self.assertEqual(self._remaining_permits(sem, cap), cap)
        finally:
            blocker_release.set()
            pool.shutdown(wait=True)

    def test_04_submit_exception_releases_permit_exactly_once(self) -> None:
        from unittest.mock import patch

        cap = 2
        sem = threading.BoundedSemaphore(cap)
        cfg = AIEvolutionConfig(multi_agent_enabled=True, max_specialist_retries=0)
        orch = InvestigationOrchestrator(
            [KubernetesWorkloadSpecialist(lambda r: [])],
            config=cfg,
            worker_permits=sem,
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        with patch("concurrent.futures.ThreadPoolExecutor.submit", side_effect=RuntimeError("boom")):
            res = orch.investigate(req)
        self.assertEqual(res.specialist_executions[0].status, SpecialistStatus.FAILED)
        self.assertIn("Executor submission failed", res.specialist_executions[0].error_message)
        self.assertEqual(self._remaining_permits(sem, cap), cap)

    def test_05_concurrent_guard_release_never_double_releases(self) -> None:
        from app.ai_evolution.multi_agent.orchestrator import _PermitGuard

        cap = 1
        sem = threading.BoundedSemaphore(cap)
        self.assertTrue(sem.acquire(blocking=False))
        guard = _PermitGuard(sem)
        results: list[bool] = []
        lock = threading.Lock()

        def try_release():
            ok = guard.release()
            with lock:
                results.append(ok)

        threads = [threading.Thread(target=try_release) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(sum(1 for r in results if r), 1)
        self.assertEqual(self._remaining_permits(sem, cap), cap)

    def test_06_repeated_submit_failures_do_not_exhaust_permits(self) -> None:
        from unittest.mock import patch

        cap = 2
        sem = threading.BoundedSemaphore(cap)
        cfg = AIEvolutionConfig(multi_agent_enabled=True, max_specialist_retries=0)
        orch = InvestigationOrchestrator(
            [KubernetesWorkloadSpecialist(lambda r: [])],
            config=cfg,
            worker_permits=sem,
        )
        req = InvestigationRequest(cluster_id="c1", namespace="ns", workload="w1")
        with patch("concurrent.futures.ThreadPoolExecutor.submit", side_effect=RuntimeError("pool full")):
            for _ in range(10):
                res = orch.investigate(req)
                self.assertEqual(res.specialist_executions[0].status, SpecialistStatus.FAILED)
        self.assertEqual(self._remaining_permits(sem, cap), cap)

if __name__ == "__main__":
    unittest.main()