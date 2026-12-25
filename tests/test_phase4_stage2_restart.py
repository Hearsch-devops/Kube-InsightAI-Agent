"""Stage 2 unit & failure-injection tests for restart_deployment.

Tests bounded Deployment rollout verification (convergence, timeout,
ProgressDeadlineExceeded, UID mismatch mid-rollout, annotation/generation
propagation), least-privilege RBAC, and executor/route security wiring.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIFECYCLE_PATH = ROOT / "app" / "services" / "remediation_lifecycle.py"
VERIFICATION_PATH = ROOT / "app" / "executor" / "verification.py"
EXECUTOR_MAIN_PATH = ROOT / "app" / "executor" / "main.py"
REMEDIATION_ROUTES_PATH = ROOT / "app" / "api" / "remediation_routes.py"
RBAC_PATH = ROOT / "kubernetes-manifests" / "execution-rbac.yaml"


def _load_modules():
    lc_spec = importlib.util.spec_from_file_location(
        "app.services.remediation_lifecycle", LIFECYCLE_PATH
    )
    lc_mod = importlib.util.module_from_spec(lc_spec)
    sys.modules["app.services.remediation_lifecycle"] = lc_mod
    lc_spec.loader.exec_module(lc_mod)

    v_spec = importlib.util.spec_from_file_location(
        "app.executor.verification", VERIFICATION_PATH
    )
    v_mod = importlib.util.module_from_spec(v_spec)
    sys.modules["app.executor.verification"] = v_mod
    v_spec.loader.exec_module(v_mod)
    return lc_mod, v_mod


def _fake_dep(
    *,
    uid="uid-dep-1",
    generation=5,
    observed_generation=5,
    revision="4",
    restarted_at="2026-12-25T12:00:00+00:00",
    desired=3,
    updated=3,
    available=3,
    ready=3,
    conditions=None,
):
    return types.SimpleNamespace(
        metadata=types.SimpleNamespace(
            uid=uid,
            generation=generation,
            annotations={"deployment.kubernetes.io/revision": revision},
        ),
        spec=types.SimpleNamespace(
            replicas=desired,
            template=types.SimpleNamespace(
                metadata=types.SimpleNamespace(
                    annotations={
                        "kubectl.kubernetes.io/restartedAt": restarted_at
                    }
                    if restarted_at is not None
                    else {}
                )
            ),
        ),
        status=types.SimpleNamespace(
            observed_generation=observed_generation,
            updated_replicas=updated,
            available_replicas=available,
            ready_replicas=ready,
            unavailable_replicas=max(0, (desired or 0) - (available or 0)),
            conditions=conditions or [],
        ),
    )


class _FakeAppsV1:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def read_namespaced_deployment(self, name, namespace):
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return self._responses[idx]


class _FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, secs):
        self.t += float(secs)


class TestPhase4Stage2RolloutVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lc, cls.ver = _load_modules()
        cls.proposal = types.SimpleNamespace(
            id=101,
            cluster_id="11111111-1111-1111-1111-111111111111",
            namespace="apps",
            resource_kind="Deployment",
            resource_name="payments-api",
            target_uid="uid-dep-1",
            action="restart_deployment",
            pre_state={"revision": "3"},
        )

    def test_rollout_converges_after_generation_and_replica_ramp(self):
        apps = _FakeAppsV1(
            [
                _fake_dep(observed_generation=4, updated=1, available=2, ready=2),
                _fake_dep(observed_generation=5, updated=2, available=2, ready=2),
                _fake_dep(observed_generation=5, updated=3, available=3, ready=3),
            ]
        )
        clock = _FakeClock()
        ev = self.ver.verify_deployment_rollout(
            apps,
            self.proposal,
            expected_uid="uid-dep-1",
            min_generation=5,
            expected_restarted_at="2026-12-25T12:00:00+00:00",
            policy=self.lc.VerificationPolicy(timeout_seconds=30, poll_interval_seconds=5, max_attempts=6),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.now,
        )
        self.assertEqual(ev.outcome, "verified")
        self.assertEqual(ev.attempts, 3)
        self.assertEqual(ev.observed_state["ready_replicas"], 3)

    def test_rollout_timeout_never_reports_verified(self):
        apps = _FakeAppsV1([_fake_dep(updated=1, available=1, ready=1)])
        clock = _FakeClock()
        ev = self.ver.verify_deployment_rollout(
            apps,
            self.proposal,
            expected_uid="uid-dep-1",
            min_generation=5,
            expected_restarted_at="2026-12-25T12:00:00+00:00",
            policy=self.lc.VerificationPolicy(timeout_seconds=10, poll_interval_seconds=5, max_attempts=3),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.now,
        )
        self.assertEqual(ev.outcome, "verification_failed")
        self.assertIn("timed out", ev.reason.lower())

    def test_progress_deadline_exceeded_fails_immediately(self):
        cond = types.SimpleNamespace(
            type="Progressing",
            status="False",
            reason="ProgressDeadlineExceeded",
            message="ReplicaSet has timed out progressing.",
        )
        apps = _FakeAppsV1([_fake_dep(updated=1, available=1, ready=1, conditions=[cond])])
        clock = _FakeClock()
        ev = self.ver.verify_deployment_rollout(
            apps,
            self.proposal,
            expected_uid="uid-dep-1",
            min_generation=5,
            policy=self.lc.VerificationPolicy(timeout_seconds=60, poll_interval_seconds=5, max_attempts=10),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.now,
        )
        self.assertEqual(ev.outcome, "verification_failed")
        self.assertEqual(ev.attempts, 1)
        self.assertIn("ProgressDeadlineExceeded", ev.reason)

    def test_uid_change_mid_rollout_fails_immediately(self):
        apps = _FakeAppsV1([_fake_dep(uid="uid-dep-RECREATED")])
        clock = _FakeClock()
        ev = self.ver.verify_deployment_rollout(
            apps,
            self.proposal,
            expected_uid="uid-dep-1",
            min_generation=5,
            policy=self.lc.VerificationPolicy(timeout_seconds=60, poll_interval_seconds=5, max_attempts=10),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.now,
        )
        self.assertEqual(ev.outcome, "verification_failed")
        self.assertEqual(ev.attempts, 1)
        self.assertIn("UID changed", ev.reason)

    def test_waits_for_restarted_at_annotation_propagation(self):
        apps = _FakeAppsV1(
            [
                _fake_dep(restarted_at="old-ts"),
                _fake_dep(restarted_at="2026-12-25T12:00:00+00:00"),
            ]
        )
        clock = _FakeClock()
        ev = self.ver.verify_deployment_rollout(
            apps,
            self.proposal,
            expected_uid="uid-dep-1",
            min_generation=5,
            expected_restarted_at="2026-12-25T12:00:00+00:00",
            policy=self.lc.VerificationPolicy(timeout_seconds=30, poll_interval_seconds=5, max_attempts=5),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.now,
        )
        self.assertEqual(ev.outcome, "verified")
        self.assertEqual(ev.attempts, 2)


class TestPhase4Stage2SecurityAndRBAC(unittest.TestCase):
    def test_executor_restart_endpoint_enforces_all_controls(self):
        src = EXECUTOR_MAIN_PATH.read_text(encoding="utf-8")
        ast.parse(src, filename=str(EXECUTOR_MAIN_PATH))
        self.assertIn('@app.post("/execute/deployment-restart")', src)
        self.assertIn('expected_action="restart_deployment"', src)
        self.assertIn("enforce_approval_ttl(proposal, strict=True)", src)
        self.assertIn("enforce_action_rate_limit(db, proposal)", src)
        self.assertIn("verify_target_uid(proposal, live_dep.metadata.uid, required=True)", src)
        self.assertIn("kubectl.kubernetes.io/restartedAt", src)
        self.assertIn("verify_deployment_rollout(", src)
        self.assertIn("record_proposal_verification_result(", src)
        self.assertIn("except AuditPersistenceError", src)
        self.assertIn('if evidence.outcome != "verified":', src)

    def test_routes_wire_only_restart_deployment_with_phase4_timeout(self):
        src = REMEDIATION_ROUTES_PATH.read_text(encoding="utf-8")
        ast.parse(src, filename=str(REMEDIATION_ROUTES_PATH))
        self.assertIn('"/execute/deployment-restart"', src)
        self.assertIn("EXECUTOR_PHASE4_TIMEOUT_SECONDS", src)
        self.assertIn("enforce_approval_ttl(proposal, strict=is_phase4_exec)", src)

    def test_rbac_adds_only_patch_on_deployments(self):
        rbac = RBAC_PATH.read_text(encoding="utf-8")
        self.assertIn("- patch", rbac)
        self.assertNotIn("- update", rbac)
        self.assertNotIn('"*""', rbac)
        self.assertNotIn("- '*'", rbac)


if __name__ == "__main__":
    unittest.main()
