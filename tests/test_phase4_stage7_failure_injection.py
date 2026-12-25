"""Phase 4 Stage 7: Comprehensive negative and failure-injection test suite.

Pure stdlib unittest suite (also discovered by pytest in CI) verifying all
Phase 4 remediation lifecycle security boundaries, failure-injection paths,
RBAC/grant least-privilege invariants, and non-autonomous guarantees.
"""

from __future__ import annotations

import ast
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.executor.verification import verify_deployment_rollout
from app.services.remediation_lifecycle import (
    ApprovalBindingError,
    LifecycleTransitionError,
    VerificationPolicy,
    build_approval_binding_payload,
    build_rollback_proposal_spec,
    compute_approval_binding_hash,
    is_action_reversible,
    is_phase4_action,
    validate_lifecycle_transition,
    verify_approval_binding,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_proposal(**overrides):
    now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
    expires = datetime(2026, 12, 25, 12, 15, 0, tzinfo=timezone.utc)
    defaults = {
        "id": 42,
        "action": "scale_deployment",
        "cluster_id": "11111111-1111-1111-1111-111111111111",
        "namespace": "apps",
        "deployment": "payments-api",
        "resource_kind": "Deployment",
        "resource_name": "payments-api",
        "target_uid": "uid-payments-001",
        "label_selector": None,
        "action_params": {"replicas": 4},
        "pre_state": {"replicas": 2, "revision": "3"},
        "status": "approved",
        "execution_status": "not_started",
        "execution_enabled": False,
        "requested_by": "sre-alice",
        "expires_at": expires,
        "reason": "Scale up for peak load",
        "created_at": now,
    }
    defaults.update(overrides)
    return types.SimpleNamespace(**defaults)


def _make_k8s_deployment(
    *,
    name="payments-api",
    namespace="apps",
    uid="uid-payments-001",
    generation=5,
    observed_generation=5,
    spec_replicas=4,
    status_replicas=4,
    updated_replicas=4,
    ready_replicas=4,
    available_replicas=4,
    restarted_at="2026-12-25T12:00:00Z",
    revision="4",
    conditions=None,
):
    metadata = types.SimpleNamespace(
        name=name,
        namespace=namespace,
        uid=uid,
        generation=generation,
        annotations={"deployment.kubernetes.io/revision": revision},
    )
    tpl_annotations = {}
    if restarted_at is not None:
        tpl_annotations["kubectl.kubernetes.io/restartedAt"] = restarted_at
    template = types.SimpleNamespace(
        metadata=types.SimpleNamespace(annotations=tpl_annotations),
        spec=types.SimpleNamespace(containers=[]),
    )
    spec = types.SimpleNamespace(replicas=spec_replicas, template=template)
    status = types.SimpleNamespace(
        observed_generation=observed_generation,
        replicas=status_replicas,
        updated_replicas=updated_replicas,
        ready_replicas=ready_replicas,
        available_replicas=available_replicas,
        conditions=conditions or [],
    )
    return types.SimpleNamespace(metadata=metadata, spec=spec, status=status)


class _SequenceAppsV1:
    """Fake Kubernetes AppsV1Api returning scripted deployments or errors."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def read_namespaced_deployment(self, name, namespace):
        self.calls += 1
        if not self._responses:
            raise AssertionError("Unexpected extra read_namespaced_deployment call")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _NoOpClock:
    def __init__(self, step=5.0):
        self._t = 0.0
        self._step = step

    def monotonic(self):
        return self._t

    def sleep(self, seconds):
        self._t += max(float(seconds), self._step)


class TestStage7LifecycleAndBindingNegatives(unittest.TestCase):
    def test_illegal_state_transitions_rejected(self):
        illegal_pairs = [
            ("proposed", "succeeded"),
            ("proposed", "executing"),
            ("proposed", "verified"),
            ("approved", "succeeded"),
            ("rejected", "approved"),
            ("rejected", "executing"),
            ("succeeded", "approved"),
            ("succeeded", "executing"),
            ("failed", "executing"),
            ("rolled_back", "executing"),
            ("unknown_state", "approved"),
        ]
        for current, target in illegal_pairs:
            with self.subTest(current=current, target=target):
                with self.assertRaises(LifecycleTransitionError):
                    validate_lifecycle_transition(current, target)

    def test_binding_hash_rejects_every_tampered_bound_field(self):
        base = _make_proposal()
        expected = compute_approval_binding_hash(build_approval_binding_payload(base))

        # Valid baseline passes
        self.assertTrue(verify_approval_binding(base, expected))

        tampered_fields = [
            ("id", 99),
            ("action", "restart_deployment"),
            ("cluster_id", "22222222-2222-2222-2222-222222222222"),
            ("namespace", "kube-system"),
            ("resource_kind", "StatefulSet"),
            ("resource_name", "other-api"),
            ("target_uid", "uid-tampered-999"),
            ("action_params", {"replicas": 100}),
            ("requested_by", "attacker-bob"),
            ("expires_at", datetime(2099, 1, 1, 0, 0, 0, tzinfo=timezone.utc)),
        ]
        for field, bad_value in tampered_fields:
            with self.subTest(tampered_field=field):
                tampered = _make_proposal(**{field: bad_value})
                with self.assertRaises(ApprovalBindingError):
                    verify_approval_binding(tampered, expected)

    def test_blank_or_none_binding_hash_fails_closed(self):
        proposal = _make_proposal()
        for bad_hash in (None, "", "   "):
            with self.subTest(bad_hash=bad_hash):
                with self.assertRaises(ApprovalBindingError):
                    verify_approval_binding(proposal, bad_hash)

    def test_non_reversible_deletions_cannot_create_rollback_proposal(self):
        for action in ("delete_pod", "delete_all_pods", "delete_deployment"):
            with self.subTest(action=action):
                self.assertFalse(is_action_reversible(action))
                self.assertFalse(is_phase4_action(action))
                proposal = _make_proposal(action=action)
                with self.assertRaises(LifecycleTransitionError):
                    build_rollback_proposal_spec(
                        proposal,
                        requested_by="sre-alice",
                        reason="Attempt unsafe rollback",
                    )

    def test_rollback_proposal_spec_never_auto_approves_or_executes(self):
        parent = _make_proposal(
            id=77,
            action="scale_deployment",
            status="succeeded",
            execution_status="succeeded",
            execution_enabled=True,
            pre_state={"replicas": 2, "revision": "3"},
        )
        spec = build_rollback_proposal_spec(
            parent,
            requested_by="sre-alice",
            reason="Latency regression after scale",
        )
        self.assertEqual(spec["parent_proposal_id"], 77)
        self.assertEqual(spec["cluster_id"], parent.cluster_id)
        self.assertEqual(spec["namespace"], parent.namespace)
        self.assertEqual(spec["target_uid"], parent.target_uid)
        self.assertEqual(spec["action"], "rollback_deployment")
        self.assertEqual(spec["action_params"]["target_revision"], "3")
        self.assertEqual(spec["status"], "proposed")
        self.assertEqual(spec["execution_status"], "not_started")
        self.assertFalse(spec["execution_enabled"])


class TestStage7RolloutVerificationFailureInjection(unittest.TestCase):
    def _policy(self, timeout=15, poll=5):
        return VerificationPolicy(
            timeout_seconds=timeout,
            poll_interval_seconds=poll,
        )

    def test_k8s_api_error_propagates_without_false_verified(self):
        proposal = _make_proposal(action="restart_deployment")
        api = _SequenceAppsV1([RuntimeError("K8s API 503 Service Unavailable")])
        clock = _NoOpClock(step=5.0)

        with self.assertRaises(RuntimeError):
            verify_deployment_rollout(
                api,
                proposal,
                expected_uid="uid-payments-001",
                min_generation=5,
                expected_restarted_at="2026-12-25T12:00:00Z",
                policy=self._policy(timeout=10, poll=5),
                sleep_fn=clock.sleep,
                monotonic_fn=clock.monotonic,
            )

    def test_mid_rollout_uid_change_fails_immediately(self):
        proposal = _make_proposal(action="restart_deployment")
        api = _SequenceAppsV1([
            _make_k8s_deployment(uid="uid-payments-RECREATED-999"),
        ])
        clock = _NoOpClock(step=5.0)

        evidence = verify_deployment_rollout(
            api,
            proposal,
            expected_uid="uid-payments-001",
            min_generation=5,
            expected_restarted_at="2026-12-25T12:00:00Z",
            policy=self._policy(timeout=30, poll=5),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertEqual(evidence.outcome, "verification_failed")
        self.assertEqual(api.calls, 1)

    def test_progress_deadline_exceeded_fails_immediately(self):
        proposal = _make_proposal(action="scale_deployment", action_params={"replicas": 4})
        failed_cond = types.SimpleNamespace(
            type="Progressing",
            status="False",
            reason="ProgressDeadlineExceeded",
            message="ReplicaSet timed out progressing",
        )
        api = _SequenceAppsV1([
            _make_k8s_deployment(
                updated_replicas=2,
                ready_replicas=2,
                available_replicas=2,
                conditions=[failed_cond],
            )
        ])
        clock = _NoOpClock(step=5.0)

        evidence = verify_deployment_rollout(
            api,
            proposal,
            expected_uid="uid-payments-001",
            min_generation=5,
            expected_replicas=4,
            policy=self._policy(timeout=60, poll=5),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertEqual(evidence.outcome, "verification_failed")
        self.assertEqual(api.calls, 1)

    def test_timeout_with_lagging_generation_never_reports_verified(self):
        proposal = _make_proposal(action="scale_deployment", action_params={"replicas": 4})
        lagging = _make_k8s_deployment(generation=5, observed_generation=4)
        api = _SequenceAppsV1([lagging, lagging, lagging, lagging])
        clock = _NoOpClock(step=5.0)

        evidence = verify_deployment_rollout(
            api,
            proposal,
            expected_uid="uid-payments-001",
            min_generation=5,
            expected_replicas=4,
            policy=self._policy(timeout=10, poll=5),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertEqual(evidence.outcome, "verification_failed")
        self.assertIn("timed out", evidence.reason.lower())

    def test_missing_restarted_at_annotation_never_verifies_restart(self):
        proposal = _make_proposal(action="restart_deployment")
        missing_ann = _make_k8s_deployment(restarted_at=None)
        api = _SequenceAppsV1([missing_ann, missing_ann, missing_ann])
        clock = _NoOpClock(step=5.0)

        evidence = verify_deployment_rollout(
            api,
            proposal,
            expected_uid="uid-payments-001",
            min_generation=5,
            expected_restarted_at="2026-12-25T12:00:00Z",
            policy=self._policy(timeout=10, poll=5),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.monotonic,
        )
        self.assertEqual(evidence.outcome, "verification_failed")


class TestStage7SecurityAndLeastPrivilegeBoundaries(unittest.TestCase):
    def test_execution_rbac_has_zero_wildcards_and_no_secret_access(self):
        rbac_text = (REPO_ROOT / "kubernetes-manifests" / "execution-rbac.yaml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"*"', rbac_text)
        self.assertNotIn("'*'", rbac_text)
        self.assertNotIn("- '*'", rbac_text)
        self.assertNotIn('- "*"', rbac_text)
        for forbidden_resource in ("secrets", "configmaps", "clusterroles", "roles", "serviceaccounts"):
            self.assertNotIn(f'"{forbidden_resource}"', rbac_text)
            self.assertNotIn(f"'{forbidden_resource}'", rbac_text)
            self.assertNotIn(f"- {forbidden_resource}", rbac_text)

        self.assertIn("pods", rbac_text)
        self.assertIn("deployments", rbac_text)
        self.assertIn("replicasets", rbac_text)

    def test_phase4_grants_sql_forbids_destructive_privileges(self):
        sql = (
            REPO_ROOT / "database" / "security" / "12_phase4_remediation_grants_REVIEW_ONLY.sql"
        ).read_text(encoding="utf-8")
        active_lines = [
            line.strip()
            for line in sql.splitlines()
            if line.strip() and not line.strip().startswith("--")
        ]
        grant_lines = [line.upper() for line in active_lines if line.upper().startswith("GRANT ")]
        self.assertTrue(len(grant_lines) >= 1)
        for line in grant_lines:
            for forbidden in ("DELETE", "TRUNCATE", "DROP", "ALTER", "CREATE", "ALL PRIVILEGES"):
                self.assertNotIn(forbidden, line, f"Forbidden privilege in GRANT: {line}")

    def test_migration_0009_chains_from_0008_and_is_sqlite_safe(self):
        mig = (
            REPO_ROOT / "alembic" / "versions" / "20261225_0009_phase4_remediation_lifecycle.py"
        ).read_text(encoding="utf-8")
        ast.parse(mig)
        self.assertIn('revision: str = "20261225_0009"', mig)
        self.assertIn('down_revision: str | None = "20261225_0008"', mig)
        self.assertIn("batch_alter_table", mig)
        self.assertIn("get_table_names", mig)

    def test_executor_service_enforces_audit_fail_closed_and_local_binding(self):
        src = (REPO_ROOT / "app" / "executor" / "service.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        funcs = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("claim_proposal_for_execution", funcs)
        self.assertIn("record_execution_audit", funcs)
        self.assertIn("load_approved_phase4_proposal", funcs)
        self.assertIn("record_proposal_verification_result", funcs)
        self.assertIn("validate_local_cluster_binding", funcs)
        self.assertIn("raise AuditPersistenceError", src)
        self.assertIn("verify_approval_binding", src)
        self.assertIn('outcome == "verified"', src)

    def test_executor_main_wires_all_phase4_endpoints_with_no_remote_fallback(self):
        src = (REPO_ROOT / "app" / "executor" / "main.py").read_text(encoding="utf-8")
        ast.parse(src)
        for endpoint in (
            "/execute/deployment-restart",
            "/execute/deployment-scale",
            "/execute/deployment-rollback",
            "/execute/deployment-patch",
        ):
            self.assertIn(endpoint, src)
        self.assertIn("DEFAULT_PROTECTED_NAMESPACES", src)
        self.assertIn("load_approved_phase4_proposal", src)
        self.assertIn("claim_proposal_for_execution", src)


if __name__ == "__main__":
    unittest.main()
