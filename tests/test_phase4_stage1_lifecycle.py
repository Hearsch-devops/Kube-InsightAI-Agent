"""Stage 1 unit & contract tests for Phase 4 safe remediation lifecycle.

Covers:
  - Canonical immutable parameter binding & SHA-256 verification
  - Tampered parameter / target identity rejection
  - Lifecycle state transition validation
  - Structured pre-state & verification evidence contracts
  - Rollback proposal lineage without automatic execution
  - Static security contract checks for two-stage approvals, mandatory UID,
    strict TTL, Phase 4 rate limiting, fail-closed audit persistence,
    remote-to-local fallback prohibition, and Alembic migration 20261225_0009
"""

from __future__ import annotations

import ast
import importlib.util
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIFECYCLE_PATH = ROOT / "app" / "services" / "remediation_lifecycle.py"
BLAST_RADIUS_PATH = ROOT / "app" / "services" / "blast_radius.py"
EXECUTOR_SERVICE_PATH = ROOT / "app" / "executor" / "service.py"
REMEDIATION_ROUTES_PATH = ROOT / "app" / "api" / "remediation_routes.py"
DATABASE_PATH = ROOT / "app" / "database.py"
MIGRATION_PATH = ROOT / "alembic" / "versions" / "20261225_0009_phase4_remediation_lifecycle.py"
OFFLINE_SQL_PATH = ROOT / "database" / "security" / "20261225_0009_phase4_remediation_lifecycle_OFFLINE.sql"
GRANTS_SQL_PATH = ROOT / "database" / "security" / "12_phase4_remediation_grants_REVIEW_ONLY.sql"


def _load_lifecycle_module():
    spec = importlib.util.spec_from_file_location("remediation_lifecycle", LIFECYCLE_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["remediation_lifecycle"] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_proposal(**overrides):
    base = dict(
        id=42,
        cluster_id="11111111-1111-1111-1111-111111111111",
        namespace="apps",
        resource_kind="Deployment",
        resource_name="payments-api",
        deployment="payments-api",
        target_uid="uid-dep-1234",
        action="scale_deployment",
        action_params={"replicas": 3},
        requested_by="alice",
        status="proposed",
        execution_enabled=False,
        execution_status="not_started",
        expires_at=datetime(2026, 12, 25, 16, 0, tzinfo=timezone.utc),
        pre_state={"revision": "7", "replicas": 2},
    )
    base.update(overrides)
    return types.SimpleNamespace(**base)


class TestPhase4Stage1LifecycleContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lc = _load_lifecycle_module()

    def test_binding_hash_is_deterministic_across_key_order(self):
        p1 = _make_proposal(action_params={"a": 1, "b": {"x": 2, "y": 3}})
        p2 = _make_proposal(action_params={"b": {"y": 3, "x": 2}, "a": 1})
        h1 = self.lc.compute_approval_binding_hash(self.lc.build_approval_binding_payload(p1))
        h2 = self.lc.compute_approval_binding_hash(self.lc.build_approval_binding_payload(p2))
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_tampered_parameters_and_identity_fail_binding_verification(self):
        p = _make_proposal(action_params={"replicas": 3})
        approved_hash = self.lc.compute_approval_binding_hash(
            self.lc.build_approval_binding_payload(p)
        )
        self.assertEqual(self.lc.verify_approval_binding(p, approved_hash), approved_hash)

        for mutation in (
            {"action_params": {"replicas": 10}},
            {"target_uid": "uid-dep-RECREATED"},
            {"namespace": "kube-system"},
            {"cluster_id": "22222222-2222-2222-2222-222222222222"},
            {"resource_name": "other-deploy"},
            {"action": "delete_deployment"},
            {"expires_at": datetime(2026, 12, 25, 18, 0, tzinfo=timezone.utc)},
        ):
            tampered = _make_proposal(**mutation)
            with self.assertRaises(self.lc.ApprovalBindingError):
                self.lc.verify_approval_binding(tampered, approved_hash)

    def test_missing_binding_hash_fails_closed(self):
        p = _make_proposal()
        with self.assertRaises(self.lc.ApprovalBindingError):
            self.lc.verify_approval_binding(p, None)
        with self.assertRaises(self.lc.ApprovalBindingError):
            self.lc.verify_approval_binding(p, "")

    def test_lifecycle_transitions_enforce_server_side_state_machine(self):
        self.lc.validate_lifecycle_transition("proposed", "awaiting_second_approval")
        self.lc.validate_lifecycle_transition("awaiting_second_approval", "approved")
        self.lc.validate_lifecycle_transition("approved", "executing")
        self.lc.validate_lifecycle_transition("executing", "executed")
        self.lc.validate_lifecycle_transition("executed", "verifying")
        self.lc.validate_lifecycle_transition("verifying", "verification_failed")
        self.lc.validate_lifecycle_transition("verification_failed", "rollback_proposed")
        self.lc.validate_lifecycle_transition("rollback_proposed", "rolled_back")

        # Forbidden shortcuts & replay from terminal states
        for src, dst in (
            ("proposed", "approved"),
            ("proposed", "executing"),
            ("rejected", "approved"),
            ("expired", "approved"),
            ("rolled_back", "approved"),
            ("verified", "executing"),
        ):
            with self.assertRaises(self.lc.LifecycleTransitionError):
                self.lc.validate_lifecycle_transition(src, dst)

    def test_structured_pre_state_and_verification_evidence(self):
        pre = self.lc.build_pre_state_snapshot(
            resource_kind="Deployment",
            resource_name="payments-api",
            namespace="apps",
            uid="uid-dep-1234",
            spec_summary={"replicas": 2},
            revision="7",
        )
        p = _make_proposal(pre_state=pre)
        ev = self.lc.build_verification_evidence(
            outcome="verification_failed",
            proposal=p,
            checks=[{"check": "replicas", "passed": False}],
            observed_state={"available_replicas": 1},
            elapsed_seconds=12.3456,
            attempts=3,
            reason="Timed out waiting for available replicas.",
        )
        d = ev.to_dict()
        self.assertEqual(d["outcome"], "verification_failed")
        self.assertEqual(d["pre_state"]["revision"], "7")
        self.assertEqual(d["observed_state"]["available_replicas"], 1)
        self.assertEqual(d["elapsed_seconds"], 12.346)
        self.assertEqual(d["attempts"], 3)

    def test_rollback_proposal_lineage_never_auto_executes_and_blocks_deletions(self):
        parent = _make_proposal(action="scale_deployment", pre_state={"revision": "7"})
        spec = self.lc.build_rollback_proposal_spec(
            parent,
            requested_by="bob",
            reason="Verification failed; request human-approved rollback.",
        )
        self.assertEqual(spec["action"], "rollback_deployment")
        self.assertEqual(spec["status"], "proposed")
        self.assertIs(spec["execution_enabled"], False)
        self.assertEqual(spec["execution_status"], "not_started")
        self.assertEqual(spec["parent_proposal_id"], parent.id)
        self.assertEqual(spec["action_params"]["target_revision"], "7")

        for non_rev in ("delete_pod", "delete_all_pods", "delete_deployment"):
            with self.assertRaises(self.lc.LifecycleTransitionError):
                self.lc.build_rollback_proposal_spec(
                    _make_proposal(action=non_rev),
                    requested_by="bob",
                    reason="Attempt rollback of deletion",
                )


class TestPhase4Stage1SecurityContracts(unittest.TestCase):
    def test_blast_radius_strict_ttl_mandatory_uid_and_phase4_rate_limit(self):
        src = BLAST_RADIUS_PATH.read_text(encoding="utf-8")
        self.assertIn("def enforce_action_rate_limit(", src)
        self.assertIn("PHASE4_RATE_LIMIT_MAX", src)
        self.assertIn("strict: bool = False", src)
        self.assertIn("required: bool = False", src)
        self.assertIn("explicit_expiry", src)
        self.assertIn("missing required approval timestamp", src)
        self.assertIn("missing mandatory target UID", src)

    def test_executor_service_enforces_two_distinct_approvals_uid_hash_and_fail_closed_audit(self):
        src = EXECUTOR_SERVICE_PATH.read_text(encoding="utf-8")
        self.assertIn("def load_approved_phase4_proposal(", src)
        self.assertIn("first_by == second_by", src)
        self.assertIn("verify_approval_binding(", src)
        self.assertIn("validate_local_cluster_binding(db, proposal)", src)
        self.assertIn("cluster_id=getattr(proposal, \"cluster_id\", None)", src)
        self.assertIn("raise AuditPersistenceError(", src)
        self.assertIn(
            'terminal_execution_status = "succeeded" if outcome == "verified" else "failed"',
            src,
        )

    def test_remediation_routes_enforces_two_stage_approval_and_no_k8s_mutations(self):
        src = REMEDIATION_ROUTES_PATH.read_text(encoding="utf-8")
        self.assertIn("if phase4:", src)
        self.assertIn("new_status = \"awaiting_second_approval\"", src)
        self.assertIn("approval_stage = 1", src)
        self.assertIn("approval_stage = 2", src)
        self.assertIn("/proposals/{proposal_id}/rollback-proposal", src)
        self.assertIn("verify_approval_binding(", src)
        # Stage 2 enables restart_deployment only; scale/rollback/patch stay disabled
        self.assertIn('"restart_deployment",', src)
        self.assertNotIn('"scale_deployment",\n    ):', src)
        self.assertNotIn('"rollback_deployment",\n    ):', src)
        self.assertNotIn('"patch_deployment",\n    ):', src)

    def test_database_migration_offline_sql_and_least_privilege_grants(self):
        mig = MIGRATION_PATH.read_text(encoding="utf-8")
        self.assertIn('revision: str = "20261225_0009"', mig)
        self.assertIn('down_revision: str | None = "20261225_0008"', mig)
        self.assertIn("def downgrade()", mig)
        for col in (
            "action_params",
            "approval_binding_hash",
            "risk_level",
            "pre_state",
            "verification_status",
            "verification_evidence",
            "expires_at",
            "parent_proposal_id",
            "approval_stage",
            "binding_hash",
        ):
            self.assertIn(f'"{col}"', mig)

        offline = OFFLINE_SQL_PATH.read_text(encoding="utf-8")
        self.assertIn("20261225_0009", offline)
        self.assertIn("20261225_0008", offline)

        grants = GRANTS_SQL_PATH.read_text(encoding="utf-8")
        self.assertIn("user_cluster_bindings", grants)
        self.assertIn("token_version", grants)
        grant_lines = [
            ln.strip().upper()
            for ln in grants.splitlines()
            if ln.strip().upper().startswith("GRANT ")
        ]
        self.assertTrue(grant_lines)
        for ln in grant_lines:
            self.assertNotIn("DELETE", ln)
            self.assertNotIn("TRUNCATE", ln)
            self.assertNotIn("ALL PRIVILEGES", ln)

    def test_all_stage1_modules_parse_cleanly(self):
        for path in (
            LIFECYCLE_PATH,
            BLAST_RADIUS_PATH,
            EXECUTOR_SERVICE_PATH,
            REMEDIATION_ROUTES_PATH,
            DATABASE_PATH,
            MIGRATION_PATH,
        ):
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


if __name__ == "__main__":
    unittest.main()
