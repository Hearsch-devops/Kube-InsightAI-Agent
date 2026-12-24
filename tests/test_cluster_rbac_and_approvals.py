"""Unit tests for strict per-cluster RBAC and 1/2/solo remediation approvals."""

from __future__ import annotations

import os
import tempfile
import unittest
import uuid
from types import SimpleNamespace

from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.admin_routes import (
    ClusterBindingInput,
    UpdateUserClustersRequest,
    list_users,
    update_user_clusters,
)
from app.api.rag_routes import _get_user_allowed_clusters
from app.api.remediation_routes import (
    DecisionRequest,
    decide_proposal,
    get_proposal,
)
from app.database import (
    AuditEvent,
    Base,
    Cluster,
    RemediationProposal,
    User,
    UserClusterBinding,
)
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    get_cluster,
    get_user_cluster_role,
    list_clusters,
)


class ClusterRbacAndApprovalsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self._tmpdir.name, "test_rbac.db")
        self.engine = create_engine(f"sqlite:///{db_path}", future=True)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, future=True)
        self.db = self.Session()

        self.admin_a = User(username="admin_a", password_hash="x", role="admin", is_active=True)
        self.approver_a1 = User(username="approver_a1", password_hash="x", role="approver", is_active=True)
        self.approver_a2 = User(username="approver_a2", password_hash="x", role="approver", is_active=True)
        self.approver_b = User(username="approver_b", password_hash="x", role="approver", is_active=True)
        self.user_a = User(username="user_a", password_hash="x", role="user", is_active=True)
        self.unbound_user = User(username="unbound", password_hash="x", role="user", is_active=True)
        self.db.add_all([
            self.admin_a, self.approver_a1, self.approver_a2,
            self.approver_b, self.user_a, self.unbound_user,
        ])
        self.db.flush()

        self.cluster_a = Cluster(
            id=uuid.uuid4(), name="cluster-a", connection_method="local", status="connected"
        )
        self.cluster_b = Cluster(
            id=uuid.uuid4(), name="cluster-b", connection_method="agent",
            status="connected", created_by=self.admin_a.id,
        )
        self.db.add_all([self.cluster_a, self.cluster_b])
        self.db.flush()

        self.db.add_all([
            UserClusterBinding(user_id=self.admin_a.id, cluster_id=self.cluster_a.id, role="admin"),
            UserClusterBinding(user_id=self.approver_a1.id, cluster_id=self.cluster_a.id, role="approver"),
            UserClusterBinding(user_id=self.approver_a2.id, cluster_id=self.cluster_a.id, role="approver"),
            UserClusterBinding(user_id=self.user_a.id, cluster_id=self.cluster_a.id, role="user"),
            UserClusterBinding(user_id=self.approver_b.id, cluster_id=self.cluster_b.id, role="approver"),
        ])
        self.db.commit()

    def tearDown(self) -> None:
        self.db.close()
        self.engine.dispose()
        self._tmpdir.cleanup()

    def _make_proposal(self, requested_by: str, cluster_id: uuid.UUID) -> RemediationProposal:
        p = RemediationProposal(
            cluster_id=cluster_id,
            action="delete_pod",
            namespace="default",
            deployment="",
            resource_kind="Pod",
            resource_name="demo-pod",
            reason="test remediation",
            status="proposed",
            execution_enabled=False,
            requested_by=requested_by,
        )
        self.db.add(p)
        self.db.commit()
        self.db.refresh(p)
        return p

    def test_unbound_user_cannot_access_local_cluster(self) -> None:
        self.assertEqual(list_clusters(self.db, self.unbound_user), [])
        with self.assertRaises(ClusterAccessDeniedError):
            get_cluster(self.db, self.cluster_a.id, self.unbound_user)

    def test_cross_cluster_approver_blocked_from_view_and_approve(self) -> None:
        proposal = self._make_proposal("user_a", self.cluster_a.id)
        with self.assertRaises(HTTPException) as ctx:
            get_proposal(proposal.id, db=self.db, current_user=self.approver_b)
        self.assertEqual(ctx.exception.status_code, 404)

        with self.assertRaises(HTTPException) as ctx2:
            decide_proposal(proposal.id, "approve", DecisionRequest(), self.db, self.approver_b)
        self.assertEqual(ctx2.exception.status_code, 404)

    def test_user_proposal_requires_one_same_cluster_approval(self) -> None:
        proposal = self._make_proposal("user_a", self.cluster_a.id)
        res = decide_proposal(proposal.id, "approve", DecisionRequest(), self.db, self.approver_a1)
        self.assertEqual(res["status"], "approved")
        self.assertEqual(res["approvals_count"], 1)
        self.assertEqual(res["first_approved_by"], "approver_a1")

    def test_approver_proposal_requires_two_distinct_same_cluster_approvals(self) -> None:
        proposal = self._make_proposal("approver_a1", self.cluster_a.id)
        first = decide_proposal(proposal.id, "approve", DecisionRequest(), self.db, self.approver_a1)
        self.assertEqual(first["status"], "awaiting_second_approval")
        self.assertEqual(first["approvals_count"], 1)

        with self.assertRaises(HTTPException) as same_ctx:
            decide_proposal(proposal.id, "approve", DecisionRequest(), self.db, self.approver_a1)
        self.assertEqual(same_ctx.exception.status_code, 403)

        second = decide_proposal(proposal.id, "approve", DecisionRequest(), self.db, self.approver_a2)
        self.assertEqual(second["status"], "approved")
        self.assertEqual(second["approvals_count"], 2)
        self.assertEqual(second["second_approved_by"], "approver_a2")

    def test_admin_proposal_allows_solo_approval_with_audit_flag(self) -> None:
        proposal = self._make_proposal("admin_a", self.cluster_a.id)
        res = decide_proposal(proposal.id, "approve", DecisionRequest(), self.db, self.admin_a)
        self.assertEqual(res["status"], "approved")
        event = self.db.query(AuditEvent).filter_by(proposal_id=proposal.id).one()
        self.assertTrue(event.details["admin_self_approved"])

    def test_admin_can_update_cluster_bindings_and_rag_reads_them(self) -> None:
        updated = update_user_clusters(
            user_id=self.unbound_user.id,
            payload=UpdateUserClustersRequest(
                bindings=[ClusterBindingInput(cluster_id=str(self.cluster_b.id), role="approver")]
            ),
            db=self.db,
            current_user=self.admin_a,
        )
        self.assertEqual(len(updated.cluster_bindings), 1)
        self.assertEqual(updated.cluster_bindings[0].cluster_id, str(self.cluster_b.id))
        self.assertEqual(updated.cluster_bindings[0].role, "approver")
        self.assertEqual(
            get_user_cluster_role(self.db, self.unbound_user, self.cluster_b.id),
            "approver",
        )
        self.assertEqual(
            _get_user_allowed_clusters(self.db, self.unbound_user),
            [str(self.cluster_b.id)],
        )
        users = list_users(db=self.db, current_user=self.admin_a)
        unbound_row = next(u for u in users if u.id == self.unbound_user.id)
        self.assertEqual(len(unbound_row.cluster_bindings), 1)


if __name__ == "__main__":
    unittest.main()
