"""Offline unit tests for AUTH-03-A1 Option A closure (no live PostgreSQL required)."""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

# Ensure SQLite test mode is set before importing app.database.
os.environ.setdefault("KUBE_INSIGHTAI_TESTING", "1")
os.environ.setdefault("DATABASE_URL", "sqlite:///./_auth03_option_a_unit_tmp.db")

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.database import (
    Base,
    Cluster,
    ClusterConnection,
    User,
    VALID_CLUSTER_STATUSES,
    VALID_CONNECTION_STATUSES,
)
from app.db_identities import (
    CENTRAL_AGENT_ENV_VAR,
    ENROLLMENT_ADMIN_ENV_VAR,
    DatabaseIdentityError,
    DatabaseIdentityNotConfiguredError,
    central_agent_session,
    dispose_identity_engines,
    enrollment_admin_session,
)
from app.services.agent_auth import AuthenticatedAgentIdentity
from app.services.agent_connection_manager import AgentConnectionManager
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterRevokedError,
    revoke_cluster,
    update_cluster_status,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestDedicatedIdentityConfiguration(unittest.TestCase):
    def tearDown(self) -> None:
        dispose_identity_engines()

    def test_missing_central_agent_url_fails_closed_without_fallback(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(CENTRAL_AGENT_ENV_VAR, None)
            with self.assertRaises(DatabaseIdentityNotConfiguredError) as ctx:
                with central_agent_session():
                    self.fail("Should never yield a session without CENTRAL_AGENT_DATABASE_URL")
            self.assertIn(CENTRAL_AGENT_ENV_VAR, str(ctx.exception))
            self.assertNotIn("sqlite", str(ctx.exception).lower())

    def test_missing_enrollment_admin_url_fails_closed_without_fallback(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(ENROLLMENT_ADMIN_ENV_VAR, None)
            with self.assertRaises(DatabaseIdentityNotConfiguredError) as ctx:
                with enrollment_admin_session():
                    self.fail("Should never yield a session without ENROLLMENT_ADMIN_DATABASE_URL")
            self.assertIn(ENROLLMENT_ADMIN_ENV_VAR, str(ctx.exception))

    def test_invalid_driver_redacts_secret_url(self) -> None:
        secret_url = "mysql://user:SUPER_SECRET_PASSWORD_123@db.internal:3306/kube_insightai"
        with mock.patch.dict(os.environ, {CENTRAL_AGENT_ENV_VAR: secret_url}, clear=False):
            with self.assertRaises(DatabaseIdentityError) as ctx:
                with central_agent_session():
                    pass
            self.assertNotIn("SUPER_SECRET_PASSWORD_123", str(ctx.exception))
            self.assertNotIn("db.internal", str(ctx.exception))

    def test_separate_identity_pools_isolate_sessions_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agent_url = f"sqlite:///{tmp}/agent.db"
            admin_url = f"sqlite:///{tmp}/admin.db"
            with mock.patch.dict(
                os.environ,
                {
                    "KUBE_INSIGHTAI_TESTING": "1",
                    CENTRAL_AGENT_ENV_VAR: agent_url,
                    ENROLLMENT_ADMIN_ENV_VAR: admin_url,
                },
                clear=False,
            ):
                with central_agent_session() as s_agent, enrollment_admin_session() as s_admin:
                    self.assertIsNot(s_agent.get_bind(), s_admin.get_bind())
                with self.assertRaises(RuntimeError):
                    with central_agent_session() as s_agent:
                        raise RuntimeError("simulated transaction failure")
                # Session closes cleanly after rollback
                dispose_identity_engines()


class TestAgentHealthAndStatusLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = create_engine(
            f"sqlite:///{self.tmp.name}/lifecycle.db",
            connect_args={"check_same_thread": False},
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)
        self.admin_id: int = 0
        self.user_id: int = 0
        self.cluster_id = uuid.uuid4()
        self.agent_id = uuid.uuid4()
        now = datetime.now(timezone.utc)
        with self.Session() as db:
            admin = User(username="admin_opt_a", password_hash="x", role="admin", is_active=True)
            user = User(username="viewer_opt_a", password_hash="x", role="user", is_active=True)
            db.add_all([admin, user])
            db.flush()
            self.admin_id = admin.id
            self.user_id = user.id
            db.add(
                Cluster(
                    id=self.cluster_id,
                    name="remote-opt-a",
                    connection_method="agent",
                    status="connecting",
                    created_by=admin.id,
                    created_at=now,
                    updated_at=now,
                )
            )
            db.commit()

    def tearDown(self) -> None:
        self.engine.dispose()
        self.tmp.cleanup()

    def test_healthy_unhealthy_disconnect_reconnect_never_writes_degraded(self) -> None:
        mgr = AgentConnectionManager()
        identity = AuthenticatedAgentIdentity(
            cluster_id=self.cluster_id,
            agent_id=self.agent_id,
            credential_id=uuid.uuid4(),
            certificate_serial="1",
            certificate_fingerprint="a" * 64,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )

        async def _send(_payload):
            return None

        async def _close(_code, _reason):
            return None

        async def _run() -> None:
            with self.Session() as db:
                await mgr.register_connection(
                    db=db,
                    identity=identity,
                    agent_version="2.0.0",
                    send_json=_send,
                    close_fn=_close,
                )
            # Healthy heartbeat
            with self.Session() as db:
                ok = await mgr.record_heartbeat(
                    db=db,
                    cluster_id=self.cluster_id,
                    agent_id=self.agent_id,
                    health_status="healthy",
                )
                self.assertTrue(ok)
            # Unhealthy heartbeat — MUST keep cluster.status='connected' & never emit 'degraded'
            with self.Session() as db:
                ok = await mgr.record_heartbeat(
                    db=db,
                    cluster_id=self.cluster_id,
                    agent_id=self.agent_id,
                    health_status="unhealthy",
                )
                self.assertTrue(ok)
                cluster = db.get(Cluster, self.cluster_id)
                conn = db.scalar(
                    select(ClusterConnection).where(ClusterConnection.cluster_id == self.cluster_id)
                )
                self.assertEqual(cluster.status, "connected")
                self.assertIn(cluster.status, VALID_CLUSTER_STATUSES)
                self.assertEqual(conn.connection_status, "connected")
                self.assertIn(conn.connection_status, VALID_CONNECTION_STATUSES)
                self.assertEqual(conn.connection_metadata.get("health_status"), "unhealthy")
                self.assertEqual(mgr.get_session(self.cluster_id).health_status, "unhealthy")

            # Disconnect
            with self.Session() as db:
                await mgr.disconnect(db=db, cluster_id=self.cluster_id, reason="client_disconnected")
                cluster = db.get(Cluster, self.cluster_id)
                self.assertEqual(cluster.status, "disconnected")

            # Reconnect
            with self.Session() as db:
                await mgr.register_connection(
                    db=db,
                    identity=identity,
                    agent_version="2.0.1",
                    send_json=_send,
                    close_fn=_close,
                )
                cluster = db.get(Cluster, self.cluster_id)
                self.assertEqual(cluster.status, "connected")

        asyncio.run(_run())

    def test_revoke_requires_admin_and_cannot_be_reactivated(self) -> None:
        with self.Session() as db:
            non_admin = db.get(User, self.user_id)
            admin = db.get(User, self.admin_id)
            with self.assertRaises(ClusterAccessDeniedError):
                revoke_cluster(db, self.cluster_id, non_admin)
            revoked = revoke_cluster(db, self.cluster_id, admin)
            self.assertEqual(revoked.status, "revoked")
            self.assertIsNotNone(revoked.revoked_at)
            with self.assertRaises(ClusterRevokedError):
                update_cluster_status(db, self.cluster_id, "connected")

    def test_route_wiring_uses_dedicated_identities_not_app_session(self) -> None:
        ws_src = (REPO_ROOT / "app" / "api" / "agent_ws_routes.py").read_text(encoding="utf-8")
        self.assertIn("central_agent_session()", ws_src)
        cr_src = (REPO_ROOT / "app" / "api" / "cluster_routes.py").read_text(encoding="utf-8")
        self.assertIn("enrollment_admin_session()", cr_src)
        self.assertIn("central_agent_session()", cr_src)
        main_src = (REPO_ROOT / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("central_agent_session()", main_src)
        self.assertIn("dispose_identity_engines()", main_src)
        trig_src = (REPO_ROOT / "database" / "security" / "02_cluster_status_trigger.sql").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("kube_insightai_app", trig_src)


if __name__ == "__main__":
    unittest.main()
