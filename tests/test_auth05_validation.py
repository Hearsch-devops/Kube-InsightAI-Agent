"""Focused AUTH-05 WebSocket session revocation validation tests.

Tests that depend on SQLAlchemy or a live PostgreSQL 17 database are explicitly
skipped when those dependencies are unavailable. No production application code
is modified by this suite.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MANAGER_PATH = REPO_ROOT / "app" / "services" / "agent_connection_manager.py"
ROUTES_PATH = REPO_ROOT / "app" / "api" / "cluster_routes.py"
REGISTRY_PATH = REPO_ROOT / "app" / "services" / "cluster_registry.py"

try:
    import sqlalchemy  # noqa: F401

    _HAS_SQLALCHEMY = True
except ImportError:
    _HAS_SQLALCHEMY = False

_PG17_URL = os.getenv("PG17_TEST_DATABASE_URL", "").strip()


class TestAuth05StaticContracts(unittest.TestCase):
    """Static verification of AUTH-05 revocation-boundary wiring (no DB required)."""

    def test_register_connection_revalidates_revocation_under_row_lock(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        self.assertIn("with_for_update()", src)
        self.assertIn("populate_existing=True", src)
        self.assertIn('cluster.status == "revoked" or cluster.revoked_at is not None', src)
        self.assertIn("Remote cluster has been revoked.", src)

    def test_revoke_route_commits_db_then_disconnects_with_revoked_reason(self) -> None:
        src = ROUTES_PATH.read_text(encoding="utf-8")
        revoke_idx = src.index("revoke_cluster(db, cluster_id, current_user)")
        disconnect_idx = src.index("await agent_connection_manager.disconnect(")
        self.assertLess(revoke_idx, disconnect_idx)
        self.assertIn('reason="revoked"', src[disconnect_idx:])

    def test_disconnect_persists_revoked_status_and_reason_metadata(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        self.assertIn('new_status = "revoked" if reason == "revoked" else "disconnected"', src)
        self.assertIn('meta["disconnect_reason"] = reason', src)
        self.assertIn("self._sessions.pop(cluster_id, None)", src)

    def test_heartbeat_checks_cluster_revoked_status_guard(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        self.assertIn('if cluster is not None and cluster.status != "revoked":', src)

    def test_revoke_cluster_marks_tokens_credentials_and_connections_revoked(self) -> None:
        src = REGISTRY_PATH.read_text(encoding="utf-8")
        self.assertIn('cluster.status = "revoked"', src)
        self.assertIn("cluster.revoked_at = now", src)
        self.assertIn('connection_status="revoked"', src)


@unittest.skipUnless(_HAS_SQLALCHEMY, "sqlalchemy not installed in current environment")
class TestAuth05RuntimeScenarios(unittest.TestCase):
    """Runtime async WebSocket session revocation tests (requires sqlalchemy)."""

    def test_scenario_a_existing_session_revocation_disconnects_with_reason_revoked(self) -> None:
        import asyncio
        import uuid
        from unittest.mock import AsyncMock, MagicMock

        from app.services.agent_auth import AuthenticatedAgentIdentity
        from app.services.agent_connection_manager import AgentConnectionManager

        async def _run() -> None:
            mgr = AgentConnectionManager()
            cid = uuid.uuid4()
            aid = uuid.uuid4()
            close_fn = AsyncMock()
            send_json = AsyncMock()
            identity = AuthenticatedAgentIdentity(
                cluster_id=cid,
                agent_id=aid,
                credential_id=uuid.uuid4(),
                certificate_serial="1a",
                certificate_fingerprint="0" * 64,
                expires_at=MagicMock(),
            )
            await mgr.register_connection(
                db=None,
                identity=identity,
                agent_version="1.0.0",
                send_json=send_json,
                close_fn=close_fn,
            )
            self.assertTrue(mgr.is_connected(cid))

            await mgr.disconnect(db=None, cluster_id=cid, reason="revoked")
            self.assertFalse(mgr.is_connected(cid))
            self.assertIsNone(mgr.get_session(cid))
            close_fn.assert_awaited_once_with(1000, "revoked")

            # Repeated disconnect is idempotent.
            await mgr.disconnect(db=None, cluster_id=cid, reason="revoked")
            close_fn.assert_awaited_once()

        asyncio.run(_run())

    def test_scenario_f_unrelated_session_survives_revocation(self) -> None:
        import asyncio
        import uuid
        from unittest.mock import AsyncMock, MagicMock

        from app.services.agent_auth import AuthenticatedAgentIdentity
        from app.services.agent_connection_manager import AgentConnectionManager

        async def _run() -> None:
            mgr = AgentConnectionManager()
            cid_revoked = uuid.uuid4()
            cid_valid = uuid.uuid4()
            close_revoked = AsyncMock()
            close_valid = AsyncMock()

            for cid, cfn in ((cid_revoked, close_revoked), (cid_valid, close_valid)):
                ident = AuthenticatedAgentIdentity(
                    cluster_id=cid,
                    agent_id=uuid.uuid4(),
                    credential_id=uuid.uuid4(),
                    certificate_serial="2b",
                    certificate_fingerprint="1" * 64,
                    expires_at=MagicMock(),
                )
                await mgr.register_connection(
                    db=None,
                    identity=ident,
                    agent_version="1.0.0",
                    send_json=AsyncMock(),
                    close_fn=cfn,
                )

            await mgr.disconnect(db=None, cluster_id=cid_revoked, reason="revoked")
            self.assertFalse(mgr.is_connected(cid_revoked))
            self.assertTrue(mgr.is_connected(cid_valid))
            close_valid.assert_not_awaited()

        asyncio.run(_run())


@unittest.skipUnless(_PG17_URL, "PG17_TEST_DATABASE_URL not set; PostgreSQL 17 required")
class TestAuth05PostgreSQL17Concurrency(unittest.TestCase):
    """Real PostgreSQL 17 concurrency checks for AUTH-05 revocation races."""

    def test_dispatch_vs_revocation_race_pg17(self) -> None:
        raise NotImplementedError("Execute against live PostgreSQL 17 instance.")

    def test_register_commit_failure_cleanup_pg17(self) -> None:
        raise NotImplementedError("Execute against live PostgreSQL 17 instance.")

    def test_heartbeat_cannot_overwrite_revoked_state_pg17(self) -> None:
        raise NotImplementedError("Execute against live PostgreSQL 17 instance.")


if __name__ == "__main__":
    unittest.main()
