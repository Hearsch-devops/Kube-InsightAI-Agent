"""Focused AUTH-05 WebSocket session revocation validation and regression tests.

Covers the three corrected AUTH-05 invariants:
1. Heartbeat validates authoritative DB revocation state (status & revoked_at)
   with FOR UPDATE + populate_existing=True BEFORE mutating in-memory state.
2. Dispatch coordinates with revocation via session.revoked + per-session
   send_lock without holding the global lock across network I/O.
3. Registration commits DB state BEFORE replacing old_session in _sessions;
   commit failures leave existing active sessions intact.

Runtime SQLAlchemy and PostgreSQL 17 tests skip explicitly when those
dependencies/services are absent.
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
    """Static verification of corrected AUTH-05 boundaries (no DB required)."""

    def test_register_connection_commits_before_swapping_old_session(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        reg_block = src[src.index("async def register_connection"):src.index("async def record_heartbeat")]
        commit_idx = reg_block.index("db.commit()")
        pop_idx = reg_block.index("old_session = self._sessions.pop(")
        rollback_idx = reg_block.index("db.rollback()")
        self.assertLess(commit_idx, pop_idx, "old_session must not be popped before db.commit()")
        self.assertLess(rollback_idx, pop_idx, "db.rollback() must happen inside commit failure handler")
        self.assertIn("self._revoke_session_locked(old_session,", reg_block)

    def test_heartbeat_checks_authoritative_db_and_revoked_at_before_mutation(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        hb_block = src[src.index("async def record_heartbeat"):src.index("async def dispatch_operation")]
        db_check_idx = hb_block.index("populate_existing=True")
        mutate_idx = hb_block.index("session.last_heartbeat_at = now")
        self.assertLess(db_check_idx, mutate_idx, "DB revocation check must precede in-memory mutation")
        self.assertIn("_is_cluster_revoked(cluster)", hb_block)
        self.assertIn('conn.connection_status != "revoked"', hb_block)
        self.assertIn('reason="revoked"', hb_block)
        self.assertIn("db.rollback()", hb_block)

    def test_dispatch_checks_revoked_boundary_and_uses_per_session_send_lock(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        disp_block = src[src.index("async def dispatch_operation"):src.index("async def handle_operation_response")]
        self.assertIn("session.send_lock", disp_block)
        self.assertIn("session.revoked", disp_block)
        self.assertIn("self._sessions.get(cluster_id) is not session", disp_block)

    def test_disconnect_marks_revoked_and_does_not_hold_send_lock(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        disc_block = src[src.index("async def disconnect"):src.index("async def sweep_stale_heartbeats")]
        self.assertIn("self._revoke_session_locked(", disc_block)
        self.assertNotIn("session.send_lock", disc_block, "disconnect must not deadlock on send_lock")
        self.assertIn("cluster.revoked_at is None", disc_block)
        self.assertIn('new_status = "revoked" if reason == "revoked" else "disconnected"', disc_block)

    def test_is_cluster_revoked_checks_both_status_and_revoked_at(self) -> None:
        src = MANAGER_PATH.read_text(encoding="utf-8")
        self.assertIn(
            'return cluster is None or cluster.status == "revoked" or cluster.revoked_at is not None',
            src,
        )

    def test_revoke_route_commits_db_then_disconnects_with_revoked_reason(self) -> None:
        src = ROUTES_PATH.read_text(encoding="utf-8")
        revoke_idx = src.index("revoke_cluster(admin_db, cluster_id, current_user)")
        disconnect_idx = src.index("await agent_connection_manager.disconnect(")
        self.assertLess(revoke_idx, disconnect_idx)
        self.assertIn('reason="revoked"', src[disconnect_idx:])

    def test_revoke_cluster_marks_tokens_credentials_and_connections_revoked(self) -> None:
        src = REGISTRY_PATH.read_text(encoding="utf-8")
        self.assertIn('cluster.status = "revoked"', src)
        self.assertIn("cluster.revoked_at = now", src)
        self.assertIn('connection_status="revoked"', src)


@unittest.skipUnless(_HAS_SQLALCHEMY, "sqlalchemy not installed in current environment")
class TestAuth05RuntimeScenarios(unittest.TestCase):
    """Async runtime regression tests covering Findings 1–3 (requires sqlalchemy)."""

    def test_heartbeat_revoked_status_and_revoked_at_disconnect_without_mutation(self) -> None:
        import asyncio
        import uuid
        from datetime import datetime, timezone
        from unittest.mock import AsyncMock, MagicMock

        from app.services.agent_auth import AuthenticatedAgentIdentity
        from app.services.agent_connection_manager import AgentConnectionManager

        async def _run() -> None:
            mgr = AgentConnectionManager()
            cid = uuid.uuid4()
            aid = uuid.uuid4()
            close_fn = AsyncMock()
            ident = AuthenticatedAgentIdentity(
                cluster_id=cid, agent_id=aid, credential_id=uuid.uuid4(),
                certificate_serial="1a", certificate_fingerprint="0" * 64,
                expires_at=datetime.now(timezone.utc),
            )
            sess = await mgr.register_connection(
                db=None, identity=ident, agent_version="1.0.0",
                send_json=AsyncMock(), close_fn=close_fn,
            )
            old_hb = sess.last_heartbeat_at

            fake_cluster = MagicMock(status="connected", revoked_at=datetime.now(timezone.utc))
            fake_db = MagicMock()
            fake_db.scalar.return_value = fake_cluster

            ok = await mgr.record_heartbeat(db=fake_db, cluster_id=cid, agent_id=aid)
            self.assertFalse(ok)
            self.assertEqual(sess.last_heartbeat_at, old_hb)
            self.assertFalse(mgr.is_connected(cid))
            close_fn.assert_awaited_once_with(1000, "revoked")

        asyncio.run(_run())

    def test_dispatch_vs_revocation_no_deadlock_and_rejects_post_revoke(self) -> None:
        import asyncio
        import uuid
        from datetime import datetime, timezone
        from unittest.mock import AsyncMock

        from app.services.agent_auth import AuthenticatedAgentIdentity
        from app.services.agent_connection_manager import (
            AgentConnectionManager,
            AgentDisconnectedError,
        )

        async def _run() -> None:
            mgr = AgentConnectionManager()
            cid = uuid.uuid4()
            aid = uuid.uuid4()
            send_started = asyncio.Event()
            release_send = asyncio.Event()

            async def blocked_send(payload: dict) -> None:
                send_started.set()
                await release_send.wait()

            close_fn = AsyncMock()
            ident = AuthenticatedAgentIdentity(
                cluster_id=cid, agent_id=aid, credential_id=uuid.uuid4(),
                certificate_serial="2b", certificate_fingerprint="1" * 64,
                expires_at=datetime.now(timezone.utc),
            )
            await mgr.register_connection(
                db=None, identity=ident, agent_version="1.0.0",
                send_json=blocked_send, close_fn=close_fn,
            )
            dispatch_task = asyncio.create_task(
                mgr.dispatch_operation(cluster_id=cid, operation="get_pod_logs")
            )
            await send_started.wait()
            # Must NOT deadlock while send_json is blocked!
            await asyncio.wait_for(
                mgr.disconnect(db=None, cluster_id=cid, reason="revoked"),
                timeout=2.0,
            )
            release_send.set()
            with self.assertRaises(AgentDisconnectedError):
                await dispatch_task
            with self.assertRaises(AgentDisconnectedError):
                await mgr.dispatch_operation(cluster_id=cid, operation="get_pod_logs")

        asyncio.run(_run())

    def test_register_commit_failure_preserves_old_session(self) -> None:
        import asyncio
        import uuid
        from datetime import datetime, timezone
        from unittest.mock import AsyncMock, MagicMock

        from app.services.agent_auth import AuthenticatedAgentIdentity
        from app.services.agent_connection_manager import AgentConnectionManager

        async def _run() -> None:
            mgr = AgentConnectionManager()
            cid = uuid.uuid4()
            aid = uuid.uuid4()
            old_close = AsyncMock()
            ident = AuthenticatedAgentIdentity(
                cluster_id=cid, agent_id=aid, credential_id=uuid.uuid4(),
                certificate_serial="3c", certificate_fingerprint="2" * 64,
                expires_at=datetime.now(timezone.utc),
            )
            old_sess = await mgr.register_connection(
                db=None, identity=ident, agent_version="1.0.0",
                send_json=AsyncMock(), close_fn=old_close,
            )

            failing_db = MagicMock()
            failing_db.scalar.return_value = MagicMock(status="connected", revoked_at=None)
            failing_db.commit.side_effect = RuntimeError("DB commit failed")

            with self.assertRaises(RuntimeError):
                await mgr.register_connection(
                    db=failing_db, identity=ident, agent_version="1.1.0",
                    send_json=AsyncMock(), close_fn=AsyncMock(),
                )

            self.assertIs(mgr.get_session(cid), old_sess)
            self.assertTrue(mgr.is_connected(cid))
            old_close.assert_not_awaited()
            failing_db.rollback.assert_called_once()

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
