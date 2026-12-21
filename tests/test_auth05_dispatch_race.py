"""Deterministic barrier-synchronized tests for AUTH-05 dispatch/revocation race.

Runs the real ``AgentConnectionManager`` implementation directly with zero
timing-based sleeps. When ``sqlalchemy`` / ``prometheus_client`` are absent in
a test sandbox, minimal import shims are injected only for those unused modules
(``db=None``) so the actual asyncio lock & state-machine logic executes live.
"""

from __future__ import annotations

import asyncio
import sys
import types
import unittest
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock


def _ensure_optional_import_shims() -> None:
    if "sqlalchemy" not in sys.modules:
        try:
            import sqlalchemy  # noqa: F401
        except ImportError:
            sa = types.ModuleType("sqlalchemy")
            sa.select = lambda *a, **k: None  # type: ignore[attr-defined]
            sa_orm = types.ModuleType("sqlalchemy.orm")
            sa_orm.Session = object  # type: ignore[attr-defined]
            sys.modules["sqlalchemy"] = sa
            sys.modules["sqlalchemy.orm"] = sa_orm

    if "app.database" not in sys.modules:
        try:
            import app.database  # noqa: F401
        except ImportError:
            db_mod = types.ModuleType("app.database")
            db_mod.Cluster = object  # type: ignore[attr-defined]
            db_mod.ClusterConnection = object  # type: ignore[attr-defined]
            db_mod.utc_now = lambda: datetime.now(timezone.utc)  # type: ignore[attr-defined]
            sys.modules["app.database"] = db_mod

    if "app.monitoring.cluster_metrics" not in sys.modules:
        try:
            import app.monitoring.cluster_metrics  # noqa: F401
        except ImportError:
            class _NoopMetric:
                def labels(self, **kwargs):
                    return self

                def set(self, value) -> None:
                    pass

                def inc(self, amount: int = 1) -> None:
                    pass

            cm = types.ModuleType("app.monitoring.cluster_metrics")
            cm.AGENT_CONNECTIONS_ACTIVE = _NoopMetric()  # type: ignore[attr-defined]
            cm.AGENT_DISCONNECTIONS = _NoopMetric()  # type: ignore[attr-defined]
            cm.AGENT_HEARTBEAT_AGE_SECONDS = _NoopMetric()  # type: ignore[attr-defined]
            cm.AGENT_PROTOCOL_ERRORS = _NoopMetric()  # type: ignore[attr-defined]
            sys.modules["app.monitoring.cluster_metrics"] = cm

    if "app.services.agent_auth" not in sys.modules:
        try:
            import app.services.agent_auth  # noqa: F401
        except ImportError:
            from dataclasses import dataclass

            aa = types.ModuleType("app.services.agent_auth")

            @dataclass(frozen=True)
            class AuthenticatedAgentIdentity:
                cluster_id: uuid.UUID
                agent_id: uuid.UUID
                credential_id: uuid.UUID
                certificate_serial: str
                certificate_fingerprint: str
                expires_at: datetime

            aa.AuthenticatedAgentIdentity = AuthenticatedAgentIdentity  # type: ignore[attr-defined]
            sys.modules["app.services.agent_auth"] = aa


_ensure_optional_import_shims()

from app.services.agent_auth import AuthenticatedAgentIdentity  # noqa: E402
from app.services.agent_connection_manager import (  # noqa: E402
    AgentConnectionManager,
    AgentDisconnectedError,
)


class TestAuth05DeterministicDispatchRevocationRace(unittest.TestCase):
    def _make_identity(self, cid: uuid.UUID | None = None) -> AuthenticatedAgentIdentity:
        return AuthenticatedAgentIdentity(
            cluster_id=cid or uuid.uuid4(),
            agent_id=uuid.uuid4(),
            credential_id=uuid.uuid4(),
            certificate_serial="1a",
            certificate_fingerprint="0" * 64,
            expires_at=datetime.now(timezone.utc),
        )

    def test_revocation_before_send_start_prevents_send_json_invocation(self) -> None:
        async def _run() -> None:
            mgr = AgentConnectionManager()
            revoked_ident = self._make_identity()
            other_ident = self._make_identity()

            paused_after_auth = asyncio.Event()
            resume_dispatch = asyncio.Event()
            revoked_send = AsyncMock()
            revoked_close = AsyncMock()
            other_send = AsyncMock()
            other_close = AsyncMock()

            await mgr.register_connection(
                db=None,
                identity=revoked_ident,
                agent_version="1.0.0",
                send_json=revoked_send,
                close_fn=revoked_close,
            )
            await mgr.register_connection(
                db=None,
                identity=other_ident,
                agent_version="1.0.0",
                send_json=other_send,
                close_fn=other_close,
            )

            async def _hook() -> None:
                paused_after_auth.set()
                await resume_dispatch.wait()

            dispatch_task = asyncio.create_task(
                mgr.dispatch_operation(
                    cluster_id=revoked_ident.cluster_id,
                    operation="list_pods",
                    _pre_send_hook=_hook,
                )
            )

            # 1. Wait until dispatch has passed its initial auth check and paused.
            await paused_after_auth.wait()

            # 2. Complete revocation and establish the revocation boundary.
            await mgr.disconnect(
                db=None,
                cluster_id=revoked_ident.cluster_id,
                reason="revoked",
            )

            # 3. Resume dispatch.
            resume_dispatch.set()

            # 4. Assert dispatch fails AND send_json() was NEVER invoked.
            with self.assertRaises(AgentDisconnectedError):
                await dispatch_task
            revoked_send.assert_not_awaited()

            # 5. Session removed & pending requests cleared.
            self.assertIsNone(mgr.get_session(revoked_ident.cluster_id))
            self.assertFalse(mgr.is_connected(revoked_ident.cluster_id))
            revoked_close.assert_awaited_once_with(1000, "revoked")

            # 6. Unrelated session remains completely unaffected.
            self.assertTrue(mgr.is_connected(other_ident.cluster_id))
            other_close.assert_not_awaited()

        asyncio.run(_run())

    def test_send_already_started_before_revocation_completes_no_new_send_allowed(self) -> None:
        async def _run() -> None:
            mgr = AgentConnectionManager()
            ident = self._make_identity()

            send_entered = asyncio.Event()
            release_send = asyncio.Event()
            send_calls: list[dict] = []
            close_fn = AsyncMock()

            async def _in_flight_send(payload: dict) -> None:
                send_calls.append(payload)
                send_entered.set()
                await release_send.wait()

            await mgr.register_connection(
                db=None,
                identity=ident,
                agent_version="1.0.0",
                send_json=_in_flight_send,
                close_fn=close_fn,
            )

            first_dispatch = asyncio.create_task(
                mgr.dispatch_operation(cluster_id=ident.cluster_id, operation="list_pods")
            )

            # Wait deterministically until first send has crossed the send-start boundary.
            await send_entered.wait()

            # Revoke while first send is in flight; MUST NOT deadlock.
            await asyncio.wait_for(
                mgr.disconnect(db=None, cluster_id=ident.cluster_id, reason="revoked"),
                timeout=2.0,
            )
            release_send.set()

            # First send had already started (exactly 1 call), but caller gets AgentDisconnectedError.
            with self.assertRaises(AgentDisconnectedError):
                await first_dispatch
            self.assertEqual(len(send_calls), 1)

            # Subsequent send MUST be rejected without invoking send_json again.
            with self.assertRaises(AgentDisconnectedError):
                await mgr.dispatch_operation(cluster_id=ident.cluster_id, operation="list_pods")
            self.assertEqual(len(send_calls), 1)

        asyncio.run(_run())

    def test_session_replacement_revokes_old_session_and_cannot_remove_new(self) -> None:
        async def _run() -> None:
            mgr = AgentConnectionManager()
            cid = uuid.uuid4()
            old_close = AsyncMock()
            new_close = AsyncMock()

            old_sess = await mgr.register_connection(
                db=None,
                identity=self._make_identity(cid),
                agent_version="1.0.0",
                send_json=AsyncMock(),
                close_fn=old_close,
            )
            new_sess = await mgr.register_connection(
                db=None,
                identity=self._make_identity(cid),
                agent_version="2.0.0",
                send_json=AsyncMock(),
                close_fn=new_close,
            )

            self.assertTrue(old_sess.revoked)
            self.assertFalse(new_sess.revoked)
            self.assertIs(mgr.get_session(cid), new_sess)
            old_close.assert_awaited_once()
            new_close.assert_not_awaited()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
