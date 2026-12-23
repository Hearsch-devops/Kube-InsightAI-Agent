"""Process-local async connection manager for authenticated remote Kubernetes agents.

NOTE: Active WebSocket sessions are stored in process memory, so this initial
architecture supports a single central backend replica. Connection lifecycle
history is persisted in PostgreSQL (`cluster_connections` and `clusters`).

AUTH-05 revocation-boundary & send-lifecycle guarantees:
- Linearization point: The authoritative in-process revocation boundary is the
  ``self._lock`` critical section inside ``disconnect()`` (and session replacement
  in ``register_connection()``) that sets ``session.revoked = True``, removes the
  session from ``self._sessions``, cancels every ``_SendAttempt`` still in state
  ``"starting"``, and fails all ``pending_requests`` futures.
- Send-start boundary: Inside ``dispatch_operation()``, each attempt starts as
  ``_SendAttempt(state="starting")`` and is executed via a guarded coroutine
  ``_guarded_send()`` that performs a ZERO-``await`` check of ``attempt.cancelled``
  and ``session.revoked`` immediately before transitioning ``attempt.state`` to
  ``"sending"`` and invoking ``session.send_json()``.
  - If revocation executes BEFORE that zero-``await`` transition (even if dispatch
    yielded after its initial authorization check), ``attempt.cancelled`` is True
    and ``session.send_json()`` is GUARANTEED never to be invoked.
  - If revocation executes AFTER ``attempt.state == "sending"`` has already begun,
    the already-started send cannot be recalled over the network, its pending
    response future is immediately failed with ``AgentDisconnectedError``, and
    no new send can begin.
- Deadlock freedom: ``self._lock`` is NEVER held across ``session.send_json()``
  or ``session.close_fn()``. ``disconnect()`` never waits indefinitely on a
  stalled socket send.
- Registration atomicity: ``register_connection()`` commits DB state BEFORE
  replacing ``old_session`` in ``self._sessions``. A commit failure rolls back
  and leaves any previously active session intact.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Cluster, ClusterConnection, utc_now
from app.monitoring.cluster_metrics import (
    AGENT_CONNECTIONS_ACTIVE,
    AGENT_DISCONNECTIONS,
    AGENT_HEARTBEAT_AGE_SECONDS,
    AGENT_PROTOCOL_ERRORS,
)
from app.services.agent_auth import AuthenticatedAgentIdentity
from app.services.agent_protocol import (
    OperationRequestMessage,
    OperationResponseMessage,
)

logger = logging.getLogger(__name__)


class AgentConnectionError(RuntimeError):
    """Base error for remote agent connection management."""


class AgentDisconnectedError(AgentConnectionError):
    """Raised when the requested remote cluster has no active authenticated agent."""


class AgentTimeoutError(AgentConnectionError):
    """Raised when an operation dispatched to a remote agent times out."""


@dataclass
class _SendAttempt:
    """Tracks the lifecycle of a single dispatch send relative to revocation."""

    request_id: str
    state: str = "starting"  # "starting" | "sending" | "done" | "cancelled"
    cancelled: bool = False
    task: asyncio.Task[None] | None = None


@dataclass
class ActiveAgentSession:
    cluster_id: uuid.UUID
    agent_id: uuid.UUID
    connection_record_id: uuid.UUID | None
    send_json: Callable[[dict[str, Any]], Any]
    close_fn: Callable[[int, str], Any]
    agent_version: str = "1.0.0"
    lifecycle_state: str = "authenticated"
    health_status: str = "healthy"
    revoked: bool = False
    connected_at: datetime = field(default_factory=utc_now)
    last_heartbeat_at: datetime = field(default_factory=utc_now)
    pending_requests: dict[str, asyncio.Future[OperationResponseMessage]] = field(
        default_factory=dict
    )
    active_sends: dict[str, _SendAttempt] = field(default_factory=dict)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


def _is_cluster_revoked(cluster: Cluster | None) -> bool:
    return cluster is None or cluster.status == "revoked" or cluster.revoked_at is not None


class AgentConnectionManager:
    """Tracks authenticated agent WebSockets, heartbeats, and correlated RPC requests."""

    def __init__(
        self,
        *,
        max_connections: int | None = None,
        heartbeat_timeout_seconds: int | None = None,
        operation_timeout_seconds: int | None = None,
    ) -> None:
        self.max_connections = max_connections or int(
            os.getenv("AGENT_MAX_CONCURRENT_CONNECTIONS", "100")
        )
        self.heartbeat_timeout_seconds = heartbeat_timeout_seconds or int(
            os.getenv("AGENT_HEARTBEAT_TIMEOUT_SECONDS", "90")
        )
        self.operation_timeout_seconds = operation_timeout_seconds or int(
            os.getenv("AGENT_OPERATION_TIMEOUT_SECONDS", "20")
        )
        self._sessions: dict[uuid.UUID, ActiveAgentSession] = {}
        self._lock = asyncio.Lock()

    @property
    def active_count(self) -> int:
        return len(self._sessions)

    def get_session(self, cluster_id: uuid.UUID) -> ActiveAgentSession | None:
        return self._sessions.get(cluster_id)

    def is_connected(self, cluster_id: uuid.UUID) -> bool:
        session = self._sessions.get(cluster_id)
        return (
            session is not None
            and not session.revoked
            and session.lifecycle_state in {"connected", "degraded"}
        )

    async def register_connection(
        self,
        *,
        db: Session | None,
        identity: AuthenticatedAgentIdentity,
        agent_version: str,
        send_json: Callable[[dict[str, Any]], Any],
        close_fn: Callable[[int, str], Any],
    ) -> ActiveAgentSession:
        """Register an authenticated agent session, replacing any duplicate session atomically.

        The previous active session remains intact until the DB transaction commits.
        """
        now = utc_now()
        old_session: ActiveAgentSession | None = None

        async with self._lock:
            if (
                identity.cluster_id not in self._sessions
                and len(self._sessions) >= self.max_connections
            ):
                raise AgentConnectionError("Maximum concurrent agent connections reached.")

            conn_id: uuid.UUID | None = None
            if db is not None:
                cluster = db.scalar(
                    select(Cluster)
                    .where(Cluster.id == identity.cluster_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if cluster is None:
                    raise AgentConnectionError("Remote cluster no longer exists.")
                if cluster.status == "revoked" or cluster.revoked_at is not None:
                    raise AgentConnectionError("Remote cluster has been revoked.")

                record = ClusterConnection(
                    id=uuid.uuid4(),
                    cluster_id=identity.cluster_id,
                    agent_id=identity.agent_id,
                    connection_status="connected",
                    connected_at=now,
                    last_heartbeat_at=now,
                    agent_version=agent_version,
                    connection_metadata={"event": "ws_connected"},
                )
                cluster.status = "connected"
                cluster.last_seen_at = now
                cluster.updated_at = now
                db.add(record)
                try:
                    db.commit()
                except Exception:
                    try:
                        db.rollback()
                    except Exception:
                        pass
                    # Existing session in self._sessions is deliberately untouched.
                    raise
                conn_id = record.id

            session = ActiveAgentSession(
                cluster_id=identity.cluster_id,
                agent_id=identity.agent_id,
                connection_record_id=conn_id,
                send_json=send_json,
                close_fn=close_fn,
                agent_version=agent_version,
                lifecycle_state="connected",
                revoked=False,
                connected_at=now,
                last_heartbeat_at=now,
            )
            # Atomic swap ONLY after DB commit has succeeded.
            old_session = self._sessions.pop(identity.cluster_id, None)
            if old_session is not None:
                self._revoke_session_locked(old_session, "disconnected")
            self._sessions[identity.cluster_id] = session
            AGENT_CONNECTIONS_ACTIVE.set(len(self._sessions))

        if old_session is not None:
            self._fail_pending_requests(old_session, "Connection replaced by newer session.")
            try:
                await old_session.close_fn(1001, "Replaced by newer agent session")
            except Exception:
                pass
            AGENT_DISCONNECTIONS.labels(reason="replaced").inc()

        return session

    async def record_heartbeat(
        self,
        *,
        db: Session | None,
        cluster_id: uuid.UUID,
        agent_id: uuid.UUID,
        health_status: str = "healthy",
        agent_version: str | None = None,
    ) -> bool:
        """Update heartbeat timestamp and health lifecycle state after authoritative DB check."""
        now = utc_now()
        normalized_health = "healthy" if health_status == "healthy" else "unhealthy"
        # Connection lifecycle remains "connected" while the agent WebSocket is active.
        # Agent health is tracked separately in session.health_status and connection_metadata
        # so clusters.status and cluster_connections.connection_status never emit invalid "degraded".
        new_state = "connected"
        revoked_detected = False

        async with self._lock:
            session = self._sessions.get(cluster_id)
            if session is None or session.revoked or session.agent_id != agent_id:
                AGENT_PROTOCOL_ERRORS.labels(error_type="heartbeat_identity_mismatch").inc()
                return False

            if db is not None:
                try:
                    cluster = db.scalar(
                        select(Cluster)
                        .where(Cluster.id == cluster_id)
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                    if _is_cluster_revoked(cluster):
                        revoked_detected = True
                    else:
                        cluster.status = new_state  # type: ignore[union-attr]
                        cluster.last_seen_at = now  # type: ignore[union-attr]
                        cluster.updated_at = now  # type: ignore[union-attr]
                        if session.connection_record_id is not None:
                            conn = db.scalar(
                                select(ClusterConnection)
                                .where(ClusterConnection.id == session.connection_record_id)
                                .with_for_update()
                                .execution_options(populate_existing=True)
                            )
                            if conn is not None and conn.connection_status != "revoked":
                                conn.last_heartbeat_at = now
                                conn.connection_status = new_state
                                meta = dict(conn.connection_metadata or {})
                                meta["health_status"] = normalized_health
                                conn.connection_metadata = meta
                        db.commit()
                except Exception:
                    try:
                        db.rollback()
                    except Exception:
                        pass
                    raise

            if not revoked_detected:
                session.last_heartbeat_at = now
                if agent_version:
                    session.agent_version = agent_version
                session.lifecycle_state = new_state
                session.health_status = normalized_health
                AGENT_HEARTBEAT_AGE_SECONDS.labels(cluster_id=str(cluster_id)).set(0)

        if revoked_detected:
            await self.disconnect(
                db=db,
                cluster_id=cluster_id,
                reason="revoked",
                expected_agent_id=agent_id,
            )
            return False

        return True

    async def dispatch_operation(
        self,
        *,
        cluster_id: uuid.UUID,
        operation: str,
        parameters: dict[str, Any] | None = None,
        timeout_seconds: int | None = None,
        _pre_send_hook: Callable[[], Awaitable[None]] | None = None,
    ) -> OperationResponseMessage:
        """Send an allowlisted operation request to the cluster's active agent.

        Uses ``_SendAttempt`` + a zero-``await`` guarded send transition so no new
        ``session.send_json()`` invocation can EVER start after the revocation
        boundary executes under ``self._lock``.
        """
        req = OperationRequestMessage(
            operation=operation,
            parameters=parameters or {},
        )
        timeout = timeout_seconds or self.operation_timeout_seconds

        async with self._lock:
            session = self._sessions.get(cluster_id)
            if (
                session is None
                or session.revoked
                or session.lifecycle_state not in {"connected", "degraded"}
            ):
                raise AgentDisconnectedError(
                    f"Remote cluster '{cluster_id}' is not currently connected."
                )
            loop = asyncio.get_running_loop()
            future: asyncio.Future[OperationResponseMessage] = loop.create_future()
            session.pending_requests[req.request_id] = future
            attempt = _SendAttempt(request_id=req.request_id, state="starting")
            session.active_sends[req.request_id] = attempt

        try:
            # Optional deterministic test hook (placed AFTER initial auth check
            # and BEFORE the guarded send-start boundary).
            if _pre_send_hook is not None:
                await _pre_send_hook()

            async with session.send_lock:
                # Re-enter self._lock to atomically decide whether send may begin.
                # ZERO awaits exist between checking session.revoked and scheduling
                # _guarded_send() whose first statement checks attempt.cancelled /
                # session.revoked synchronously and transitions state to "sending".
                async with self._lock:
                    if (
                        attempt.cancelled
                        or session.revoked
                        or self._sessions.get(cluster_id) is not session
                    ):
                        attempt.state = "cancelled"
                        attempt.cancelled = True
                        raise AgentDisconnectedError(
                            f"Remote cluster '{cluster_id}' session was revoked or disconnected."
                        )

                    payload = req.model_dump()

                    async def _guarded_send() -> None:
                        # Zero awaits prior to this guard: if disconnect() ran
                        # before this task's first step, attempt.cancelled or
                        # session.revoked is guaranteed True and send_json()
                        # will NOT be invoked.
                        if attempt.cancelled or session.revoked:
                            attempt.state = "cancelled"
                            raise AgentDisconnectedError(
                                f"Remote cluster '{cluster_id}' session was revoked before send."
                            )
                        attempt.state = "sending"
                        try:
                            await session.send_json(payload)
                        finally:
                            attempt.state = "done"

                    send_task = asyncio.create_task(_guarded_send())
                    attempt.task = send_task

                # Network I/O runs OUTSIDE self._lock so revocation never deadlocks.
                await send_task

            if session.revoked:
                raise AgentDisconnectedError(
                    f"Remote cluster '{cluster_id}' session was revoked during dispatch."
                )
            return await asyncio.wait_for(future, timeout=timeout)
        except asyncio.CancelledError as exc:
            if session.revoked or attempt.cancelled:
                raise AgentDisconnectedError(
                    f"Remote cluster '{cluster_id}' session was revoked before send."
                ) from exc
            raise
        except asyncio.TimeoutError as exc:
            raise AgentTimeoutError(
                f"Operation '{operation}' timed out on cluster '{cluster_id}'."
            ) from exc
        finally:
            async with self._lock:
                session.pending_requests.pop(req.request_id, None)
                session.active_sends.pop(req.request_id, None)
                if future.done() and not future.cancelled():
                    future.exception()

    async def handle_operation_response(
        self,
        *,
        cluster_id: uuid.UUID,
        agent_id: uuid.UUID,
        response: OperationResponseMessage,
    ) -> bool:
        """Correlate an incoming response strictly to the owning agent's pending request."""
        async with self._lock:
            session = self._sessions.get(cluster_id)
            if session is None or session.revoked or session.agent_id != agent_id:
                AGENT_PROTOCOL_ERRORS.labels(error_type="response_identity_mismatch").inc()
                return False

            future = session.pending_requests.get(response.request_id)
            if future is None or future.done():
                AGENT_PROTOCOL_ERRORS.labels(error_type="unknown_or_duplicate_response").inc()
                return False

            future.set_result(response)
            return True

    async def disconnect(
        self,
        *,
        db: Session | None,
        cluster_id: uuid.UUID,
        reason: str = "disconnected",
        expected_agent_id: uuid.UUID | None = None,
    ) -> None:
        """Remove an active session, establish revocation boundary, fail pending calls, and persist."""
        now = utc_now()
        async with self._lock:
            session = self._sessions.get(cluster_id)
            if session is None:
                return
            if expected_agent_id is not None and session.agent_id != expected_agent_id:
                return
            self._revoke_session_locked(
                session,
                "revoked" if reason == "revoked" else "disconnected",
            )
            self._sessions.pop(cluster_id, None)
            AGENT_CONNECTIONS_ACTIVE.set(len(self._sessions))

        self._fail_pending_requests(session, f"Agent disconnected ({reason}).")
        AGENT_DISCONNECTIONS.labels(reason=reason).inc()

        if db is not None:
            new_status = "revoked" if reason == "revoked" else "disconnected"
            cluster = db.scalar(
                select(Cluster)
                .where(Cluster.id == cluster_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if cluster is not None and cluster.status != "revoked" and cluster.revoked_at is None:
                cluster.status = new_status
                cluster.updated_at = now
            if session.connection_record_id is not None:
                conn = db.scalar(
                    select(ClusterConnection)
                    .where(ClusterConnection.id == session.connection_record_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if conn is not None:
                    if conn.connection_status != "revoked":
                        conn.connection_status = new_status
                    conn.disconnected_at = now
                    meta = dict(conn.connection_metadata or {})
                    meta["disconnect_reason"] = reason
                    conn.connection_metadata = meta
            db.commit()

        try:
            await session.close_fn(1000, reason)
        except Exception:
            pass

    async def sweep_stale_heartbeats(self, db: Session | None = None) -> list[uuid.UUID]:
        """Disconnect agents whose last heartbeat exceeds the configured timeout."""
        now = utc_now()
        stale: list[uuid.UUID] = []
        async with self._lock:
            for cid, session in list(self._sessions.items()):
                last_hb = session.last_heartbeat_at
                if last_hb.tzinfo is None:
                    last_hb = last_hb.replace(tzinfo=timezone.utc)
                age = (now - last_hb).total_seconds()
                AGENT_HEARTBEAT_AGE_SECONDS.labels(cluster_id=str(cid)).set(max(0.0, age))
                if age > self.heartbeat_timeout_seconds:
                    stale.append(cid)

        for cid in stale:
            await self.disconnect(db=db, cluster_id=cid, reason="stale_heartbeat")
        return stale

    async def shutdown(self, db: Session | None = None) -> None:
        """Gracefully close all active agent connections during server shutdown."""
        async with self._lock:
            cluster_ids = list(self._sessions.keys())
        for cid in cluster_ids:
            await self.disconnect(db=db, cluster_id=cid, reason="server_shutdown")

    @staticmethod
    def _revoke_session_locked(session: ActiveAgentSession, lifecycle_state: str) -> None:
        """Execute synchronously under self._lock to establish the revocation boundary."""
        session.revoked = True
        session.lifecycle_state = lifecycle_state
        for attempt in list(session.active_sends.values()):
            if attempt.state == "starting":
                attempt.cancelled = True
                attempt.state = "cancelled"
                if attempt.task is not None and not attempt.task.done():
                    attempt.task.cancel()

    @staticmethod
    def _fail_pending_requests(session: ActiveAgentSession, message: str) -> None:
        for future in list(session.pending_requests.values()):
            if not future.done():
                future.set_exception(AgentDisconnectedError(message))
        session.pending_requests.clear()


# Singleton manager for single-replica backend deployments
agent_connection_manager = AgentConnectionManager()
