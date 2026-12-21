"""Process-local async connection manager for authenticated remote Kubernetes agents.

NOTE: Active WebSocket sessions are stored in process memory, so this initial
architecture supports a single central backend replica. Connection lifecycle
history is persisted in PostgreSQL (`cluster_connections` and `clusters`).
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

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
class ActiveAgentSession:
    cluster_id: uuid.UUID
    agent_id: uuid.UUID
    connection_record_id: uuid.UUID | None
    send_json: Callable[[dict[str, Any]], Any]
    close_fn: Callable[[int, str], Any]
    agent_version: str = "1.0.0"
    lifecycle_state: str = "authenticated"
    connected_at: datetime = field(default_factory=utc_now)
    last_heartbeat_at: datetime = field(default_factory=utc_now)
    pending_requests: dict[str, asyncio.Future[OperationResponseMessage]] = field(
        default_factory=dict
    )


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
        return session is not None and session.lifecycle_state in {"connected", "degraded"}

    async def register_connection(
        self,
        *,
        db: Session | None,
        identity: AuthenticatedAgentIdentity,
        agent_version: str,
        send_json: Callable[[dict[str, Any]], Any],
        close_fn: Callable[[int, str], Any],
    ) -> ActiveAgentSession:
        """Register an authenticated agent session, replacing any duplicate session."""
        now = utc_now()
        old_session: ActiveAgentSession | None = None

        async with self._lock:
            if (
                identity.cluster_id not in self._sessions
                and len(self._sessions) >= self.max_connections
            ):
                raise AgentConnectionError("Maximum concurrent agent connections reached.")

            # Revalidate authorization at the registration boundary.
            # Certificate authentication may have completed before revocation.
            cluster = None
            if db is not None:
                cluster = db.scalar(
                    select(Cluster)
                    .where(Cluster.id == identity.cluster_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if cluster is None:
                    raise AgentConnectionError(
                        "Remote cluster no longer exists."
                    )
                if cluster.status == "revoked" or cluster.revoked_at is not None:
                    raise AgentConnectionError(
                        "Remote cluster has been revoked."
                    )

            old_session = self._sessions.pop(identity.cluster_id, None)

            conn_id: uuid.UUID | None = None
            if db is not None:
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
                db.commit()
                conn_id = record.id

            session = ActiveAgentSession(
                cluster_id=identity.cluster_id,
                agent_id=identity.agent_id,
                connection_record_id=conn_id,
                send_json=send_json,
                close_fn=close_fn,
                agent_version=agent_version,
                lifecycle_state="connected",
                connected_at=now,
                last_heartbeat_at=now,
            )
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
        """Update heartbeat timestamp and health lifecycle state for the authenticated session."""
        now = utc_now()
        async with self._lock:
            session = self._sessions.get(cluster_id)
            if session is None or session.agent_id != agent_id:
                AGENT_PROTOCOL_ERRORS.labels(error_type="heartbeat_identity_mismatch").inc()
                return False

            session.last_heartbeat_at = now
            if agent_version:
                session.agent_version = agent_version
            new_state = "connected" if health_status == "healthy" else "degraded"
            session.lifecycle_state = new_state
            AGENT_HEARTBEAT_AGE_SECONDS.labels(cluster_id=str(cluster_id)).set(0)

            if db is not None:
                cluster = db.get(Cluster, cluster_id)
                if cluster is not None and cluster.status != "revoked":
                    cluster.status = new_state
                    cluster.last_seen_at = now
                    cluster.updated_at = now
                if session.connection_record_id is not None:
                    conn = db.get(ClusterConnection, session.connection_record_id)
                    if conn is not None:
                        conn.last_heartbeat_at = now
                        conn.connection_status = new_state
                db.commit()
        return True

    async def dispatch_operation(
        self,
        *,
        cluster_id: uuid.UUID,
        operation: str,
        parameters: dict[str, Any] | None = None,
        timeout_seconds: int | None = None,
    ) -> OperationResponseMessage:
        """Send an allowlisted operation request to the cluster's active agent."""
        req = OperationRequestMessage(
            operation=operation,
            parameters=parameters or {},
        )
        timeout = timeout_seconds or self.operation_timeout_seconds

        async with self._lock:
            session = self._sessions.get(cluster_id)
            if session is None or session.lifecycle_state not in {"connected", "degraded"}:
                raise AgentDisconnectedError(
                    f"Remote cluster '{cluster_id}' is not currently connected."
                )
            loop = asyncio.get_running_loop()
            future: asyncio.Future[OperationResponseMessage] = loop.create_future()
            session.pending_requests[req.request_id] = future

        try:
            await session.send_json(req.model_dump())
            return await asyncio.wait_for(future, timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise AgentTimeoutError(
                f"Operation '{operation}' timed out on cluster '{cluster_id}'."
            ) from exc
        finally:
            async with self._lock:
                current = self._sessions.get(cluster_id)
                if current is not None:
                    current.pending_requests.pop(req.request_id, None)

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
            if session is None or session.agent_id != agent_id:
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
        """Remove an active session, fail pending calls, and persist disconnect history."""
        now = utc_now()
        async with self._lock:
            session = self._sessions.get(cluster_id)
            if session is None:
                return
            if expected_agent_id is not None and session.agent_id != expected_agent_id:
                return
            self._sessions.pop(cluster_id, None)
            AGENT_CONNECTIONS_ACTIVE.set(len(self._sessions))

        self._fail_pending_requests(session, f"Agent disconnected ({reason}).")
        AGENT_DISCONNECTIONS.labels(reason=reason).inc()

        if db is not None:
            new_status = "revoked" if reason == "revoked" else "disconnected"
            cluster = db.get(Cluster, cluster_id)
            if cluster is not None and cluster.status != "revoked":
                cluster.status = new_status
                cluster.updated_at = now
            if session.connection_record_id is not None:
                conn = db.get(ClusterConnection, session.connection_record_id)
                if conn is not None:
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
    def _fail_pending_requests(session: ActiveAgentSession, message: str) -> None:
        for future in list(session.pending_requests.values()):
            if not future.done():
                future.set_exception(AgentDisconnectedError(message))
        session.pending_requests.clear()


# Singleton manager for single-replica backend deployments
agent_connection_manager = AgentConnectionManager()
