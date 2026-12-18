"""Cluster-aware MCP router preserving Local Cluster MCP and isolating remote agents."""

from __future__ import annotations

import time
import uuid
from typing import Any, Awaitable, Callable

from sqlalchemy.orm import Session

from app.database import Cluster, User
from app.monitoring.cluster_metrics import CLUSTER_MCP_DURATION, CLUSTER_MCP_REQUESTS
from app.services.agent_connection_manager import (
    AgentConnectionError,
    AgentConnectionManager,
    agent_connection_manager,
)
from app.services.agent_protocol import ALLOWED_OPERATIONS
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    get_cluster,
)


class ClusterRoutingError(RuntimeError):
    """Raised when an operation cannot be routed to the requested cluster."""


LocalToolCaller = Callable[[str, dict[str, Any]], Awaitable[Any]]


def resolve_authorized_cluster(
    db: Session,
    cluster_id: str | uuid.UUID | None,
    current_user: User,
) -> Cluster:
    """Resolve and authorize the requested cluster for an active user."""
    if current_user is None:
        raise ClusterRoutingError("Authentication is required for cluster routing.")

    ref = "local" if cluster_id is None else cluster_id
    return get_cluster(db, ref, current_user)


async def route_mcp_operation(
    db: Session,
    *,
    cluster_id: str | uuid.UUID | None,
    operation: str,
    parameters: dict[str, Any] | None = None,
    current_user: User | None = None,
    local_caller: LocalToolCaller | None = None,
    conn_manager: AgentConnectionManager | None = None,
    timeout_seconds: int | None = None,
) -> dict[str, Any]:
    """Route an allowlisted read-only MCP operation to Local MCP or the cluster's agent.

    Never falls back from a remote cluster to Local MCP or vice versa.
    """
    op = operation.strip()
    if op not in ALLOWED_OPERATIONS:
        CLUSTER_MCP_REQUESTS.labels(target="unknown", operation=op, status="rejected").inc()
        raise ClusterRoutingError(f"Operation '{op}' is not permitted by the cluster router.")

    try:
        cluster = resolve_authorized_cluster(db, cluster_id, current_user)
    except (ClusterNotFoundError, ClusterRevokedError, ClusterAccessDeniedError) as exc:
        CLUSTER_MCP_REQUESTS.labels(target="unknown", operation=op, status="error").inc()
        raise ClusterRoutingError(str(exc)) from exc

    if cluster.status == "revoked" or cluster.revoked_at is not None:
        CLUSTER_MCP_REQUESTS.labels(target="remote", operation=op, status="revoked").inc()
        raise ClusterRoutingError("Cluster has been revoked.")

    params = dict(parameters or {})
    start = time.monotonic()

    if cluster.connection_method == "local":
        target = "local"
        if local_caller is None:
            from app.mcp_client import (
                KUBERNETES_MCP_URL,
                call_mcp_tool,
                parse_mcp_result,
            )

            async def _default_local(name: str, args: dict[str, Any]) -> Any:
                raw = await call_mcp_tool(
                    KUBERNETES_MCP_URL,
                    name,
                    args,
                )
                return parse_mcp_result(raw)

            caller = _default_local
        else:
            caller = local_caller

        try:
            data = await caller(op, params)
            CLUSTER_MCP_REQUESTS.labels(target=target, operation=op, status="success").inc()
            return {
                "success": True,
                "cluster_id": str(cluster.id),
                "connection_method": "local",
                "operation": op,
                "data": data,
            }
        except Exception as exc:
            CLUSTER_MCP_REQUESTS.labels(target=target, operation=op, status="error").inc()
            raise ClusterRoutingError(f"Local MCP operation failed: {type(exc).__name__}") from exc
        finally:
            CLUSTER_MCP_DURATION.labels(target=target, operation=op).observe(time.monotonic() - start)

    # Remote cluster path — strictly NEVER falls back to Local MCP.
    target = "remote"
    manager = conn_manager or agent_connection_manager
    try:
        response = await manager.dispatch_operation(
            cluster_id=cluster.id,
            operation=op,
            parameters=params,
            timeout_seconds=timeout_seconds,
        )
        status_label = "success" if response.success else "error"
        CLUSTER_MCP_REQUESTS.labels(target=target, operation=op, status=status_label).inc()
        return {
            "success": response.success,
            "cluster_id": str(cluster.id),
            "connection_method": "agent",
            "operation": op,
            "data": response.data,
            "error": response.error,
            "error_code": response.error_code,
            "truncated": response.truncated,
        }
    except AgentConnectionError as exc:
        CLUSTER_MCP_REQUESTS.labels(target=target, operation=op, status="error").inc()
        raise ClusterRoutingError(str(exc)) from exc
    finally:
        CLUSTER_MCP_DURATION.labels(target=target, operation=op).observe(time.monotonic() - start)
