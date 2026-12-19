"""Batch 1 regression tests: multi-cluster routing parity, explicit error semantics, and zero-fallback."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException

from app.api import routes
from app.services.agent_connection_manager import (
    AgentConnectionError,
    AgentDisconnectedError,
    AgentTimeoutError,
)
from app.services.cluster_mcp_router import ClusterRoutingError
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
)


def _make_user(user_id: int = 1, role: str = "admin"):
    return SimpleNamespace(id=user_id, username="tester", role=role, is_active=True)


def _dummy_session_ctx():
    class _Ctx:
        def __enter__(self):
            return SimpleNamespace()

        def __exit__(self, *args):
            return False

    return _Ctx()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cluster_id", [None, "local", "11111111-1111-1111-1111-111111111111"]
)
async def test_overview_routes_all_four_operations_to_selected_cluster(cluster_id):
    calls: list[tuple[str | None, str, dict]] = []

    async def fake_route(db, *, cluster_id, operation, parameters, current_user):
        calls.append((cluster_id, operation, parameters))
        return {"success": True, "data": [{"name": f"{operation}-ok"}]}

    with patch.object(routes, "SessionLocal", side_effect=_dummy_session_ctx), patch.object(
        routes, "route_mcp_operation", side_effect=fake_route
    ), patch.object(routes, "call_mcp_tool", new_callable=AsyncMock) as direct_mock:
        result = await routes.get_cluster_overview(
            namespace="prod", cluster_id=cluster_id, current_user=_make_user()
        )

    assert direct_mock.await_count == 0
    assert [c[1] for c in calls] == [
        "list_pods",
        "list_deployments",
        "list_services",
        "list_events",
    ]
    assert all(c[0] == cluster_id for c in calls)
    assert result["namespace"] == "prod"
    assert result["pods"] == [{"name": "list_pods-ok"}]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "endpoint,kwargs,expected_ops",
    [
        (routes.get_cluster_metrics, {}, ["get_cluster_metrics"]),
        (routes.get_cluster_ingresses, {"namespace": "prod"}, ["list_ingresses"]),
        (
            routes.get_cluster_logs,
            {"pod_name": "api-0", "namespace": "prod"},
            ["get_pod_logs_by_time"],
        ),
        (
            routes.get_recommendations,
            {"namespace": "prod"},
            ["list_pods", "list_deployments", "list_events"],
        ),
    ],
)
async def test_endpoints_route_exclusively_via_cluster_router(
    endpoint, kwargs, expected_ops
):
    remote_id = "22222222-2222-2222-2222-222222222222"
    seen_ops: list[tuple[str | None, str]] = []

    async def fake_route(db, *, cluster_id, operation, parameters, current_user):
        seen_ops.append((cluster_id, operation))
        return {
            "success": True,
            "data": [] if operation != "get_cluster_metrics" else {"nodes": {"total": 2}},
        }

    with patch.object(routes, "SessionLocal", side_effect=_dummy_session_ctx), patch.object(
        routes, "route_mcp_operation", side_effect=fake_route
    ), patch.object(routes, "call_mcp_tool", new_callable=AsyncMock) as direct_mock:
        await endpoint(cluster_id=remote_id, current_user=_make_user(), **kwargs)

    assert direct_mock.await_count == 0
    assert seen_ops == [(remote_id, op) for op in expected_ops]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cause,message,expected_status",
    [
        (ClusterNotFoundError("Cluster not found."), "wrapped", 404),
        (
            ClusterAccessDeniedError("You do not have permission to access this cluster."),
            "wrapped",
            403,
        ),
        (ClusterRevokedError("Cluster has been revoked."), "wrapped", 409),
        (AgentTimeoutError("Agent deadline exceeded"), "wrapped", 504),
        (AgentDisconnectedError("Socket closed"), "wrapped", 503),
        (AgentConnectionError("Max connections reached"), "wrapped", 503),
        (None, "Remote agent operation timed out.", 504),
        (None, "Remote agent is disconnected.", 503),
    ],
)
async def test_routing_errors_use_explicit_types_and_never_fallback(
    cause, message, expected_status
):
    remote_id = "33333333-3333-3333-3333-333333333333"

    async def fake_route(db, *, cluster_id, operation, parameters, current_user):
        if cause is not None:
            raise ClusterRoutingError(message) from cause
        raise ClusterRoutingError(message)

    with patch.object(routes, "SessionLocal", side_effect=_dummy_session_ctx), patch.object(
        routes, "route_mcp_operation", side_effect=fake_route
    ), patch.object(routes, "call_mcp_tool", new_callable=AsyncMock) as direct_mock:
        for coro in (
            routes.get_cluster_overview(cluster_id=remote_id, current_user=_make_user()),
            routes.get_cluster_metrics(cluster_id=remote_id, current_user=_make_user()),
            routes.get_cluster_ingresses(cluster_id=remote_id, current_user=_make_user()),
            routes.get_cluster_logs(
                pod_name="api-0", cluster_id=remote_id, current_user=_make_user()
            ),
            routes.get_recommendations(cluster_id=remote_id, current_user=_make_user()),
        ):
            with pytest.raises(HTTPException) as exc_info:
                await coro
            assert exc_info.value.status_code == expected_status

    assert direct_mock.await_count == 0


@pytest.mark.asyncio
async def test_nested_exception_chain_is_mapped_explicitly():
    inner = AgentTimeoutError("deep timeout")
    mid = RuntimeError("outer wrapper")
    mid.__cause__ = inner
    top = ClusterRoutingError("routing failed")
    top.__cause__ = mid

    http_exc = routes._http_exception_for_routing_error(top)
    assert http_exc.status_code == 504
    assert "deep timeout" in str(http_exc.detail)


@pytest.mark.asyncio
async def test_unsuccessful_remote_result_never_falls_back_to_local():
    remote_id = "44444444-4444-4444-4444-444444444444"

    async def fake_route(db, *, cluster_id, operation, parameters, current_user):
        return {"success": False, "error": "Remote agent timeout."}

    with patch.object(routes, "SessionLocal", side_effect=_dummy_session_ctx), patch.object(
        routes, "route_mcp_operation", side_effect=fake_route
    ), patch.object(routes, "call_mcp_tool", new_callable=AsyncMock) as direct_mock:
        with pytest.raises(HTTPException) as exc_info:
            await routes.get_recommendations(
                cluster_id=remote_id, current_user=_make_user()
            )
        assert exc_info.value.status_code == 504
        assert "Remote agent timeout." in str(exc_info.value.detail)

    assert direct_mock.await_count == 0


@pytest.mark.asyncio
async def test_recommendations_preserves_response_schema_and_source_errors():
    remote_id = "55555555-5555-5555-5555-555555555555"

    async def fake_route(db, *, cluster_id, operation, parameters, current_user):
        assert cluster_id == remote_id
        if operation == "list_pods":
            return {"success": True, "data": [{"name": "ok-pod"}]}
        if operation == "list_deployments":
            return {"success": True, "data": []}
        return {"success": True, "data": [{"error": "forbidden"}]}

    with patch.object(routes, "SessionLocal", side_effect=_dummy_session_ctx), patch.object(
        routes, "route_mcp_operation", side_effect=fake_route
    ):
        res = await routes.get_recommendations(
            namespace="prod", cluster_id=remote_id, current_user=_make_user()
        )

    assert res["namespace"] == "prod"
    assert res["mode"] == "read_only"
    assert res["approval_required_for_changes"] is True
    assert res["data_sources"] == {"pods": 1, "deployments": 0, "events": 0}
    assert res["source_errors"] == [{"source": "events", "error": "forbidden"}]
    assert isinstance(res["recommendations"], list)