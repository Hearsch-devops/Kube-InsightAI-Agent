"""Phase 2: Read-only cluster snapshot collector using existing cluster_mcp_router.

Strictly reuses app/services/cluster_mcp_router.py:route_mcp_operation().
Never creates duplicate registries, routers, or connection managers.
Never falls back from a remote cluster to Local MCP.
Never calls unallowlisted operations (marks config_maps/security_policies as
CollectionStatus.UNSUPPORTED_OPERATION until individually approved).
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Awaitable, Callable, Mapping

from app.ai_evolution.multi_agent.contracts import utc_now_iso
from app.cross_cluster.contracts import (
    DEFAULT_MAX_AGE_SECONDS,
    ClusterSnapshot,
    CollectionStatus,
    DataSource,
    ErrorCode,
    FingerprintKeyConfig,
)
from app.cross_cluster.scrubber import build_snapshot_from_raw, sanitize_error

RouterCallable = Callable[..., Awaitable[Mapping[str, Any]]]


def _extract_list_items(data: Any, *keys: str) -> tuple[list[Mapping[str, Any]] | None, bool]:
    """Extract a list of mapping items from an MCP payload envelope.

    Returns (items_or_none, malformed_flag).
    """
    if data is None:
        return [], False
    if isinstance(data, list):
        if all(isinstance(x, Mapping) for x in data):
            return list(data), False
        return None, True
    if isinstance(data, Mapping):
        for k in keys:
            if k in data:
                val = data[k]
                if val is None:
                    return [], False
                if isinstance(val, list) and all(isinstance(x, Mapping) for x in val):
                    return list(val), False
                return None, True
        # Empty dict envelope with no known list key is treated as malformed if non-empty.
        if not data:
            return [], False
        return None, True
    return None, True


def _classify_router_error(exc_or_code: Any) -> tuple[CollectionStatus, ErrorCode]:
    """Map router error codes/messages to normalized CollectionStatus and allowlisted ErrorCode."""
    text = str(exc_or_code or "").strip().lower()
    if "timeout" in text or "timed out" in text:
        return CollectionStatus.TIMEOUT, ErrorCode.TIMEOUT
    if "denied" in text or "forbidden" in text or "unauthorized" in text or "revoked" in text:
        return CollectionStatus.PERMISSION_DENIED, ErrorCode.PERMISSION_DENIED
    if "not permitted" in text or "unsupported" in text or "not allowed" in text:
        return CollectionStatus.UNSUPPORTED_OPERATION, ErrorCode.UNSUPPORTED_OPERATION
    return CollectionStatus.UNAVAILABLE, ErrorCode.CONNECTION_ERROR


def _derive_data_source(
    connection_method: str | None,
    *,
    synthetic_override: bool = False,
) -> DataSource:
    """Assign DataSource strictly from trusted runtime routing metadata."""
    if synthetic_override:
        return DataSource.SYNTHETIC_FIXTURE
    if (connection_method or "").strip().lower() == "local":
        return DataSource.LIVE_LOCAL
    return DataSource.LIVE_AGENT


async def _invoke_routed_op(
    *,
    router_fn: RouterCallable,
    db: Any,
    cluster_id: str,
    operation: str,
    parameters: dict[str, Any],
    current_user: Any,
    local_caller: Any = None,
    conn_manager: Any = None,
    timeout_seconds: int | None = None,
) -> tuple[bool, Mapping[str, Any] | None, CollectionStatus, ErrorCode, str | None, int]:
    """Invoke a single allowlisted read-only op via route_mcp_operation()."""
    start = time.monotonic()
    try:
        resp = await router_fn(
            db,
            cluster_id=cluster_id,
            operation=operation,
            parameters=parameters,
            current_user=current_user,
            local_caller=local_caller,
            conn_manager=conn_manager,
            timeout_seconds=timeout_seconds,
        )
    except Exception as exc:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        status, err_code = _classify_router_error(exc)
        safe_code, safe_msg = sanitize_error(err_code, f"{type(exc).__name__}: {exc}")
        return False, None, status, safe_code, safe_msg, elapsed_ms

    elapsed_ms = int((time.monotonic() - start) * 1000)
    if not isinstance(resp, Mapping):
        safe_code, safe_msg = sanitize_error(
            ErrorCode.MALFORMED_RESPONSE, "Router returned a non-mapping response envelope."
        )
        return False, None, CollectionStatus.MALFORMED_RESPONSE, safe_code, safe_msg, elapsed_ms

    if not resp.get("success", False):
        status, err_code = _classify_router_error(resp.get("error_code") or resp.get("error"))
        safe_code, safe_msg = sanitize_error(err_code, str(resp.get("error") or err_code.value))
        return False, resp, status, safe_code, safe_msg, elapsed_ms

    return True, resp, CollectionStatus.COMPLETE, ErrorCode.NONE, None, elapsed_ms


async def collect_cluster_snapshot(
    db: Any,
    *,
    cluster_id: str,
    current_user: Any,
    namespace: str | None = None,
    key_config: FingerprintKeyConfig | None = None,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    router_fn: RouterCallable | None = None,
    local_caller: Any = None,
    conn_manager: Any = None,
    timeout_seconds: int | None = None,
    snapshot_id: str | None = None,
    collected_at: str | None = None,
    _synthetic_test_mode: bool = False,
) -> ClusterSnapshot:
    """Collect an immutable, Secret-scrubbed ClusterSnapshot via route_mcp_operation().

    Only uses currently allowlisted read-only operations:
    - list_deployments (required)
    - list_statefulsets (combined into workloads if supported/successful)
    - list_events (optional)

    ConfigMaps and SecurityPolicies remain explicitly UNSUPPORTED_OPERATION until
    individual read-only MCP operations are reviewed and added to ALLOWED_OPERATIONS.
    """
    if router_fn is None:
        from app.services.cluster_mcp_router import route_mcp_operation

        router_fn = route_mcp_operation

    params: dict[str, Any] = {}
    if namespace:
        params["namespace"] = namespace

    resolved_cluster_id = str(cluster_id)
    connection_method: str | None = None
    section_errors: dict[str, tuple[str | ErrorCode | None, str | None]] = {}

    # 1. Required section: workloads via list_deployments (+ list_statefulsets)
    dep_ok, dep_resp, dep_status, dep_ec, dep_msg, _ = await _invoke_routed_op(
        router_fn=router_fn,
        db=db,
        cluster_id=resolved_cluster_id,
        operation="list_deployments",
        parameters=params,
        current_user=current_user,
        local_caller=local_caller,
        conn_manager=conn_manager,
        timeout_seconds=timeout_seconds,
    )

    raw_workloads: list[Mapping[str, Any]] = []
    if dep_resp is not None:
        resolved_cluster_id = str(dep_resp.get("cluster_id") or resolved_cluster_id)
        connection_method = str(dep_resp.get("connection_method") or connection_method or "") or None

    if not dep_ok:
        workloads_status = dep_status
        section_errors["workloads"] = (dep_ec, dep_msg)
    else:
        dep_items, malformed = _extract_list_items(
            dep_resp.get("data") if dep_resp else None, "deployments", "items"
        )
        if malformed or dep_items is None:
            workloads_status = CollectionStatus.MALFORMED_RESPONSE
            section_errors["workloads"] = (
                ErrorCode.MALFORMED_RESPONSE,
                "list_deployments returned malformed payload.",
            )
        else:
            for item in dep_items:
                enriched = dict(item)
                enriched.setdefault("kind", "Deployment")
                enriched.setdefault("source_operation", "list_deployments")
                raw_workloads.append(enriched)

            # Best-effort StatefulSets merge using existing allowlisted op.
            sts_ok, sts_resp, sts_status, sts_ec, sts_msg, _ = await _invoke_routed_op(
                router_fn=router_fn,
                db=db,
                cluster_id=resolved_cluster_id,
                operation="list_statefulsets",
                parameters=params,
                current_user=current_user,
                local_caller=local_caller,
                conn_manager=conn_manager,
                timeout_seconds=timeout_seconds,
            )
            if sts_ok and sts_resp is not None:
                sts_items, sts_malformed = _extract_list_items(
                    sts_resp.get("data"), "statefulsets", "items"
                )
                if sts_malformed or sts_items is None:
                    workloads_status = CollectionStatus.PARTIAL
                    section_errors["workloads"] = (
                        ErrorCode.MALFORMED_RESPONSE,
                        "list_statefulsets returned malformed payload.",
                    )
                else:
                    for item in sts_items:
                        enriched = dict(item)
                        enriched.setdefault("kind", "StatefulSet")
                        enriched.setdefault("source_operation", "list_statefulsets")
                        raw_workloads.append(enriched)
                    workloads_status = (
                        CollectionStatus.COMPLETE if raw_workloads else CollectionStatus.EMPTY
                    )
            else:
                workloads_status = CollectionStatus.PARTIAL
                section_errors["workloads"] = (sts_ec, sts_msg)

    # 2. Optional section: events via list_events
    ev_ok, ev_resp, ev_status, ev_ec, ev_msg, _ = await _invoke_routed_op(
        router_fn=router_fn,
        db=db,
        cluster_id=resolved_cluster_id,
        operation="list_events",
        parameters=params,
        current_user=current_user,
        local_caller=local_caller,
        conn_manager=conn_manager,
        timeout_seconds=timeout_seconds,
    )
    raw_events: list[Mapping[str, Any]] = []
    if ev_resp is not None and connection_method is None:
        connection_method = str(ev_resp.get("connection_method") or "") or None
    if not ev_ok:
        events_status = ev_status
        section_errors["events"] = (ev_ec, ev_msg)
    else:
        ev_items, ev_malformed = _extract_list_items(
            ev_resp.get("data") if ev_resp else None, "events", "items"
        )
        if ev_malformed or ev_items is None:
            events_status = CollectionStatus.MALFORMED_RESPONSE
            section_errors["events"] = (
                ErrorCode.MALFORMED_RESPONSE,
                "list_events returned malformed payload.",
            )
        else:
            raw_events = ev_items
            events_status = CollectionStatus.COMPLETE if raw_events else CollectionStatus.EMPTY

    # 3. ConfigMaps & SecurityPolicies: explicitly unsupported until MCP allowlist expansion is approved.
    section_errors["config_maps"] = (
        ErrorCode.UNSUPPORTED_OPERATION,
        "list_configmaps is not yet enabled in ALLOWED_OPERATIONS.",
    )
    section_errors["security_policies"] = (
        ErrorCode.UNSUPPORTED_OPERATION,
        "Security/policy read operations are not yet enabled in ALLOWED_OPERATIONS.",
    )

    data_source = _derive_data_source(
        connection_method, synthetic_override=_synthetic_test_mode
    )
    return build_snapshot_from_raw(
        cluster_id=resolved_cluster_id,
        data_source=data_source,
        raw_workloads=raw_workloads,
        raw_config_maps=(),
        raw_security_policies=(),
        raw_events=raw_events,
        kubernetes_version=None,
        workloads_status=workloads_status,
        config_maps_status=CollectionStatus.UNSUPPORTED_OPERATION,
        security_policies_status=CollectionStatus.UNSUPPORTED_OPERATION,
        events_status=events_status,
        section_errors=section_errors,
        key_config=key_config,
        snapshot_id=snapshot_id or str(uuid.uuid4()),
        collected_at=collected_at or utc_now_iso(),
        max_age_seconds=max_age_seconds,
    )
