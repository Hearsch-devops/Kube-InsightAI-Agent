"""Allowlisted read-only Kubernetes operation dispatcher for the remote agent."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Callable

from kubernetes.client.exceptions import ApiException

from app.services.k8s_pagination import fetch_bounded_invocation
from app.services.k8s_validation import validate_k8s_namespace
from remote_agent.k8s_client import KubernetesClientManager
from remote_agent.schemas import (
    OperationRequest,
    OperationResponse,
    validate_iso_timestamp,
    validate_k8s_resource_name,
)

logger = logging.getLogger(__name__)

_DEFAULT_MAX_RESPONSE_BYTES = 1_048_576
_DEFAULT_MAX_LOG_LINES = 500
_DEFAULT_MAX_LOG_BYTES = 262_144
_DEFAULT_MAX_ITEMS = 500


_BOUNDED_PAGINATION_OPERATIONS = frozenset({
    "list_statefulsets",
    "list_daemonsets",
    "list_jobs",
    "list_cronjobs",
    "list_pvcs",
    "get_service_endpoints",
    "list_hpas",
})

_MEMORY_UNITS = {
    "Ki": 1024,
    "Mi": 1024**2,
    "Gi": 1024**3,
    "Ti": 1024**4,
    "Pi": 1024**5,
    "K": 1000,
    "M": 1000**2,
    "G": 1000**3,
    "T": 1000**4,
    "P": 1000**5,
}


def _cpu_to_millicores(value: str | None) -> int:
    if not value:
        return 0
    text = str(value).strip()
    if text.endswith("n"):
        return int(text[:-1]) // 1_000_000
    if text.endswith("u"):
        return int(text[:-1]) // 1_000
    if text.endswith("m"):
        return int(text[:-1])
    return int(round(float(text) * 1000))


def _memory_to_bytes(value: str | None) -> int:
    if not value:
        return 0
    text = str(value).strip()
    for unit, multiplier in _MEMORY_UNITS.items():
        if text.endswith(unit):
            return int(round(float(text[: -len(unit)]) * multiplier))
    try:
        quantity = Decimal(text)
        if not quantity.is_finite():
            raise ValueError("Invalid Kubernetes memory quantity.")
        return int(quantity)
    except InvalidOperation as exc:
        raise ValueError("Invalid Kubernetes memory quantity.") from exc


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _get_event_timestamp(event: Any) -> datetime | None:
    if getattr(event, "event_time", None):
        return _ensure_utc(event.event_time)
    series = getattr(event, "series", None)
    if series and getattr(series, "last_observed_time", None):
        return _ensure_utc(series.last_observed_time)
    if getattr(event, "last_timestamp", None):
        return _ensure_utc(event.last_timestamp)
    if getattr(event, "first_timestamp", None):
        return _ensure_utc(event.first_timestamp)
    return None


def _decode_logs(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


class OperationDispatcher:
    """Executes strictly allowlisted read-only Kubernetes inspection operations.

    Rejects unknown operations, Secret-reading requests, write operations,
    and arbitrary API paths. Enforces validation, timeouts, and output caps.
    """

    def __init__(
        self,
        k8s_manager: KubernetesClientManager,
        *,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
        max_log_lines: int = _DEFAULT_MAX_LOG_LINES,
        max_log_bytes: int = _DEFAULT_MAX_LOG_BYTES,
        max_items: int = _DEFAULT_MAX_ITEMS,
    ) -> None:
        self._k8s = k8s_manager
        self._max_response_bytes = max_response_bytes
        self._max_log_lines = max_log_lines
        self._max_log_bytes = max_log_bytes
        self._max_items = max_items
        self._timeout = k8s_manager.request_timeout_seconds

        self._handlers: dict[str, Callable[[dict[str, Any]], Any]] = {
            "get_cluster_metrics": self._get_cluster_metrics,
            "get_pod_metrics": self._get_pod_metrics,
            "list_pods": self._list_pods,
            "get_pod_owner": self._get_pod_owner,
            "get_pod_logs": self._get_pod_logs,
            "get_pod_logs_by_time": self._get_pod_logs_by_time,
            "list_deployments": self._list_deployments,
            "list_events_by_time": self._list_events_by_time,
            "list_events": self._list_events,
            "get_pod_events": self._get_pod_events,
            "list_services": self._list_services,
            "list_ingresses": self._list_ingresses,
            "list_namespaces": self._list_namespaces,
            "get_pod_scheduling_details": self._get_pod_scheduling_details,
            "get_node_scheduling_details": self._get_node_scheduling_details,
            "list_statefulsets": self._list_statefulsets,
            "list_daemonsets": self._list_daemonsets,
            "list_jobs": self._list_jobs,
            "list_cronjobs": self._list_cronjobs,
            "list_pvcs": self._list_pvcs,
            "get_service_endpoints": self._get_service_endpoints,
            "list_hpas": self._list_hpas,
        }

    @property
    def allowed_operations(self) -> tuple[str, ...]:
        return tuple(sorted(self._handlers.keys()))

    def dispatch(self, request: OperationRequest) -> OperationResponse:
        op_name = request.operation.strip()
        handler = self._handlers.get(op_name)
        if handler is None:
            return OperationResponse(
                success=False,
                operation=op_name,
                request_id=request.request_id,
                error=f"Operation '{op_name}' is not permitted.",
                error_code="operation_not_allowed",
            )

        try:
            data = handler(dict(request.params))
            if op_name in _BOUNDED_PAGINATION_OPERATIONS:
                truncated = False
            else:
                data, truncated = self._enforce_response_size(data)
            return OperationResponse(
                success=True,
                operation=op_name,
                request_id=request.request_id,
                data=data,
                truncated=truncated,
            )
        except ValueError as exc:
            return OperationResponse(
                success=False,
                operation=op_name,
                request_id=request.request_id,
                error=str(exc),
                error_code="invalid_parameters",
            )
        except TimeoutError:
            return OperationResponse(
                success=False,
                operation=op_name,
                request_id=request.request_id,
                error="Kubernetes API request timed out.",
                error_code="timeout",
            )
        except Exception as exc:
            logger.warning(
                "Operation '%s' failed: %s",
                op_name,
                type(exc).__name__,
            )
            return OperationResponse(
                success=False,
                operation=op_name,
                request_id=request.request_id,
                error=f"Operation failed: {type(exc).__name__}",
                error_code="kubernetes_error",
            )

    def _enforce_response_size(self, data: Any) -> tuple[Any, bool]:
        encoded = json.dumps(data, default=str).encode("utf-8")
        if len(encoded) <= self._max_response_bytes:
            return data, False

        if isinstance(data, list):
            kept: list[Any] = []
            running = 2  # "[]"
            for item in data:
                item_size = len(json.dumps(item, default=str).encode("utf-8")) + 1
                if running + item_size > self._max_response_bytes:
                    break
                kept.append(item)
                running += item_size
            return kept, True

        if isinstance(data, str):
            trimmed = data.encode("utf-8")[: self._max_response_bytes].decode(
                "utf-8", errors="ignore"
            )
            return trimmed, True

        return {"truncated": True, "message": "Response exceeded maximum allowed size."}, True

    def _parse_limit(self, params: dict[str, Any]) -> int:
        raw = params.get("limit", self._max_items)
        try:
            limit = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("limit must be an integer.") from exc
        if limit < 1:
            raise ValueError("limit must be at least 1.")
        return min(limit, self._max_items)

    def _paginate(
        self,
        list_method: Callable[..., Any],
        limit: int,
        **kwargs: Any,
    ) -> list[Any]:
        """Fetch list results using Kubernetes continuation tokens."""
        results: list[Any] = []
        continuation_token: str | None = None
        seen_tokens: set[str] = set()
        page_size = limit

        while len(results) < limit:
            remaining = limit - len(results)
            page_kwargs = {
                **kwargs,
                "limit": page_size,
                "_request_timeout": self._timeout,
            }
            if continuation_token:
                page_kwargs["_continue"] = continuation_token

            page = list_method(**page_kwargs)

            if isinstance(page, dict):
                items = page.get("items", [])
                metadata = page.get("metadata") or {}
                next_token = metadata.get("continue") or metadata.get("_continue")
            else:
                items = getattr(page, "items", []) or []
                metadata = getattr(page, "metadata", None)
                next_token = (
                    getattr(metadata, "_continue", None)
                    or getattr(metadata, "continue_", None)
                )

            if not items:
                break

            results.extend(items[:remaining])

            if len(results) >= limit or not next_token:
                break

            if next_token in seen_tokens:
                raise RuntimeError("Kubernetes pagination returned a repeated continuation token.")

            seen_tokens.add(next_token)
            continuation_token = next_token

        return results

    def _reject_unexpected_params(self, params: dict[str, Any], allowed: set[str]) -> None:
        extra = set(params.keys()) - allowed
        if extra:
            raise ValueError(f"Unexpected parameter(s): {', '.join(sorted(extra))}")

    def _get_cluster_metrics(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(params, set())
        node_items = self._paginate(
            self._k8s.core_v1.list_node,
            self._max_items,
        )

        metrics_by_node: dict[str, dict[str, Any]] = {}
        metrics_available = True
        try:
            node_metrics = self._paginate(
                self._k8s.custom_objects.list_cluster_custom_object,
                self._max_items,
                group="metrics.k8s.io",
                version="v1beta1",
                plural="nodes",
            )
            metrics_by_node = {
                item["metadata"]["name"]: item
                for item in node_metrics
                if item.get("metadata", {}).get("name")
            }
        except Exception as exc:
            metrics_available = False
            logger.info("Node metrics unavailable: %s", type(exc).__name__)

        total_nodes = len(node_items)
        ready_nodes = 0
        total_cpu_capacity = 0
        total_cpu_allocatable = 0
        total_memory_capacity = 0
        total_memory_allocatable = 0
        total_cpu_usage = 0
        total_memory_usage = 0
        node_details: list[dict[str, Any]] = []

        for node in node_items:
            node_name = node.metadata.name
            capacity = node.status.capacity or {}
            allocatable = node.status.allocatable or {}

            cpu_cap = capacity.get("cpu", "0")
            cpu_alloc = allocatable.get("cpu", "0")
            mem_cap = capacity.get("memory", "0")
            mem_alloc = allocatable.get("memory", "0")

            cpu_alloc_m = _cpu_to_millicores(cpu_alloc)
            mem_alloc_b = _memory_to_bytes(mem_alloc)

            total_cpu_capacity += _cpu_to_millicores(cpu_cap)
            total_cpu_allocatable += cpu_alloc_m
            total_memory_capacity += _memory_to_bytes(mem_cap)
            total_memory_allocatable += mem_alloc_b

            conditions = {
                c.type: c.status for c in (node.status.conditions or [])
            }
            ready = conditions.get("Ready") == "True"
            if ready:
                ready_nodes += 1

            metric = metrics_by_node.get(node_name)
            cpu_usage = None
            mem_usage = None
            cpu_pct = None
            mem_pct = None
            if metric:
                usage = metric.get("usage", {})
                cpu_usage = usage.get("cpu")
                mem_usage = usage.get("memory")
                if cpu_usage is not None:
                    used_m = _cpu_to_millicores(cpu_usage)
                    total_cpu_usage += used_m
                    if cpu_alloc_m > 0:
                        cpu_pct = round(used_m / cpu_alloc_m * 100, 2)
                if mem_usage is not None:
                    used_b = _memory_to_bytes(mem_usage)
                    total_memory_usage += used_b
                    if mem_alloc_b > 0:
                        mem_pct = round(used_b / mem_alloc_b * 100, 2)

            labels = node.metadata.labels or {}
            roles = sorted(
                k.split("/", 1)[1]
                for k in labels
                if k.startswith("node-role.kubernetes.io/")
            )
            node_info = getattr(node.status, "node_info", None)
            node_details.append(
                {
                    "name": node_name,
                    "roles": roles or ["<none>"],
                    "kubernetes_version": node_info.kubelet_version if node_info else None,
                    "ready": ready,
                    "cpu_capacity": cpu_cap,
                    "cpu_allocatable": cpu_alloc,
                    "memory_capacity": mem_cap,
                    "memory_allocatable": mem_alloc,
                    "cpu_usage": cpu_usage,
                    "memory_usage": mem_usage,
                    "cpu_usage_percent": cpu_pct,
                    "memory_usage_percent": mem_pct,
                    "memory_pressure": conditions.get("MemoryPressure", "Unknown"),
                    "disk_pressure": conditions.get("DiskPressure", "Unknown"),
                    "pid_pressure": conditions.get("PIDPressure", "Unknown"),
                    "under_pressure": any(
                        conditions.get(cond) == "True"
                        for cond in ("MemoryPressure", "DiskPressure", "PIDPressure")
                    ),
                }
            )

        return {
            "metrics_available": metrics_available,
            "nodes": {
                "total": total_nodes,
                "ready": ready_nodes,
                "not_ready": total_nodes - ready_nodes,
            },
            "resources": {
                "cpu": {
                    "capacity": f"{total_cpu_capacity / 1000:g}",
                    "allocatable": f"{total_cpu_allocatable / 1000:g}",
                    "usage": f"{total_cpu_usage}m",
                    "usage_percent": (
                        round(total_cpu_usage / total_cpu_allocatable * 100, 2)
                        if total_cpu_allocatable > 0 and metrics_available
                        else None
                    ),
                },
                "memory": {
                    "capacity": f"{total_memory_capacity // 1024}Ki",
                    "allocatable": f"{total_memory_allocatable // 1024}Ki",
                    "usage": f"{total_memory_usage}B",
                    "usage_percent": (
                        round(total_memory_usage / total_memory_allocatable * 100, 2)
                        if total_memory_allocatable > 0 and metrics_available
                        else None
                    ),
                },
            },
            "node_details": node_details[: self._max_items],
        }

    def _get_pod_metrics(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"namespace", "limit"})
        namespace = validate_k8s_namespace(params.get("namespace"))
        limit = self._parse_limit(params)

        if namespace:
            metric_items = self._paginate(
                self._k8s.custom_objects.list_namespaced_custom_object,
                limit,
                group="metrics.k8s.io",
                version="v1beta1",
                namespace=namespace,
                plural="pods",
            )
        else:
            metric_items = self._paginate(
                self._k8s.custom_objects.list_cluster_custom_object,
                limit,
                group="metrics.k8s.io",
                version="v1beta1",
                plural="pods",
            )

        results: list[dict[str, Any]] = []
        for pod in metric_items:
            meta = pod.get("metadata", {})
            total_cpu_m = 0
            total_mem_b = 0
            containers = []
            for container in pod.get("containers", []):
                usage = container.get("usage", {})
                cpu = usage.get("cpu", "0")
                mem = usage.get("memory", "0")
                cpu_m = _cpu_to_millicores(cpu)
                mem_b = _memory_to_bytes(mem)
                total_cpu_m += cpu_m
                total_mem_b += mem_b
                containers.append(
                    {
                        "name": container.get("name"),
                        "cpu": cpu,
                        "cpu_millicores": cpu_m,
                        "memory": mem,
                        "memory_bytes": mem_b,
                    }
                )
            results.append(
                {
                    "name": meta.get("name"),
                    "namespace": meta.get("namespace"),
                    "timestamp": pod.get("timestamp"),
                    "window": pod.get("window"),
                    "cpu_millicores": total_cpu_m,
                    "memory_bytes": total_mem_b,
                    "containers": containers,
                }
            )
        return results

    def _list_pods(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"namespace", "limit"})
        namespace = validate_k8s_namespace(params.get("namespace"))
        limit = self._parse_limit(params)

        if namespace:
            pod_items = self._paginate(
                self._k8s.core_v1.list_namespaced_pod,
                limit,
                namespace=namespace,
            )
        else:
            pod_items = self._paginate(
                self._k8s.core_v1.list_pod_for_all_namespaces,
                limit,
            )

        observed_at_utc = datetime.now(timezone.utc).isoformat()
        results: list[dict[str, Any]] = []
        for pod in pod_items:
            ready = any(
                c.type == "Ready" and c.status == "True"
                for c in (pod.status.conditions or [] if pod.status else [])
            )
            statuses = (pod.status.container_statuses or []) if pod.status else []
            containers = []
            for cs in statuses:
                state = "unknown"
                reason = None
                message = None
                exit_code = None
                if cs.state:
                    if cs.state.waiting:
                        state = "waiting"
                        reason = cs.state.waiting.reason
                        message = cs.state.waiting.message
                    elif cs.state.running:
                        state = "running"
                    elif cs.state.terminated:
                        state = "terminated"
                        reason = cs.state.terminated.reason
                        message = cs.state.terminated.message
                        exit_code = cs.state.terminated.exit_code
                last_state = None
                previous = getattr(cs, "last_state", None)
                terminated = getattr(previous, "terminated", None)
                if terminated is not None:
                    started_at = getattr(terminated, "started_at", None)
                    finished_at = getattr(terminated, "finished_at", None)
                    last_state = {
                        "reason": getattr(terminated, "reason", None),
                        "message": getattr(terminated, "message", None),
                        "exit_code": getattr(terminated, "exit_code", None),
                        "signal": getattr(terminated, "signal", None),
                        "started_at": started_at.isoformat() if started_at else None,
                        "finished_at": finished_at.isoformat() if finished_at else None,
                    }

                containers.append(
                    {
                        "name": cs.name,
                        "ready": cs.ready,
                        "restart_count": cs.restart_count,
                        "state": state,
                        "reason": reason,
                        "message": message,
                        "exit_code": exit_code,
                        "last_state": last_state,
                    }
                )
            results.append(
                {
                    "name": pod.metadata.name,
                    "namespace": pod.metadata.namespace,
                    "uid": getattr(pod.metadata, "uid", None),
                    "observed_at_utc": observed_at_utc,
                    "status": pod.status.phase if pod.status else "Unknown",
                    "ready": ready,
                    "ready_containers": sum(1 for cs in statuses if cs.ready),
                    "total_containers": len(statuses),
                    "node": pod.spec.node_name if pod.spec else None,
                    "containers": containers,
                }
            )
        return results

    def _get_pod_owner(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(params, {"pod_name", "namespace"})
        pod_name = validate_k8s_resource_name(str(params.get("pod_name", "")))
        namespace = validate_k8s_namespace(params.get("namespace", "default")) or "default"

        pod = self._k8s.core_v1.read_namespaced_pod(
            name=pod_name,
            namespace=namespace,
            _request_timeout=self._timeout,
        )
        owners = pod.metadata.owner_references or []
        if not owners:
            return {
                "pod": pod_name,
                "namespace": namespace,
                "owner": None,
                "owner_kind": None,
                "owner_name": None,
                "deployment": None,
                "deployment_name": None,
                "standalone": True,
            }

        owner = owners[0]
        result = {
            "pod": pod_name,
            "namespace": namespace,
            "owner": owner.name,
            "owner_kind": owner.kind,
            "owner_name": owner.name,
            "deployment": None,
            "deployment_name": None,
            "standalone": False,
        }
        if owner.kind == "ReplicaSet":
            rs = self._k8s.apps_v1.read_namespaced_replica_set(
                name=owner.name,
                namespace=namespace,
                _request_timeout=self._timeout,
            )
            for rs_owner in (rs.metadata.owner_references or []):
                if rs_owner.kind == "Deployment":
                    result["deployment"] = rs_owner.name
                    result["deployment_name"] = rs_owner.name
                    break
        return result

    def _get_pod_logs(self, params: dict[str, Any]) -> str:
        self._reject_unexpected_params(params, {"pod_name", "namespace", "container", "tail_lines"})
        pod_name = validate_k8s_resource_name(str(params.get("pod_name", "")))
        namespace = validate_k8s_namespace(params.get("namespace", "default")) or "default"
        container = params.get("container")
        if container is not None:
            container = validate_k8s_resource_name(str(container))

        raw_tail = params.get("tail_lines", 100)
        try:
            tail_lines = int(raw_tail)
        except (TypeError, ValueError) as exc:
            raise ValueError("tail_lines must be an integer.") from exc
        if tail_lines < 1:
            raise ValueError("tail_lines must be at least 1.")
        tail_lines = min(tail_lines, self._max_log_lines)

        logs = _decode_logs(
            self._k8s.core_v1.read_namespaced_pod_log(
                name=pod_name,
                namespace=namespace,
                container=container,
                tail_lines=tail_lines,
                limit_bytes=self._max_log_bytes,
                _request_timeout=self._timeout,
            )
        )
        if not logs:
            return f"No logs found for pod '{pod_name}'."
        return logs

    def _get_pod_logs_by_time(self, params: dict[str, Any]) -> str:
        self._reject_unexpected_params(
            params, {"pod_name", "namespace", "start_time", "end_time", "container"}
        )
        pod_name = validate_k8s_resource_name(str(params.get("pod_name", "")))
        namespace = validate_k8s_namespace(params.get("namespace", "default")) or "default"
        container = params.get("container")
        if container is not None:
            container = validate_k8s_resource_name(str(container))
        start_iso = validate_iso_timestamp(params.get("start_time"))
        end_iso = validate_iso_timestamp(params.get("end_time"))
        start_dt = datetime.fromisoformat(start_iso) if start_iso else None
        end_dt = datetime.fromisoformat(end_iso) if end_iso else None
        if start_dt and end_dt and start_dt > end_dt:
            raise ValueError("start_time must be earlier than or equal to end_time.")

        logs = _decode_logs(
            self._k8s.core_v1.read_namespaced_pod_log(
                name=pod_name,
                namespace=namespace,
                container=container,
                timestamps=True,
                tail_lines=self._max_log_lines,
                limit_bytes=self._max_log_bytes,
                _request_timeout=self._timeout,
            )
        )
        if not logs:
            return f"No logs found for pod '{pod_name}'."

        filtered: list[str] = []
        for line in logs.splitlines():
            try:
                ts_text = line.split(" ", 1)[0].replace("Z", "+00:00")
                log_dt = _ensure_utc(datetime.fromisoformat(ts_text))
                if log_dt is None:
                    continue
                if start_dt and log_dt < start_dt:
                    continue
                if end_dt and log_dt > end_dt:
                    continue
                filtered.append(line)
            except (ValueError, IndexError):
                continue

        if not filtered:
            return f"No logs found for pod '{pod_name}' within the requested time range."
        return "\n".join(filtered[-self._max_log_lines :])

    def _list_deployments(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"namespace", "limit"})
        namespace = validate_k8s_namespace(params.get("namespace"))
        limit = self._parse_limit(params)

        if namespace:
            deployment_items = self._paginate(
                self._k8s.apps_v1.list_namespaced_deployment,
                limit,
                namespace=namespace,
            )
        else:
            deployment_items = self._paginate(
                self._k8s.apps_v1.list_deployment_for_all_namespaces,
                limit,
            )
        return [
            {
                "name": d.metadata.name,
                "namespace": d.metadata.namespace,
                "desired_replicas": d.spec.replicas or 0,
                "ready_replicas": d.status.ready_replicas or 0,
                "available_replicas": d.status.available_replicas or 0,
            }
            for d in deployment_items
        ]

    def _list_events(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"namespace", "limit"})
        namespace = validate_k8s_namespace(params.get("namespace"))
        limit = self._parse_limit(params)

        if namespace:
            event_items = self._paginate(
                self._k8s.core_v1.list_namespaced_event,
                limit,
                namespace=namespace,
            )
        else:
            event_items = self._paginate(
                self._k8s.core_v1.list_event_for_all_namespaces,
                limit,
            )

        results = []
        for ev in event_items:
            ev_ts = _get_event_timestamp(ev)
            first_ts = _ensure_utc(getattr(ev, "first_timestamp", None))
            last_ts = _ensure_utc(getattr(ev, "last_timestamp", None))
            results.append(
                {
                    "name": ev.metadata.name,
                    "namespace": ev.metadata.namespace,
                    "type": ev.type,
                    "reason": ev.reason,
                    "message": ev.message,
                    "object": ev.involved_object.name if ev.involved_object else None,
                    "object_kind": ev.involved_object.kind if ev.involved_object else None,
                    "count": ev.count,
                    "timestamp": ev_ts.isoformat() if ev_ts else None,
                    "first_timestamp": first_ts.isoformat() if first_ts else None,
                    "last_timestamp": last_ts.isoformat() if last_ts else None,
                }
            )
        results.sort(key=lambda item: item["timestamp"] or "")
        return results

    def _list_events_by_time(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"namespace", "start_time", "end_time", "limit"})
        namespace = validate_k8s_namespace(params.get("namespace"))
        limit = self._parse_limit(params)
        start_iso = validate_iso_timestamp(params.get("start_time"))
        end_iso = validate_iso_timestamp(params.get("end_time"))
        if not start_iso or not end_iso:
            raise ValueError("start_time and end_time are required.")
        start_dt = datetime.fromisoformat(start_iso)
        end_dt = datetime.fromisoformat(end_iso)
        if start_dt > end_dt:
            raise ValueError("start_time must be earlier than or equal to end_time.")

        if namespace:
            event_items = self._paginate(
                self._k8s.core_v1.list_namespaced_event,
                self._max_items,
                namespace=namespace,
            )
        else:
            event_items = self._paginate(
                self._k8s.core_v1.list_event_for_all_namespaces,
                self._max_items,
            )

        results = []
        for ev in event_items:
            ev_start = _ensure_utc(
                getattr(ev, "first_timestamp", None)
                or getattr(ev, "event_time", None)
                or getattr(ev, "last_timestamp", None)
            )
            series = getattr(ev, "series", None)
            ev_end = _ensure_utc(
                (series.last_observed_time if series and series.last_observed_time else None)
                or getattr(ev, "last_timestamp", None)
                or getattr(ev, "event_time", None)
                or getattr(ev, "first_timestamp", None)
            )
            if not ev_start and not ev_end:
                continue
            ev_start = ev_start or ev_end
            ev_end = ev_end or ev_start
            if ev_start <= end_dt and ev_end >= start_dt:
                first_ts = _ensure_utc(getattr(ev, "first_timestamp", None))
                last_ts = _ensure_utc(getattr(ev, "last_timestamp", None))
                results.append(
                    {
                        "timestamp": ev_end.isoformat(),
                        "name": ev.metadata.name,
                        "namespace": ev.metadata.namespace,
                        "type": ev.type,
                        "reason": ev.reason,
                        "message": ev.message,
                        "object": ev.involved_object.name if ev.involved_object else None,
                        "object_kind": ev.involved_object.kind if ev.involved_object else None,
                        "count": ev.count,
                        "first_timestamp": first_ts.isoformat() if first_ts else None,
                        "last_timestamp": last_ts.isoformat() if last_ts else None,
                    }
                )
        results.sort(key=lambda item: item["timestamp"])
        return results[:limit]

    def _get_pod_events(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"pod_name", "namespace", "limit"})
        pod_name = validate_k8s_resource_name(str(params.get("pod_name", "")))
        namespace = validate_k8s_namespace(params.get("namespace", "default")) or "default"
        limit = self._parse_limit(params)

        event_items = self._paginate(
            self._k8s.core_v1.list_namespaced_event,
            self._max_items,
            namespace=namespace,
        )
        results = []
        for ev in event_items:
            if (
                not ev.involved_object
                or ev.involved_object.kind != "Pod"
                or ev.involved_object.name != pod_name
            ):
                continue
            first_ts = _ensure_utc(getattr(ev, "first_timestamp", None))
            last_ts = _ensure_utc(getattr(ev, "last_timestamp", None))
            results.append(
                {
                    "name": ev.metadata.name,
                    "namespace": ev.metadata.namespace,
                    "type": ev.type,
                    "reason": ev.reason,
                    "message": ev.message,
                    "object": ev.involved_object.name,
                    "object_kind": ev.involved_object.kind,
                    "count": ev.count,
                    "first_timestamp": first_ts.isoformat() if first_ts else None,
                    "last_timestamp": last_ts.isoformat() if last_ts else None,
                }
            )
            if len(results) >= limit:
                break
        results.sort(key=lambda item: item["last_timestamp"] or item["first_timestamp"] or "")
        return results[:limit]

    def _list_services(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"namespace", "limit"})
        namespace = validate_k8s_namespace(params.get("namespace"))
        limit = self._parse_limit(params)

        if namespace:
            service_items = self._paginate(
                self._k8s.core_v1.list_namespaced_service,
                limit,
                namespace=namespace,
            )
        else:
            service_items = self._paginate(
                self._k8s.core_v1.list_service_for_all_namespaces,
                limit,
            )
        return [
            {
                "name": svc.metadata.name,
                "namespace": svc.metadata.namespace,
                "type": svc.spec.type if svc.spec else "Unknown",
                "cluster_ip": svc.spec.cluster_ip if svc.spec else None,
                "ports": [
                    {
                        "port": p.port,
                        "target_port": str(p.target_port),
                        "protocol": p.protocol,
                    }
                    for p in (svc.spec.ports or [] if svc.spec else [])
                ],
            }
            for svc in service_items
        ]

    def _list_ingresses(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"namespace", "limit"})
        namespace = validate_k8s_namespace(params.get("namespace"))
        limit = self._parse_limit(params)

        if namespace:
            ingress_items = self._paginate(
                self._k8s.networking_v1.list_namespaced_ingress,
                limit,
                namespace=namespace,
            )
        else:
            ingress_items = self._paginate(
                self._k8s.networking_v1.list_ingress_for_all_namespaces,
                limit,
            )

        results = []
        for ing in ingress_items:
            hosts = [
                r.host
                for r in (ing.spec.rules or [] if ing.spec else [])
                if r.host
            ]
            addresses = []
            if ing.status and ing.status.load_balancer:
                for addr in (ing.status.load_balancer.ingress or []):
                    if addr.ip:
                        addresses.append(addr.ip)
                    elif addr.hostname:
                        addresses.append(addr.hostname)
            results.append(
                {
                    "name": ing.metadata.name,
                    "namespace": ing.metadata.namespace,
                    "class": ing.spec.ingress_class_name if ing.spec else None,
                    "hosts": hosts,
                    "addresses": addresses,
                }
            )
        return results

    def _list_namespaces(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"limit"})
        limit = self._parse_limit(params)
        namespace_items = self._paginate(
            self._k8s.core_v1.list_namespace,
            limit,
        )
        return [
            {
                "name": ns.metadata.name,
                "status": ns.status.phase if ns.status else "Unknown",
            }
            for ns in namespace_items
        ]

    def _list_jobs(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(
            params,
            {"namespace", "page_limit", "continue_token"},
        )
        namespace = validate_k8s_namespace(params.get("namespace"))
        list_method = (
            self._k8s.batch_v1.list_namespaced_job
            if namespace
            else self._k8s.batch_v1.list_job_for_all_namespaces
        )
        kwargs = {"namespace": namespace} if namespace else {}

        return fetch_bounded_invocation(
            lambda **page_kwargs: list_method(**kwargs, **page_kwargs),
            page_limit=params.get("page_limit"),
            continue_token=params.get("continue_token"),
            api_version="batch/v1",
            source="remote",
            request_timeout_seconds=self._timeout,
        ).model_dump(mode="json")

    def _list_cronjobs(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(
            params,
            {"namespace", "page_limit", "continue_token"},
        )
        namespace = validate_k8s_namespace(params.get("namespace"))
        list_method = (
            self._k8s.batch_v1.list_namespaced_cron_job
            if namespace
            else self._k8s.batch_v1.list_cron_job_for_all_namespaces
        )
        kwargs = {"namespace": namespace} if namespace else {}

        return fetch_bounded_invocation(
            lambda **page_kwargs: list_method(**kwargs, **page_kwargs),
            page_limit=params.get("page_limit"),
            continue_token=params.get("continue_token"),
            api_version="batch/v1",
            source="remote",
            request_timeout_seconds=self._timeout,
        ).model_dump(mode="json")

    def _list_pvcs(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(
            params,
            {"namespace", "page_limit", "continue_token"},
        )
        namespace = validate_k8s_namespace(params.get("namespace"))
        list_method = (
            self._k8s.core_v1.list_namespaced_persistent_volume_claim
            if namespace
            else self._k8s.core_v1.list_persistent_volume_claim_for_all_namespaces
        )
        kwargs = {"namespace": namespace} if namespace else {}

        return fetch_bounded_invocation(
            lambda **page_kwargs: list_method(**kwargs, **page_kwargs),
            page_limit=params.get("page_limit"),
            continue_token=params.get("continue_token"),
            api_version="v1",
            source="remote",
            request_timeout_seconds=self._timeout,
        ).model_dump(mode="json")

    def _get_service_endpoints(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(
            params,
            {"namespace", "page_limit", "continue_token"},
        )
        namespace = validate_k8s_namespace(params.get("namespace"))
        if not namespace:
            raise ValueError("namespace is required for get_service_endpoints")

        try:
            return fetch_bounded_invocation(
                lambda **page_kwargs: self._k8s.discovery_v1.list_namespaced_endpoint_slice(
                    namespace=namespace,
                    **page_kwargs,
                ),
                page_limit=params.get("page_limit"),
                continue_token=params.get("continue_token"),
                api_version="discovery.k8s.io/v1",
                source="remote",
                request_timeout_seconds=self._timeout,
                raise_api_exceptions=True,
            ).model_dump(mode="json")
        except ApiException as exc:
            unsupported_api = (
                exc.status in {400, 422}
                and "unsupported api group or version"
                in " ".join(
                    str(value or "")
                    for value in (exc.reason, exc.body)
                ).lower()
            )
            if exc.status != 404 and not unsupported_api:
                raise

        return fetch_bounded_invocation(
            lambda **page_kwargs: self._k8s.core_v1.list_namespaced_endpoints(
                namespace=namespace,
                **page_kwargs,
            ),
            page_limit=params.get("page_limit"),
            continue_token=params.get("continue_token"),
            api_version="v1",
            source="remote",
            request_timeout_seconds=self._timeout,
        ).model_dump(mode="json")

    def _list_hpas(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(
            params,
            {"namespace", "page_limit", "continue_token"},
        )
        namespace = validate_k8s_namespace(params.get("namespace"))
        list_method = (
            self._k8s.autoscaling_v2.list_namespaced_horizontal_pod_autoscaler
            if namespace
            else self._k8s.autoscaling_v2.list_horizontal_pod_autoscaler_for_all_namespaces
        )
        kwargs = {"namespace": namespace} if namespace else {}

        return fetch_bounded_invocation(
            lambda **page_kwargs: list_method(**kwargs, **page_kwargs),
            page_limit=params.get("page_limit"),
            continue_token=params.get("continue_token"),
            api_version="autoscaling/v2",
            source="remote",
            request_timeout_seconds=self._timeout,
        ).model_dump(mode="json")

    def _list_daemonsets(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(
            params,
            {"namespace", "page_limit", "continue_token"},
        )
        namespace = validate_k8s_namespace(params.get("namespace"))
        list_method = (
            self._k8s.apps_v1.list_namespaced_daemon_set
            if namespace
            else self._k8s.apps_v1.list_daemon_set_for_all_namespaces
        )
        kwargs = {"namespace": namespace} if namespace else {}

        return fetch_bounded_invocation(
            lambda **page_kwargs: list_method(**kwargs, **page_kwargs),
            page_limit=params.get("page_limit"),
            continue_token=params.get("continue_token"),
            api_version="apps/v1",
            source="remote",
            request_timeout_seconds=self._timeout,
        ).model_dump(mode="json")

    def _list_statefulsets(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(
            params,
            {"namespace", "page_limit", "continue_token"},
        )
        namespace = validate_k8s_namespace(params.get("namespace"))
        list_method = (
            self._k8s.apps_v1.list_namespaced_stateful_set
            if namespace
            else self._k8s.apps_v1.list_stateful_set_for_all_namespaces
        )
        kwargs = {"namespace": namespace} if namespace else {}

        return fetch_bounded_invocation(
            lambda **page_kwargs: list_method(**kwargs, **page_kwargs),
            page_limit=params.get("page_limit"),
            continue_token=params.get("continue_token"),
            api_version="apps/v1",
            source="remote",
            request_timeout_seconds=self._timeout,
        ).model_dump(mode="json")

    def _get_pod_scheduling_details(self, params: dict[str, Any]) -> dict[str, Any]:
        self._reject_unexpected_params(params, {"pod_name", "namespace"})
        pod_name = validate_k8s_resource_name(str(params.get("pod_name", "")))
        namespace = validate_k8s_namespace(params.get("namespace", "default")) or "default"

        pod = self._k8s.core_v1.read_namespaced_pod(
            name=pod_name,
            namespace=namespace,
            _request_timeout=self._timeout,
        )
        spec = pod.spec
        node_affinity = (
            spec.affinity.node_affinity.to_dict()
            if spec and spec.affinity and spec.affinity.node_affinity
            else None
        )
        return {
            "pod": pod.metadata.name,
            "namespace": pod.metadata.namespace,
            "phase": pod.status.phase if pod.status else "Unknown",
            "node_name": spec.node_name if spec else None,
            "node_selector": (spec.node_selector or {}) if spec else {},
            "node_affinity": node_affinity,
            "tolerations": [
                t.to_dict() for t in (spec.tolerations or [] if spec else [])
            ],
        }

    def _get_node_scheduling_details(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        self._reject_unexpected_params(params, {"limit"})
        limit = self._parse_limit(params)
        node_items = self._paginate(
            self._k8s.core_v1.list_node,
            limit,
        )
        results = []
        for node in node_items:
            ready = any(
                c.type == "Ready" and c.status == "True"
                for c in (node.status.conditions or [] if node.status else [])
            )
            labels = node.metadata.labels or {}
            roles = sorted(
                k.split("/", 1)[1]
                for k in labels
                if k.startswith("node-role.kubernetes.io/")
            )
            node_info = getattr(node.status, "node_info", None)
            results.append(
                {
                    "name": node.metadata.name,
                    "roles": roles or ["<none>"],
                    "kubernetes_version": node_info.kubelet_version if node_info else None,
                    "ready": ready,
                    "labels": labels,
                    "taints": [
                        t.to_dict() for t in (node.spec.taints or [] if node.spec else [])
                    ],
                }
            )
        return results
