"""Read-only specialist adapter factories reusing existing MCP/Prometheus interfaces.

Design constraints:
- Zero new Kubernetes clients or duplicate Prometheus adapters.
- Strictly read-only: only invokes allowlisted operations through
  `app.services.cluster_mcp_router.route_mcp_operation`.
- Never fabricates evidence when an adapter or live session is unavailable;
  returns an explicit unavailable/partial finding instead.
- All text passes through `redact_sensitive_text` / `fence_untrusted_text`.
- Structured list responses emit per-resource findings with UID, namespace,
  mcp_operation, and deterministic claim_key/claim_polarity for conflict detection.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

from app.ai_evolution.multi_agent.contracts import (
    EvidenceKind,
    InvestigationRequest,
    fence_untrusted_text,
    redact_sensitive_text,
)
from app.ai_evolution.multi_agent.specialists import AdapterFn

_OPERATION_LIST_KEYS = {
    "list_pods": ("pods", "items", "Pod"),
    "list_events": ("events", "items", "Event"),
    "list_services": ("services", "items", "Service"),
    "list_deployments": ("deployments", "items", "Deployment"),
    "get_pod_logs": ("logs", "items", "PodLog"),
    "get_pod_metrics": ("metrics", "items", "PodMetrics"),
    "list_ingresses": ("ingresses", "items", "Ingress"),
    "get_service_endpoints": ("endpoints", "items", "Endpoints"),
}


def _unavailable_finding(request: InvestigationRequest, source: str, reason: str) -> list[dict[str, Any]]:
    return [
        {
            "cluster_id": request.cluster_id,
            "namespace": request.namespace,
            "category": "adapter_status",
            "severity": "info",
            "description": redact_sensitive_text(f"Evidence unavailable from {source}: {reason}"),
            "evidence_kind": EvidenceKind.OBSERVED_FACT.value,
            "source": source,
            "evidence_refs": [f"{source}:unavailable"],
            "confidence": 0.0,
            "freshness": "unavailable",
            "limitations": reason,
            "missing_evidence": (f"{source}:unavailable",),
        }
    ]


def _extract_structured_items(raw: dict[str, Any], operation: str) -> tuple[list[dict[str, Any]], str]:
    primary_key, fallback_key, default_kind = _OPERATION_LIST_KEYS.get(operation, ("items", "items", ""))
    for key in (primary_key, fallback_key, "result"):
        val = raw.get(key)
        if isinstance(val, list) and all(isinstance(x, dict) for x in val):
            return val, default_kind
    return [], default_kind


def _derive_claim_and_severity(operation: str, item: dict[str, Any]) -> tuple[str, str, str]:
    """Return (severity, claim_key, claim_polarity) deterministically from structured K8s item."""
    if operation == "list_pods":
        phase = str(item.get("phase") or item.get("status") or "").lower()
        restarts = int(item.get("restarts") or item.get("restart_count") or 0)
        if phase in {"failed", "crashloopbackoff", "unknown"} or restarts >= 3:
            return "high", "workload_health", "degraded"
        if phase == "pending" or restarts > 0:
            return "warning", "workload_health", "degraded"
        if phase == "running":
            return "info", "workload_health", "healthy"
        return "info", "", ""
    if operation == "list_events":
        etype = str(item.get("type") or "").lower()
        reason = str(item.get("reason") or "")
        if etype == "warning" or reason.lower() in {"backoff", "failed", "oomkilling", "unhealthy"}:
            return "warning", "event_health", "degraded"
        return "info", "event_health", "healthy"
    if operation == "list_deployments":
        desired = item.get("replicas")
        ready = item.get("ready_replicas")
        if desired is not None and ready is not None:
            if int(ready) < int(desired):
                return "high", "workload_health", "degraded"
            return "info", "workload_health", "healthy"
        return "info", "", ""
    return "info", "", ""


def build_readonly_mcp_adapter(
    *,
    operation: str,
    source_name: str,
    route_fn: Callable[..., Any] | None = None,
    session_factory: Callable[[], Any] | None = None,
    current_user: Any = None,
    timeout_seconds: int = 10,
) -> AdapterFn:
    """Wrap cluster_mcp_router.route_mcp_operation with a per-task DB session."""

    def _adapter(request: InvestigationRequest) -> list[dict[str, Any]]:
        if route_fn is None or session_factory is None or current_user is None:
            return _unavailable_finding(request, source_name, "Live MCP router context not injected.")
        task_db = None
        try:
            # Dedicated session per worker thread prevents sharing the request Session.
            task_db = session_factory()
            coro = route_fn(
                task_db,
                cluster_id=request.cluster_id,
                operation=operation,
                parameters={
                    "namespace": request.namespace,
                    "workload": request.workload,
                },
                current_user=current_user,
                timeout_seconds=max(1, min(int(timeout_seconds), 30)),
            )
            raw = asyncio.run(coro) if asyncio.iscoroutine(coro) else coro
        except Exception as exc:  # noqa: BLE001
            return _unavailable_finding(request, source_name, f"{type(exc).__name__}: {exc}")
        finally:
            if task_db is not None:
                try:
                    task_db.close()
                except Exception:  # noqa: BLE001
                    pass

        if not isinstance(raw, dict):
            return _unavailable_finding(request, source_name, "Empty or unsupported MCP response.")

        structured_items, default_kind = _extract_structured_items(raw, operation)
        if structured_items:
            findings: list[dict[str, Any]] = []
            for idx, item in enumerate(structured_items[:25]):
                item_ns = str(item.get("namespace") or request.namespace)
                item_name = str(item.get("name") or item.get("resource_name") or f"item-{idx}")
                item_kind = str(item.get("kind") or default_kind)
                item_uid = item.get("uid") or item.get("resource_uid")
                severity, claim_key, claim_polarity = _derive_claim_and_severity(operation, item)
                raw_desc = str(item.get("message") or item.get("summary") or item)
                fenced_desc = fence_untrusted_text(raw_desc, source=f"{source_name}:{operation}", max_chars=1500)
                ref = f"{source_name}:{operation}:{item_ns}/{item_name}"
                if item_uid:
                    ref = f"{ref}@{item_uid}"
                findings.append(
                    {
                        "cluster_id": str(item.get("cluster_id") or request.cluster_id),
                        "namespace": item_ns,
                        "resource_kind": item_kind,
                        "resource_name": item_name,
                        "resource_uid": str(item_uid) if item_uid else None,
                        "mcp_operation": operation,
                        "category": operation,
                        "severity": severity,
                        "description": fenced_desc,
                        "evidence_kind": EvidenceKind.OBSERVED_FACT.value,
                        "source": source_name,
                        "evidence_refs": [ref],
                        "observed_facts": (fenced_desc,),
                        "confidence": 0.9 if item_uid else 0.75,
                        "freshness": "fresh",
                        "claim_key": claim_key,
                        "claim_polarity": claim_polarity,
                    }
                )
            return findings

        summary = fence_untrusted_text(
            str(raw.get("summary") or raw.get("result") or raw),
            source=f"{source_name}:{operation}",
            max_chars=1500,
        )
        return [
            {
                "cluster_id": request.cluster_id,
                "namespace": request.namespace,
                "resource_kind": default_kind,
                "resource_name": request.workload,
                "mcp_operation": operation,
                "category": operation,
                "severity": str(raw.get("severity", "info")),
                "description": summary,
                "evidence_kind": EvidenceKind.OBSERVED_FACT.value,
                "source": source_name,
                "evidence_refs": [f"{source_name}:{operation}:{request.namespace}/{request.workload}"],
                "observed_facts": (summary,),
                "confidence": 0.6,
                "freshness": "fresh",
            }
        ]

    return _adapter


def build_composite_readonly_adapter(adapters: list[AdapterFn] | tuple[AdapterFn, ...]) -> AdapterFn:
    """Combine multiple read-only adapters for one specialist (partial failures stay visible)."""

    def _composite(request: InvestigationRequest) -> list[dict[str, Any]]:
        combined: list[dict[str, Any]] = []
        for fn in adapters:
            combined.extend(list(fn(request) or []))
        return combined

    return _composite
