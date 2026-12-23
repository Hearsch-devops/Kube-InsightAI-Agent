"""Read-only specialist adapter factories reusing existing MCP/Prometheus interfaces.

Design constraints:
- Zero new Kubernetes clients or duplicate Prometheus adapters.
- Strictly read-only: only invokes allowlisted operations through
  `app.services.cluster_mcp_router.route_mcp_operation`.
- Never fabricates evidence when an adapter or live session is unavailable;
  returns an explicit unavailable/partial finding instead.
- All text passes through `redact_sensitive_text`.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable

from app.ai_evolution.multi_agent.contracts import (
    EvidenceKind,
    InvestigationRequest,
    redact_sensitive_text,
)
from app.ai_evolution.multi_agent.specialists import AdapterFn


def _unavailable_finding(request: InvestigationRequest, source: str, reason: str) -> list[dict[str, Any]]:
    return [
        {
            "cluster_id": request.cluster_id,
            "category": "adapter_status",
            "severity": "info",
            "description": redact_sensitive_text(f"Evidence unavailable from {source}: {reason}"),
            "evidence_kind": EvidenceKind.OBSERVED_FACT.value,
            "source": source,
            "evidence_refs": [f"{source}:unavailable"],
            "confidence": 0.0,
            "freshness": "unavailable",
            "limitations": reason,
        }
    ]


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

        summary = redact_sensitive_text(str(raw.get("summary") or raw.get("result") or raw)[:1500])
        return [
            {
                "cluster_id": request.cluster_id,
                "category": operation,
                "severity": str(raw.get("severity", "info")),
                "description": summary,
                "evidence_kind": EvidenceKind.OBSERVED_FACT.value,
                "source": source_name,
                "evidence_refs": [f"{source_name}:{operation}:{request.namespace}/{request.workload}"],
                "confidence": 0.85,
                "freshness": "fresh",
            }
        ]

    return _adapter
