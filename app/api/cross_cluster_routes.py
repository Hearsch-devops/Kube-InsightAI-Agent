"""Phase 6: Read-only FastAPI router for Cross-Cluster Intelligence (flag-gated OFF by default).

Security & RBAC:
- Feature flag CROSS_CLUSTER_INTELLIGENCE_ENABLED defaults to False (returns HTTP 503).
- Authenticates strictly via app.auth.get_current_user and app.auth.get_db.
- Authorizes BOTH cluster_a_id and cluster_b_id on every compare call via cluster_registry.
- Aligns ClusterNotFoundError, ClusterAccessDeniedError, and ClusterRevokedError to uniform
  HTTP 404 ("Cluster resource not found.") to prevent cluster UUID enumeration.
- Strictly read-only: zero Kubernetes mutations, zero executor calls, zero DB schema changes.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.auth import get_current_user, get_db
from app.cross_cluster import (
    build_deterministic_explanation,
    collect_cluster_snapshot,
    compare_cluster_snapshots,
    compare_security_policies,
    compare_workload_resources,
    to_canonical_primitive,
)
from app.database import User
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    ClusterValidationError,
    get_cluster,
)

router = APIRouter(prefix="/v1/cross-cluster", tags=["cross-cluster-intelligence"])


def is_cross_cluster_enabled() -> bool:
    """Feature flag defaults strictly to False."""
    return os.getenv("CROSS_CLUSTER_INTELLIGENCE_ENABLED", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _require_enabled() -> None:
    if not is_cross_cluster_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Cross-Cluster Intelligence is disabled by feature flag.",
        )


def _authorize_cluster(db: Session, cluster_id: str, current_user: User) -> str:
    try:
        cluster = get_cluster(db, cluster_id, current_user)
    except ClusterValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cluster resource not found.",
        ) from exc
    return str(cluster.id)


class CrossClusterCompareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cluster_a_id: str = Field(..., min_length=1, max_length=128)
    cluster_b_id: str = Field(..., min_length=1, max_length=128)
    namespace: str | None = Field(default=None, max_length=63)
    include_explanation: bool = Field(default=True)


@router.get("/status")
def cross_cluster_status() -> dict[str, Any]:
    return {
        "enabled": is_cross_cluster_enabled(),
        "read_only": True,
        "autonomous_remediation": False,
        "health_score_enabled": False,
    }


@router.post("/compare")
async def compare_clusters(
    body: CrossClusterCompareRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Compare two authorized clusters via existing cluster_mcp_router (read-only)."""
    _require_enabled()
    # Dual-cluster RBAC gate: caller MUST hold access to BOTH clusters.
    cluster_a_uuid = _authorize_cluster(db, body.cluster_a_id, current_user)
    cluster_b_uuid = _authorize_cluster(db, body.cluster_b_id, current_user)

    if cluster_a_uuid == cluster_b_uuid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Choose two distinct clusters to compare.",
        )

    snap_a = await collect_cluster_snapshot(
        db,
        cluster_id=cluster_a_uuid,
        current_user=current_user,
        namespace=body.namespace,
    )
    snap_b = await collect_cluster_snapshot(
        db,
        cluster_id=cluster_b_uuid,
        current_user=current_user,
        namespace=body.namespace,
    )

    comparison = compare_cluster_snapshots(snap_a, snap_b)
    resource_diff = compare_workload_resources(snap_a, snap_b)
    security_diff = compare_security_policies(snap_a, snap_b)

    payload: dict[str, Any] = {
        "comparison": to_canonical_primitive(comparison),
        "resource_diff": to_canonical_primitive(resource_diff),
        "security_diff": to_canonical_primitive(security_diff),
        "read_only": True,
        "autonomous_remediation": False,
    }
    if body.include_explanation:
        explanation = build_deterministic_explanation(
            comparison,
            resource_result=resource_diff,
            security_result=security_diff,
        )
        payload["explanation"] = to_canonical_primitive(explanation)

    return payload
