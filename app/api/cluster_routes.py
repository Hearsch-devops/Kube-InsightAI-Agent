import os
import shlex
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.auth import get_current_user, get_db, require_roles
from app.database import Cluster, User
from app.db_identities import (
    DatabaseIdentityError,
    central_agent_session,
    enrollment_admin_session,
)
from app.services.certificate_authority import (
    CAConfigurationError,
    CSRValidationError,
)
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterConflictError,
    ClusterNotFoundError,
    ClusterRevokedError,
    ClusterValidationError,
    DEFAULT_TOKEN_TTL_SECONDS,
    create_cluster,
    generate_registration_token,
    get_cluster,
    get_enrollment_status,
    list_clusters,
    revoke_cluster,
)
from app.services.agent_connection_manager import agent_connection_manager

from app.services.enrollment_service import (
    EnrollmentAuthError,
    EnrollmentConflictError,
    enroll_remote_agent,
    get_public_platform_url,
)

router = APIRouter(prefix="/clusters", tags=["Clusters"])

# Simple single-process sliding-window rate limiter for failed enrollment attempts.
# For multi-replica deployments, enforce rate limiting at the ingress/gateway or Redis.
_ENROLL_RATE_LIMIT_LOCK = threading.Lock()
_ENROLL_FAILURE_TIMESTAMPS: dict[str, deque[float]] = defaultdict(deque)


def _rate_limit_config() -> tuple[int, int]:
    max_attempts = int(os.getenv("ENROLLMENT_RATE_LIMIT_MAX_ATTEMPTS", "10"))
    window_seconds = int(os.getenv("ENROLLMENT_RATE_LIMIT_WINDOW_SECONDS", "300"))
    return max(1, max_attempts), max(1, window_seconds)


def _check_enroll_rate_limit(client_key: str) -> None:
    max_attempts, window_seconds = _rate_limit_config()
    now = time.monotonic()
    cutoff = now - window_seconds
    with _ENROLL_RATE_LIMIT_LOCK:
        bucket = _ENROLL_FAILURE_TIMESTAMPS[client_key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed enrollment attempts. Try again later.",
            )


def _record_enroll_failure(client_key: str) -> None:
    _, window_seconds = _rate_limit_config()
    now = time.monotonic()
    cutoff = now - window_seconds
    with _ENROLL_RATE_LIMIT_LOCK:
        bucket = _ENROLL_FAILURE_TIMESTAMPS[client_key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        bucket.append(now)


def reset_enrollment_rate_limiter() -> None:
    """Clear in-memory rate-limit counters (intended for unit tests)."""
    with _ENROLL_RATE_LIMIT_LOCK:
        _ENROLL_FAILURE_TIMESTAMPS.clear()


def _build_installation_info() -> dict:
    base_url = get_public_platform_url()
    if base_url:
        command = f"curl -fsSL {shlex.quote(base_url + '/install-agent.sh')} | sudo bash"
    else:
        command = "curl -fsSL https://<YOUR_PUBLIC_PLATFORM_URL>/install-agent.sh | sudo bash"
    return {
        "command": command,
        "instructions": (
            "Run this command on the target Kubernetes administration server. "
            "When prompted, enter the one-time enrollment token via hidden input."
        ),
    }


def _serialize_cluster(cluster: Cluster) -> dict:
    return {
        "id": str(cluster.id),
        "name": cluster.name,
        "description": cluster.description,
        "connection_method": cluster.connection_method,
        "status": cluster.status,
        "kubernetes_version": cluster.kubernetes_version,
        "created_at": cluster.created_at.isoformat() if cluster.created_at else None,
        "updated_at": cluster.updated_at.isoformat() if cluster.updated_at else None,
        "last_seen_at": cluster.last_seen_at.isoformat() if cluster.last_seen_at else None,
        "revoked_at": cluster.revoked_at.isoformat() if cluster.revoked_at else None,
    }


class RegisterClusterRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    connection_method: Literal["agent"] = "agent"


class ClusterEnrollmentRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1, max_length=64)
    enrollment_token: str = Field(..., min_length=16, max_length=256)
    agent_id: str = Field(..., min_length=1, max_length=64)
    public_key: str = Field(..., min_length=32, max_length=16384)
    csr: str = Field(..., min_length=32, max_length=16384)
    agent_version: str | None = Field(default=None, max_length=50)


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_cluster(
    payload: RegisterClusterRequest,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(require_roles("admin"))],
):
    try:
        # Validate installer configuration before creating any database rows.
        get_public_platform_url()

        cluster = create_cluster(
            db,
            name=payload.name,
            description=payload.description,
            connection_method=payload.connection_method,
            created_by=current_user.id,
            commit=False,
        )
        token = generate_registration_token(
            db,
            cluster.id,
            created_by=current_user.id,
            ttl_seconds=DEFAULT_TOKEN_TTL_SECONDS,
            commit=False,
        )

        # Cluster, registration token, and both audit events commit together.
        db.commit()
        db.refresh(cluster)

    except ClusterConflictError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except ClusterValidationError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ClusterAccessDeniedError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except CAConfigurationError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cluster registration conflicted with an existing record.",
        ) from exc

    expires_at = datetime.now(timezone.utc) + timedelta(seconds=DEFAULT_TOKEN_TTL_SECONDS)
    return {
        "success": True,
        "cluster": _serialize_cluster(cluster),
        "enrollment": {
            "token": token,
            "expires_at": expires_at.isoformat(),
            "expires_in_seconds": DEFAULT_TOKEN_TTL_SECONDS,
        },
        "installation": _build_installation_info(),
    }


@router.post("/{cluster_id}/enrollment-token")
def regenerate_enrollment_token(
    cluster_id: str,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(require_roles("admin"))],
):
    try:
        # Validate installer configuration before revoking or issuing tokens.
        get_public_platform_url()

        token = generate_registration_token(
            db,
            cluster_id,
            created_by=current_user.id,
            ttl_seconds=DEFAULT_TOKEN_TTL_SECONDS,
        )
        cluster = get_cluster(db, cluster_id, current_user)
    except CAConfigurationError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )
    except ClusterNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ClusterRevokedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except ClusterValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ClusterAccessDeniedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    expires_at = datetime.now(timezone.utc) + timedelta(seconds=DEFAULT_TOKEN_TTL_SECONDS)
    return {
        "success": True,
        "cluster_id": str(cluster.id),
        "enrollment": {
            "token": token,
            "expires_at": expires_at.isoformat(),
            "expires_in_seconds": DEFAULT_TOKEN_TTL_SECONDS,
        },
        "installation": _build_installation_info(),
    }


@router.get("")
def list_authorized_clusters(
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    try:
        clusters = list_clusters(db, current_user)
    except ClusterAccessDeniedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    return {
        "success": True,
        "clusters": [_serialize_cluster(c) for c in clusters],
    }


@router.post("/enroll")
def enroll_agent(
    payload: ClusterEnrollmentRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
):
    client_ip = request.client.host if request.client else "unknown"
    _check_enroll_rate_limit(client_ip)

    try:
        result = enroll_remote_agent(
            db,
            cluster_id=payload.cluster_id,
            enrollment_token=payload.enrollment_token,
            agent_id=payload.agent_id,
            public_key_pem=payload.public_key,
            csr_pem=payload.csr,
            agent_version=payload.agent_version,
            remote_addr=client_ip,
        )
    except EnrollmentAuthError as exc:
        _record_enroll_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        )
    except CSRValidationError as exc:
        _record_enroll_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except EnrollmentConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except CAConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )

    return {
        "success": True,
        "cluster_id": result.cluster_id,
        "agent_id": result.agent_id,
        "cluster_status": result.cluster_status,
        "certificate": result.client_certificate_pem,
        "ca_certificate": result.ca_certificate_pem,
        "certificate_serial": result.certificate_serial,
        "certificate_expires_at": result.certificate_expires_at.isoformat(),
        "connection": {
            "platform_url": result.platform_url or None,
        },
    }


@router.get("/{cluster_id}")
def get_cluster_details(
    cluster_id: str,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    try:
        cluster = get_cluster(db, cluster_id, current_user)
    except ClusterNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ClusterRevokedError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ClusterValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ClusterAccessDeniedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    return {
        "success": True,
        "cluster": _serialize_cluster(cluster),
    }


@router.get("/{cluster_id}/enrollment-status")
def cluster_enrollment_status(
    cluster_id: str,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    try:
        info = get_enrollment_status(db, cluster_id, current_user)
    except ClusterNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ClusterRevokedError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ClusterValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ClusterAccessDeniedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    return {
        "success": True,
        "enrollment_status": info,
    }


@router.post("/{cluster_id}/revoke")
async def revoke_remote_cluster(
    cluster_id: str,
    current_user: Annotated[User, Depends(require_roles("admin"))],
):
    # Authoritative revocation runs exclusively under svc_enrollment_admin.
    # Never falls back to get_db() / kube_insightai_app.
    try:
        with enrollment_admin_session() as admin_db:
            cluster = revoke_cluster(admin_db, cluster_id, current_user)
    except DatabaseIdentityError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    except ClusterNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except ClusterValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ClusterAccessDeniedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    # Database revocation commits before the live agent session is invalidated.
    # Connection teardown uses svc_central_agent exclusively when configured.
    try:
        with central_agent_session() as agent_db:
            await agent_connection_manager.disconnect(
                db=agent_db,
                cluster_id=cluster.id,
                reason="revoked",
            )
    except DatabaseIdentityError:
        await agent_connection_manager.disconnect(
            db=None,
            cluster_id=cluster.id,
            reason="revoked",
        )

    return {
        "success": True,
        "cluster": _serialize_cluster(cluster),
    }
