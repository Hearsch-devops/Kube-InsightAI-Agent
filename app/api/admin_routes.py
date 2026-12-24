

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import get_db, hash_password, require_roles
from app.database import (
    AuditEvent,
    Cluster,
    InvestigationHistory,
    User,
    UserClusterBinding,
)
from app.services.cluster_registry import get_user_cluster_ids


router = APIRouter(prefix="/admin", tags=["Admin"])

RoleName = Literal["admin", "approver", "user"]


class ClusterBindingInput(BaseModel):
    cluster_id: str = Field(min_length=1)
    role: RoleName = "user"


class ClusterBindingResponse(BaseModel):
    cluster_id: str
    cluster_name: str
    connection_method: str
    role: str


class UpdateUserClustersRequest(BaseModel):
    bindings: list[ClusterBindingInput] = Field(default_factory=list)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)
    role: RoleName = "user"
    cluster_bindings: list[ClusterBindingInput] = Field(default_factory=list)


class ChangeRoleRequest(BaseModel):
    role: RoleName


class ChangeStatusRequest(BaseModel):
    is_active: bool


class ResetPasswordRequest(BaseModel):
    new_password: str = Field(min_length=12, max_length=128)


class UserResponse(BaseModel):
    id: int
    username: str
    role: str
    is_active: bool
    cluster_bindings: list[ClusterBindingResponse] = Field(default_factory=list)


def _fetch_user_bindings_map(
    db: Session,
    user_ids: list[int],
) -> dict[int, list[ClusterBindingResponse]]:
    if not user_ids:
        return {}
    rows = db.execute(
        select(
            UserClusterBinding.user_id,
            UserClusterBinding.cluster_id,
            UserClusterBinding.role,
            Cluster.name,
            Cluster.connection_method,
        )
        .join(Cluster, Cluster.id == UserClusterBinding.cluster_id)
        .where(UserClusterBinding.user_id.in_(user_ids))
        .order_by(Cluster.connection_method.desc(), Cluster.name.asc())
    ).all()
    mapping: dict[int, list[ClusterBindingResponse]] = {}
    for uid, cid, role, cname, cmethod in rows:
        mapping.setdefault(uid, []).append(
            ClusterBindingResponse(
                cluster_id=str(cid),
                cluster_name=cname,
                connection_method=cmethod,
                role=role,
            )
        )
    return mapping


def _resolve_binding_inputs(
    db: Session,
    inputs: list[ClusterBindingInput],
) -> list[tuple[uuid.UUID, str]]:
    resolved: dict[uuid.UUID, str] = {}
    for item in inputs:
        raw = item.cluster_id.strip()
        if raw.lower() == "local":
            cluster = db.scalar(
                select(Cluster).where(Cluster.connection_method == "local").limit(1)
            )
        else:
            try:
                cid = uuid.UUID(raw)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid cluster_id '{raw}'.",
                ) from exc
            cluster = db.get(Cluster, cid)
        if cluster is None or cluster.status == "revoked" or cluster.revoked_at is not None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Cluster '{raw}' not found or revoked.",
            )
        resolved[cluster.id] = item.role
    return list(resolved.items())


def user_response(
    user: User,
    db: Session | None = None,
    bindings: list[ClusterBindingResponse] | None = None,
) -> UserResponse:
    if bindings is None and db is not None:
        bindings = _fetch_user_bindings_map(db, [user.id]).get(user.id, [])
    return UserResponse(
        id=user.id,
        username=user.username,
        role=user.role,
        is_active=user.is_active,
        cluster_bindings=bindings or [],
    )

def record_audit(
    db: Session,
    actor: str,
    event_type: str,
    details: dict,
) -> None:
    db.add(
        AuditEvent(
            actor=actor,
            event_type=event_type,
            details=details,
        )
    )

@router.post("/users", response_model=UserResponse, status_code=201)
def create_user(
    payload: CreateUserRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    username = payload.username.strip()

    existing = db.scalar(
        select(User).where(User.username == username)
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )

    user = User(
        username=username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )

    try:
        db.add(user)
        db.flush()

        resolved_bindings = _resolve_binding_inputs(db, payload.cluster_bindings)
        for cluster_uuid, binding_role in resolved_bindings:
            db.add(
                UserClusterBinding(
                    user_id=user.id,
                    cluster_id=cluster_uuid,
                    role=binding_role,
                    assigned_by=current_user.id,
                )
            )

        record_audit(
            db,
            current_user.username,
            "user_created",
            {
                "user_id": user.id,
                "username": user.username,
                "role": user.role,
                "cluster_bindings": [
                    {"cluster_id": str(cid), "role": brole}
                    for cid, brole in resolved_bindings
                ],
            },
        )
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )

    return user_response(user, db=db)

@router.get("/users", response_model=list[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    users = db.scalars(select(User).order_by(User.id)).all()
    bindings_map = _fetch_user_bindings_map(db, [u.id for u in users])
    return [
        user_response(user, bindings=bindings_map.get(user.id, []))
        for user in users
    ]

@router.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    if user.id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You cannot delete your own account",
        )

    # Protect the last active administrator.
    if user.role == "admin" and user.is_active:
        active_admin_count = db.scalar(
            select(func.count())
            .select_from(User)
            .where(
                User.role == "admin",
                User.is_active.is_(True),
            )
        )

        if active_admin_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot delete the last active administrator",
            )

    # Preserve investigation history rather than deleting it implicitly.
    history_count = db.scalar(
        select(func.count())
        .select_from(InvestigationHistory)
        .where(InvestigationHistory.user_id == user.id)
    )

    if history_count:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "This user has investigation history. "
                "Deactivate the account instead to preserve its records."
            ),
        )

    deleted_user = {
        "user_id": user.id,
        "username": user.username,
        "role": user.role,
    }

    try:
        record_audit(
            db,
            current_user.username,
            "user_deleted",
            deleted_user,
        )
        db.delete(user)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {
        "message": "User deleted successfully",
        **deleted_user,
    }

@router.put("/users/{user_id}/password")
def reset_user_password(
    user_id: int,
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    try:
        user.password_hash = hash_password(payload.new_password)
        user.token_version = int(getattr(user, "token_version", 1) or 1) + 1

        record_audit(
            db,
            current_user.username,
            "user_password_reset",
            {
                "user_id": user.id,
                "username": user.username,
            },
        )

        db.commit()

    except Exception:
        db.rollback()
        raise

    return {
        "message": f"Password updated successfully for {user.username}",
    }

@router.patch("/users/{user_id}/role", response_model=UserResponse)
def change_user_role(
    user_id: int,
    payload: ChangeRoleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    if user.role == "admin" and payload.role != "admin" and user.is_active:
        active_admins = db.scalars(
            select(User).where(User.role == "admin", User.is_active.is_(True))
        ).all()
        if len(active_admins) <= 1:
            raise HTTPException(
                status_code=409,
                detail="Cannot demote the last active administrator",
            )

    old_role = user.role
    user.role = payload.role
    if old_role != payload.role:
        user.token_version = int(getattr(user, "token_version", 1) or 1) + 1

    record_audit(
        db,
        current_user.username,
        "user_role_changed",
        {"user_id": user.id, "old_role": old_role, "new_role": user.role},
    )
    db.commit()
    db.refresh(user)
    return user_response(user, db=db)

@router.patch("/users/{user_id}/status", response_model=UserResponse)
def change_user_status(
    user_id: int,
    payload: ChangeStatusRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    if user.id == current_user.id and not payload.is_active:
        raise HTTPException(
            status_code=409,
            detail="You cannot deactivate your own account",
        )

    if user.role == "admin" and user.is_active and not payload.is_active:
        active_admins = db.scalars(
            select(User).where(User.role == "admin", User.is_active.is_(True))
        ).all()
        if len(active_admins) <= 1:
            raise HTTPException(
                status_code=409,
                detail="Cannot deactivate the last active administrator",
            )

    old_status = user.is_active
    user.is_active = payload.is_active
    if old_status and not payload.is_active:
        user.token_version = int(getattr(user, "token_version", 1) or 1) + 1

    record_audit(
        db,
        current_user.username,
        "user_status_changed",
        {
            "user_id": user.id,
            "old_is_active": old_status,
            "new_is_active": user.is_active,
        },
    )
    db.commit()
    db.refresh(user)
    return user_response(user, db=db)

@router.get("/clusters")
def list_all_clusters_for_admin(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    del current_user
    clusters = db.scalars(
        select(Cluster)
        .where(Cluster.status != "revoked", Cluster.revoked_at.is_(None))
        .order_by((Cluster.connection_method == "local").desc(), Cluster.name.asc())
    ).all()
    return [
        {
            "id": str(c.id),
            "name": c.name,
            "connection_method": c.connection_method,
            "status": c.status,
        }
        for c in clusters
    ]


@router.put("/users/{user_id}/clusters", response_model=UserResponse)
def update_user_clusters(
    user_id: int,
    payload: UpdateUserClustersRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    resolved_bindings = _resolve_binding_inputs(db, payload.bindings)
    old_bindings = _fetch_user_bindings_map(db, [user.id]).get(user.id, [])

    db.execute(
        delete(UserClusterBinding).where(UserClusterBinding.user_id == user.id)
    )
    for cluster_uuid, binding_role in resolved_bindings:
        db.add(
            UserClusterBinding(
                user_id=user.id,
                cluster_id=cluster_uuid,
                role=binding_role,
                assigned_by=current_user.id,
            )
        )

    record_audit(
        db,
        current_user.username,
        "user_clusters_updated",
        {
            "user_id": user.id,
            "username": user.username,
            "old_bindings": [
                {"cluster_id": b.cluster_id, "role": b.role}
                for b in old_bindings
            ],
            "new_bindings": [
                {"cluster_id": str(cid), "role": brole}
                for cid, brole in resolved_bindings
            ],
        },
    )
    db.commit()
    db.refresh(user)
    return user_response(user, db=db)


@router.get("/audit")
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "approver")),
):
    stmt = select(AuditEvent)
    if current_user.role != "admin":
        allowed_cids = get_user_cluster_ids(db, current_user)
        if not allowed_cids:
            return {"items": [], "limit": limit, "offset": offset}
        stmt = stmt.where(AuditEvent.cluster_id.in_(allowed_cids))

    events = db.scalars(
        stmt.order_by(
            AuditEvent.created_at.desc(),
            AuditEvent.id.desc(),
        )
        .offset(offset)
        .limit(limit)
    ).all()

    return {
        "items": [
            {
                "id": event.id,
                "cluster_id": str(event.cluster_id) if event.cluster_id is not None else None,
                "proposal_id": event.proposal_id,
                "actor": event.actor,
                "event_type": event.event_type,
                "details": event.details,
                "created_at": event.created_at.isoformat(),
            }
            for event in events
        ],
        "limit": limit,
        "offset": offset,
    }
