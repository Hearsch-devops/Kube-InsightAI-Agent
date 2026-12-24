import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import (
    AuditEvent,
    Cluster,
    ClusterAgentCredential,
    ClusterConnection,
    ClusterRegistrationToken,
    User,
    UserClusterBinding,
    VALID_CLUSTER_STATUSES,
    utc_now,
)

LOCAL_CLUSTER_IDENTIFIER = "local"
LOCAL_CLUSTER_NAME = "Local Cluster"
DEFAULT_TOKEN_TTL_SECONDS = 900


class ClusterRegistryError(Exception):
    """Base exception for cluster registry operations."""


class ClusterNotFoundError(ClusterRegistryError):
    """Raised when a target cluster does not exist."""


class ClusterRevokedError(ClusterRegistryError):
    """Raised when attempting operational access to a revoked cluster."""


class ClusterValidationError(ClusterRegistryError):
    """Raised when cluster input or state transition is invalid."""


class ClusterConflictError(ClusterRegistryError):
    """Raised when a cluster name or uniqueness constraint conflicts."""


class ClusterAccessDeniedError(ClusterRegistryError):
    """Raised when a user lacks permission to access or mutate a cluster."""


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_registration_token(plaintext_token: str) -> str:
    """Compute a one-way SHA-256 hex digest of a registration token."""
    return hashlib.sha256(plaintext_token.encode("utf-8")).hexdigest()


def ensure_local_cluster(db: Session) -> Cluster:
    """Create or retrieve the singleton Local Cluster safely and idempotently."""
    existing = db.scalar(
        select(Cluster).where(Cluster.connection_method == "local")
    )
    if existing is not None:
        return existing

    now = utc_now()
    local_cluster = Cluster(
        id=uuid.uuid4(),
        name=LOCAL_CLUSTER_NAME,
        description="In-cluster Kubernetes environment hosting Kube-InsightAI",
        connection_method="local",
        status="connected",
        created_by=None,
        created_at=now,
        updated_at=now,
        last_seen_at=now,
        revoked_at=None,
    )

    try:
        db.add(local_cluster)
        db.flush()
        db.add(
            ClusterConnection(
                id=uuid.uuid4(),
                cluster_id=local_cluster.id,
                agent_id=None,
                connection_status="connected",
                connected_at=now,
                last_heartbeat_at=now,
                connection_metadata={"mode": "in_cluster"},
            )
        )
        db.commit()
        db.refresh(local_cluster)
        return local_cluster
    except IntegrityError:
        db.rollback()
        existing = db.scalar(
            select(Cluster).where(Cluster.connection_method == "local")
        )
        if existing is not None:
            return existing
        raise


def resolve_cluster_id(
    db: Session, cluster_id: str | uuid.UUID
) -> uuid.UUID:
    """Resolve 'local' or a UUID string/object to an active Cluster UUID."""
    if isinstance(cluster_id, uuid.UUID):
        target_uuid = cluster_id
    elif isinstance(cluster_id, str):
        raw = cluster_id.strip()
        if not raw:
            raise ClusterValidationError("Cluster identifier cannot be empty.")
        if raw.lower() == LOCAL_CLUSTER_IDENTIFIER:
            local = db.scalar(
                select(Cluster).where(Cluster.connection_method == "local")
            )
            if local is None:
                raise ClusterNotFoundError("Local Cluster is not registered.")
            if local.status == "revoked" or local.revoked_at is not None:
                raise ClusterRevokedError("Local Cluster is revoked.")
            return local.id
        try:
            target_uuid = uuid.UUID(raw)
        except ValueError as exc:
            raise ClusterValidationError(
                f"Invalid cluster identifier: '{cluster_id}'."
            ) from exc
    else:
        raise ClusterValidationError("Invalid cluster identifier type.")

    cluster = db.get(Cluster, target_uuid)
    if cluster is None:
        raise ClusterNotFoundError(f"Cluster '{target_uuid}' not found.")
    if cluster.status == "revoked" or cluster.revoked_at is not None:
        raise ClusterRevokedError(f"Cluster '{target_uuid}' has been revoked.")

    return cluster.id


def get_user_cluster_role(
    db: Session,
    user: User,
    cluster_id: str | uuid.UUID,
) -> str | None:
    """Return the user's explicit role on a single cluster, or None if unbound."""
    if not user.is_active:
        return None
    try:
        resolved_uuid = resolve_cluster_id(db, cluster_id)
    except (ClusterNotFoundError, ClusterRevokedError, ClusterValidationError):
        return None
    binding = db.scalar(
        select(UserClusterBinding).where(
            UserClusterBinding.user_id == user.id,
            UserClusterBinding.cluster_id == resolved_uuid,
        )
    )
    if binding is None:
        return None
    return binding.role


def get_user_cluster_ids(db: Session, user: User) -> list[uuid.UUID]:
    """Return all cluster UUIDs explicitly bound to an active user."""
    if not user.is_active:
        return []
    return list(
        db.scalars(
            select(UserClusterBinding.cluster_id).where(
                UserClusterBinding.user_id == user.id
            )
        ).all()
    )


def require_cluster_role(
    db: Session,
    user: User,
    cluster_id: str | uuid.UUID,
    allowed_roles: tuple[str, ...],
) -> tuple[Cluster, str]:
    """Verify user has one of allowed_roles on the exact target cluster."""
    cluster = get_cluster(db, cluster_id, user)
    role = get_user_cluster_role(db, user, cluster.id)
    if role not in allowed_roles:
        raise ClusterAccessDeniedError(
            "You do not have the required role on this cluster."
        )
    return cluster, role


def _user_can_access_cluster(
    user: User,
    cluster: Cluster,
    db: Session | None = None,
) -> bool:
    """Strict per-cluster RBAC backed by user_cluster_bindings.

    Every user (including approvers and admins) must hold an explicit binding row
    for the target cluster. No automatic Local Cluster or cross-cluster fallback.
    """
    if not user.is_active:
        return False
    if db is None:
        return False
    binding = db.scalar(
        select(UserClusterBinding.id).where(
            UserClusterBinding.user_id == user.id,
            UserClusterBinding.cluster_id == cluster.id,
        )
    )
    return binding is not None


def create_cluster(
    db: Session,
    *,
    name: str,
    description: str | None = None,
    connection_method: str = "agent",
    created_by: int,
    commit: bool = True,
) -> Cluster:
    """Register a new remote cluster with connection_method='agent' and status='pending'."""
    clean_name = name.strip()
    if not clean_name or len(clean_name) > 100:
        raise ClusterValidationError(
            "Cluster name must be between 1 and 100 characters."
        )

    if description is not None:
        clean_description = description.strip()
        if len(clean_description) > 500:
            raise ClusterValidationError(
                "Cluster description cannot exceed 500 characters."
            )
    else:
        clean_description = None

    if connection_method != "agent":
        raise ClusterValidationError(
            "Remote cluster registration only supports connection_method='agent'."
        )

    creator = db.get(User, created_by)
    if creator is None or not creator.is_active:
        raise ClusterValidationError("A valid active creator user is required.")
    if creator.role != "admin":
        raise ClusterAccessDeniedError(
            "Only administrators can register remote clusters."
        )

    existing = db.scalar(select(Cluster).where(Cluster.name == clean_name))
    if existing is not None:
        raise ClusterConflictError(
            f"Cluster with name '{clean_name}' already exists."
        )

    now = utc_now()
    cluster = Cluster(
        id=uuid.uuid4(),
        name=clean_name,
        description=clean_description,
        connection_method="agent",
        status="pending",
        created_by=creator.id,
        created_at=now,
        updated_at=now,
    )

    try:
        db.add(cluster)
        db.flush()
        db.add(
            UserClusterBinding(
                user_id=creator.id,
                cluster_id=cluster.id,
                role="admin",
                assigned_by=creator.id,
            )
        )
        db.add(
            AuditEvent(
                cluster_id=cluster.id,
                actor=creator.username,
                event_type="cluster_registered",
                details={
                    "cluster_id": str(cluster.id),
                    "name": cluster.name,
                    "connection_method": cluster.connection_method,
                    "status": cluster.status,
                },
            )
        )
        if commit:
            db.commit()
            db.refresh(cluster)
    except IntegrityError as exc:
        db.rollback()
        raise ClusterConflictError(
            f"Cluster with name '{clean_name}' already exists."
        ) from exc

    return cluster


def list_clusters(
    db: Session,
    current_user: User,
    *,
    include_revoked: bool = False,
) -> list[Cluster]:
    """Return clusters authorized for current_user, excluding revoked by default."""
    if not current_user.is_active:
        raise ClusterAccessDeniedError("Inactive users cannot list clusters.")

    stmt = select(Cluster)
    if not include_revoked:
        stmt = stmt.where(
            Cluster.status != "revoked",
            Cluster.revoked_at.is_(None),
        )

    bound_cluster_ids = select(UserClusterBinding.cluster_id).where(
        UserClusterBinding.user_id == current_user.id
    )
    stmt = stmt.where(Cluster.id.in_(bound_cluster_ids))

    stmt = stmt.order_by(
        (Cluster.connection_method == "local").desc(),
        Cluster.name.asc(),
    )
    return list(db.scalars(stmt).all())


def get_cluster(
    db: Session,
    cluster_id: str | uuid.UUID,
    current_user: User,
) -> Cluster:
    """Resolve and return a non-revoked cluster if current_user is authorized."""
    resolved_id = resolve_cluster_id(db, cluster_id)
    cluster = db.get(Cluster, resolved_id)
    if cluster is None:
        raise ClusterNotFoundError(f"Cluster '{resolved_id}' not found.")

    if not _user_can_access_cluster(current_user, cluster, db=db):
        raise ClusterAccessDeniedError(
            "You do not have permission to access this cluster."
        )

    return cluster



def get_enrollment_status(
    db: Session,
    cluster_id: str | uuid.UUID,
    current_user: User,
) -> dict:
    """Return safe enrollment and connection status without exposing tokens or hashes."""
    cluster = get_cluster(db, cluster_id, current_user)
    now = utc_now()

    active_token = db.scalar(
        select(ClusterRegistrationToken)
        .where(
            ClusterRegistrationToken.cluster_id == cluster.id,
            ClusterRegistrationToken.consumed_at.is_(None),
            ClusterRegistrationToken.revoked_at.is_(None),
            ClusterRegistrationToken.expires_at > now,
        )
        .order_by(ClusterRegistrationToken.created_at.desc())
    )

    active_credential = db.scalar(
        select(ClusterAgentCredential)
        .where(
            ClusterAgentCredential.cluster_id == cluster.id,
            ClusterAgentCredential.revoked_at.is_(None),
            ClusterAgentCredential.expires_at > now,
        )
        .order_by(ClusterAgentCredential.created_at.desc())
    )

    latest_connection = db.scalar(
        select(ClusterConnection)
        .where(ClusterConnection.cluster_id == cluster.id)
        .order_by(ClusterConnection.connected_at.desc())
    )

    return {
        "cluster_id": str(cluster.id),
        "name": cluster.name,
        "connection_method": cluster.connection_method,
        "status": cluster.status,
        "has_active_enrollment_token": active_token is not None,
        "token_expires_at": (
            _ensure_utc(active_token.expires_at).isoformat()
            if active_token is not None
            else None
        ),
        "agent_credential_issued": active_credential is not None,
        "credential_expires_at": (
            _ensure_utc(active_credential.expires_at).isoformat()
            if active_credential is not None
            else None
        ),
        "last_seen_at": (
            _ensure_utc(cluster.last_seen_at).isoformat()
            if cluster.last_seen_at is not None
            else None
        ),
        "last_connection_status": (
            latest_connection.connection_status
            if latest_connection is not None
            else None
        ),
        "last_heartbeat_at": (
            _ensure_utc(latest_connection.last_heartbeat_at).isoformat()
            if latest_connection is not None and latest_connection.last_heartbeat_at is not None
            else None
        ),
    }

def update_cluster_status(
    db: Session,
    cluster_id: str | uuid.UUID,
    status: str,
    *,
    kubernetes_version: str | None = None,
) -> Cluster:
    """Update a cluster's operational status while protecting revoked clusters."""
    if status not in VALID_CLUSTER_STATUSES:
        raise ClusterValidationError(f"Unsupported cluster status: '{status}'.")
    if status == "revoked":
        raise ClusterValidationError(
            "Use revoke_cluster() to revoke a cluster."
        )

    resolved_id = resolve_cluster_id(db, cluster_id)
    cluster = db.get(Cluster, resolved_id)
    if cluster is None:
        raise ClusterNotFoundError(f"Cluster '{resolved_id}' not found.")

    if cluster.status == "revoked" or cluster.revoked_at is not None:
        raise ClusterRevokedError(
            "Revoked clusters cannot transition back to an active status."
        )

    now = utc_now()
    cluster.status = status
    cluster.updated_at = now
    if status == "connected":
        cluster.last_seen_at = now
    if kubernetes_version is not None:
        cluster.kubernetes_version = kubernetes_version

    db.commit()
    db.refresh(cluster)
    return cluster


def revoke_cluster(
    db: Session,
    cluster_id: str | uuid.UUID,
    current_user: User,
) -> Cluster:
    """Admin-only transactional revocation of a remote cluster and its active credentials."""
    if not current_user.is_active or current_user.role != "admin":
        raise ClusterAccessDeniedError(
            "Only administrators can revoke clusters."
        )

    if isinstance(cluster_id, str) and cluster_id.strip().lower() == LOCAL_CLUSTER_IDENTIFIER:
        raise ClusterValidationError("The Local Cluster cannot be revoked.")

    try:
        resolved_id = (
            cluster_id
            if isinstance(cluster_id, uuid.UUID)
            else uuid.UUID(str(cluster_id).strip())
        )
    except ValueError as exc:
        raise ClusterValidationError(
            f"Invalid cluster identifier: '{cluster_id}'."
        ) from exc

    cluster_stmt = select(Cluster).where(Cluster.id == resolved_id)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        cluster_stmt = cluster_stmt.with_for_update()
    cluster = db.scalar(cluster_stmt)
    if cluster is None:
        raise ClusterNotFoundError(f"Cluster '{resolved_id}' not found.")
    if cluster.connection_method == "local":
        raise ClusterValidationError("The Local Cluster cannot be revoked.")
    if cluster.status == "revoked" or cluster.revoked_at is not None:
        return cluster

    now = utc_now()
    cluster.status = "revoked"
    cluster.revoked_at = now
    cluster.updated_at = now

    revoked_tokens_result = db.execute(
        update(ClusterRegistrationToken)
        .where(
            ClusterRegistrationToken.cluster_id == cluster.id,
            ClusterRegistrationToken.consumed_at.is_(None),
            ClusterRegistrationToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    revoked_creds_result = db.execute(
        update(ClusterAgentCredential)
        .where(
            ClusterAgentCredential.cluster_id == cluster.id,
            ClusterAgentCredential.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    revoked_conns_result = db.execute(
        update(ClusterConnection)
        .where(
            ClusterConnection.cluster_id == cluster.id,
            ClusterConnection.connection_status.in_(["connecting", "connected"]),
        )
        .values(connection_status="revoked", disconnected_at=now)
    )

    db.add(
        AuditEvent(
            cluster_id=cluster.id,
            actor=current_user.username,
            event_type="cluster_revoked",
            details={
                "cluster_id": str(cluster.id),
                "name": cluster.name,
                "revoked_tokens": revoked_tokens_result.rowcount or 0,
                "revoked_credentials": revoked_creds_result.rowcount or 0,
                "revoked_connections": revoked_conns_result.rowcount or 0,
            },
        )
    )
    db.commit()
    db.refresh(cluster)
    return cluster


def generate_registration_token(
    db: Session,
    cluster_id: str | uuid.UUID,
    created_by: int,
    *,
    ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
    commit: bool = True,
) -> str:
    """Generate a >=256-bit one-time token, store only its SHA-256 hash, and return plaintext once.

    Locks the target cluster row on PostgreSQL and revokes all prior unused tokens atomically
    so concurrent calls cannot leave multiple valid tokens active.
    """
    if ttl_seconds <= 0:
        raise ClusterValidationError("Token TTL must be positive.")

    creator = db.get(User, created_by)
    if creator is None or not creator.is_active or creator.role != "admin":
        raise ClusterAccessDeniedError(
            "Only active administrators can generate cluster registration tokens."
        )

    resolved_id = resolve_cluster_id(db, cluster_id)
    cluster_stmt = select(Cluster).where(Cluster.id == resolved_id)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        cluster_stmt = cluster_stmt.with_for_update()

    cluster = db.scalar(cluster_stmt)
    if cluster is None:
        raise ClusterNotFoundError(f"Cluster '{resolved_id}' not found.")
    if cluster.status == "revoked" or cluster.revoked_at is not None:
        raise ClusterRevokedError(f"Cluster '{resolved_id}' has been revoked.")
    if cluster.connection_method == "local":
        raise ClusterValidationError(
            "Cannot generate remote registration tokens for the Local Cluster."
        )

    now = utc_now()
    db.execute(
        update(ClusterRegistrationToken)
        .where(
            ClusterRegistrationToken.cluster_id == cluster.id,
            ClusterRegistrationToken.consumed_at.is_(None),
            ClusterRegistrationToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    # 32 random bytes = 256 bits of entropy
    plaintext_token = secrets.token_urlsafe(32)
    token_hash = hash_registration_token(plaintext_token)

    record = ClusterRegistrationToken(
        id=uuid.uuid4(),
        cluster_id=cluster.id,
        token_hash=token_hash,
        expires_at=now + timedelta(seconds=ttl_seconds),
        created_by=creator.id,
        created_at=now,
    )
    db.add(record)
    db.add(
        AuditEvent(
            cluster_id=cluster.id,
            actor=creator.username,
            event_type="cluster_registration_token_issued",
            details={
                "cluster_id": str(cluster.id),
                "token_id": str(record.id),
                "expires_at": record.expires_at.isoformat(),
            },
        )
    )
    if commit:
        db.commit()
    return plaintext_token
