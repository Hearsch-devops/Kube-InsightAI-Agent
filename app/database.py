import os
import uuid
from datetime import datetime, timezone

import logging

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    LargeBinary,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    create_engine,
    inspect,
    text,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    sessionmaker,
    validates,
)


DATABASE_URL = os.getenv("DATABASE_URL")

ALLOW_SQLITE_TEST_DATABASE = (
    os.getenv("KUBE_INSIGHTAI_TESTING") == "1"
)

if not DATABASE_URL or not DATABASE_URL.startswith("postgresql+psycopg://"):
    if not (
        ALLOW_SQLITE_TEST_DATABASE
        and DATABASE_URL
        and DATABASE_URL.startswith("sqlite:///")
    ):
        raise RuntimeError(
            "Kube-InsightAI requires PostgreSQL with the Psycopg 3 driver."
        )

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
)

VALID_CLUSTER_CONNECTION_METHODS = {"local", "agent"}
VALID_CLUSTER_STATUSES = {
    "pending",
    "enrolling",
    "connecting",
    "connected",
    "disconnected",
    "revoked",
}
VALID_CONNECTION_STATUSES = {
    "connecting",
    "connected",
    "disconnected",
    "revoked",
}


class Base(DeclarativeBase):
    pass


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("username", name="uq_users_username"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(100), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False, default="user")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    token_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class UserClusterBinding(Base):
    """Explicit per-user, per-cluster RBAC binding."""

    __tablename__ = "user_cluster_bindings"
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "cluster_id",
            name="uq_user_cluster_bindings_user_cluster",
        ),
        CheckConstraint(
            "role IN ('user', 'approver', 'admin')",
            name="ck_user_cluster_bindings_role",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    cluster_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[str] = mapped_column(String(30), nullable=False, default="user")
    assigned_by: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class Cluster(Base):
    __tablename__ = "clusters"
    __table_args__ = (
        UniqueConstraint("name", name="uq_clusters_name"),
        CheckConstraint(
            "connection_method IN ('local', 'agent')",
            name="ck_clusters_connection_method",
        ),
        CheckConstraint(
            "status IN ('pending', 'enrolling', 'connecting', 'connected', 'disconnected', 'revoked')",
            name="ck_clusters_status",
        ),
        CheckConstraint(
            "(connection_method = 'local') OR (created_by IS NOT NULL)",
            name="ck_clusters_remote_requires_creator",
        ),
        Index(
            "uq_clusters_single_local",
            "connection_method",
            unique=True,
            postgresql_where=text("connection_method = 'local'"),
            sqlite_where=text("connection_method = 'local'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4, index=True
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    connection_method: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    kubernetes_version: Mapped[str | None] = mapped_column(
        String(50), nullable=True
    )
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    creator: Mapped["User | None"] = relationship("User")
    registration_tokens: Mapped[list["ClusterRegistrationToken"]] = relationship(
        back_populates="cluster",
        cascade="all, delete-orphan",
    )
    agent_credentials: Mapped[list["ClusterAgentCredential"]] = relationship(
        back_populates="cluster",
        cascade="all, delete-orphan",
    )
    connections: Mapped[list["ClusterConnection"]] = relationship(
        back_populates="cluster",
        cascade="all, delete-orphan",
    )

    @validates("connection_method")
    def _validate_connection_method(self, _key: str, value: str) -> str:
        if value not in VALID_CLUSTER_CONNECTION_METHODS:
            raise ValueError(
                f"Invalid connection_method '{value}'. Must be one of {sorted(VALID_CLUSTER_CONNECTION_METHODS)}."
            )
        return value

    @validates("status")
    def _validate_status(self, _key: str, value: str) -> str:
        if value not in VALID_CLUSTER_STATUSES:
            raise ValueError(
                f"Invalid status '{value}'. Must be one of {sorted(VALID_CLUSTER_STATUSES)}."
            )
        return value


class ClusterRegistrationToken(Base):
    __tablename__ = "cluster_registration_tokens"
    __table_args__ = (
        UniqueConstraint(
            "token_hash", name="uq_cluster_registration_tokens_token_hash"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    cluster_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id"),
        nullable=False,
        index=True,
    )
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_by: Mapped[int] = mapped_column(
        ForeignKey("users.id"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    cluster: Mapped["Cluster"] = relationship(
        back_populates="registration_tokens"
    )
    creator: Mapped["User"] = relationship("User")


class ClusterAgentCredential(Base):
    __tablename__ = "cluster_agent_credentials"
    __table_args__ = (
        UniqueConstraint(
            "agent_id", name="uq_cluster_agent_credentials_agent_id"
        ),
        Index(
            "uq_cluster_agent_credentials_certificate_serial",
            "certificate_serial",
            unique=True,
            postgresql_where=text("certificate_serial IS NOT NULL"),
            sqlite_where=text("certificate_serial IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    cluster_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id"),
        nullable=False,
        index=True,
    )
    agent_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), nullable=False
    )
    certificate_fingerprint: Mapped[str] = mapped_column(
        String(128), nullable=False
    )
    certificate_serial: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    cluster: Mapped["Cluster"] = relationship(
        back_populates="agent_credentials"
    )


class ClusterConnection(Base):
    __tablename__ = "cluster_connections"
    __table_args__ = (
        CheckConstraint(
            "connection_status IN ('connecting', 'connected', 'disconnected', 'revoked')",
            name="ck_cluster_connections_status",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    cluster_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id"),
        nullable=False,
        index=True,
    )
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True, index=True
    )
    connection_status: Mapped[str] = mapped_column(String(20), nullable=False)
    connected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    disconnected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    agent_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    connection_metadata: Mapped[dict | None] = mapped_column(
        JSON, nullable=True
    )

    cluster: Mapped["Cluster"] = relationship(back_populates="connections")

    @validates("connection_status")
    def _validate_connection_status(self, _key: str, value: str) -> str:
        if value not in VALID_CONNECTION_STATUSES:
            raise ValueError(
                f"Invalid connection_status '{value}'. Must be one of {sorted(VALID_CONNECTION_STATUSES)}."
            )
        return value


class RemediationProposal(Base):
    __tablename__ = "remediation_proposals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id"),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    namespace: Mapped[str] = mapped_column(String(63), nullable=False)

    # Retain the legacy non-null database column for compatibility.
    # Pod proposals will store an empty string in this field.
    deployment: Mapped[str] = mapped_column(
        String(253), nullable=False, default=""
    )

    # Generic target fields support multiple Kubernetes resource types.
    resource_kind: Mapped[str] = mapped_column(
        String(63), nullable=False, default="Deployment"
    )
    resource_name: Mapped[str] = mapped_column(
        String(253), nullable=False, default=""
    )

    label_selector: Mapped[str | None] = mapped_column(
        String(253), nullable=True, default=None
    )

    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="proposed"
    )
    execution_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    # Atomic execution lifecycle:
    # not_started -> running -> succeeded / failed
    execution_status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="not_started",
        server_default="not_started",
    )
    requested_by: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )
    first_approved_by: Mapped[str | None] = mapped_column(
        String(255), nullable=True, default=None
    )
    first_approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    second_approved_by: Mapped[str | None] = mapped_column(
        String(255), nullable=True, default=None
    )
    second_approved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    target_uid: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None
    )
    # Phase 4 remediation lifecycle (additive, nullable; migration 20261225_0009)
    action_params: Mapped[dict | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    approval_binding_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None
    )
    risk_level: Mapped[str | None] = mapped_column(
        String(20), nullable=True, default=None
    )
    pre_state: Mapped[dict | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    verification_status: Mapped[str | None] = mapped_column(
        String(30), nullable=True, default=None
    )
    verification_evidence: Mapped[dict | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    parent_proposal_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("remediation_proposals.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
        default=None,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class ApprovalDecision(Base):
    __tablename__ = "approval_decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    proposal_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_proposals.id"), nullable=False, index=True
    )
    decided_by: Mapped[str] = mapped_column(String(255), nullable=False)
    decision: Mapped[str] = mapped_column(String(20), nullable=False)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    approval_stage: Mapped[int | None] = mapped_column(
        Integer, nullable=True, default=None
    )
    binding_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True, default=None
    )
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id"),
        nullable=True,
        index=True,
    )
    proposal_id: Mapped[int | None] = mapped_column(
        ForeignKey("remediation_proposals.id"), nullable=True, index=True
    )
    actor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class UserNotification(Base):
    __tablename__ = "user_notifications"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    username: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    proposal_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_proposals.id"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(
        String(50), nullable=False
    )
    message: Mapped[str] = mapped_column(
        Text, nullable=False
    )
    is_read: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )


class InvestigationHistory(Base):
    __tablename__ = "investigation_history"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id"), nullable=False, index=True
    )
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id"),
        nullable=True,
        index=True,
    )
    question: Mapped[str] = mapped_column(Text, nullable=False)
    response: Mapped[str] = mapped_column(Text, nullable=False)
    route: Mapped[str | None] = mapped_column(
        String(100), nullable=True
    )
    namespace: Mapped[str | None] = mapped_column(
        String(63), nullable=True
    )
    sources: Mapped[list] = mapped_column(
        JSON, nullable=False, default=list
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class LLMConfig(Base):
    __tablename__ = "llm_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    provider: Mapped[str] = mapped_column(
        String(50), nullable=False
    )

    model: Mapped[str] = mapped_column(
        String(255), nullable=False
    )

    base_url: Mapped[str] = mapped_column(
        Text, nullable=False, default=""
    )

    encrypted_api_token: Mapped[str] = mapped_column(
        Text, nullable=False, default=""
    )

    auth_header: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default="Authorization: Bearer",
    )

    temperature: Mapped[float] = mapped_column(
        nullable=False, default=0.1
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    __table_args__ = (
        Index(
            "uq_llm_config_single_active",
            "is_active",
            unique=True,
            postgresql_where=text("is_active IS TRUE"),
            sqlite_where=text("is_active = 1"),
        ),
    )




class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("id", "cluster_id", name="uq_incidents_id_cluster"),
        ForeignKeyConstraint(
            ["recurrence_of_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_incidents_recurrence_same_cluster",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "lifecycle_status IN ('open', 'investigating', 'mitigating', 'resolved', 'closed', 'reopened')",
            name="ck_incidents_lifecycle_status",
        ),
        CheckConstraint(
            "rca_provenance IN ('llm_classified', 'reference_validated', 'operator_confirmed', 'semantically_verified')",
            name="ck_incidents_rca_provenance",
        ),
        CheckConstraint(
            "verification_status IN ('pending', 'recovered', 'partially_recovered', 'unresolved', 'inconclusive')",
            name="ck_incidents_verification_status",
        ),
        CheckConstraint("clean_run_streak >= 0", name="ck_incidents_clean_run_streak_nonneg"),
        Index(
            "uq_incidents_active_fingerprint",
            "cluster_id",
            "dedup_fingerprint",
            unique=True,
            postgresql_where=text("is_active IS TRUE"),
            sqlite_where=text("is_active = 1"),
        ),
        Index(
            "ix_incidents_cluster_lookup",
            "cluster_id",
            "namespace",
            "lifecycle_status",
            "created_at",
        ),
        Index(
            "ix_incidents_cluster_resource",
            "cluster_id",
            "resource_kind",
            "workload_name",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cluster_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("clusters.id"), nullable=False)
    owner_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    namespace: Mapped[str | None] = mapped_column(String(63), nullable=True)
    resource_kind: Mapped[str | None] = mapped_column(String(63), nullable=True)
    resource_name: Mapped[str | None] = mapped_column(String(253), nullable=True)
    workload_name: Mapped[str | None] = mapped_column(String(253), nullable=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary_redacted: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fingerprint_version: Mapped[str] = mapped_column(String(20), nullable=False, default="fp_v1")
    dedup_fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    symptom_codes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    lifecycle_status: Mapped[str] = mapped_column(String(30), nullable=False, default="open")
    rca_provenance: Mapped[str] = mapped_column(String(30), nullable=False, default="llm_classified")
    verification_status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending")
    clean_run_streak: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    recurrence_of_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    kubernetes_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    operator_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    operator_confirmed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    retracted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retracted_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    retraction_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reopened_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IncidentInvestigation(Base):
    __tablename__ = "incident_investigations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_inv_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        Index(
            "uq_inc_inv_history",
            "incident_id",
            "investigation_history_id",
            unique=True,
            postgresql_where=text("investigation_history_id IS NOT NULL"),
            sqlite_where=text("investigation_history_id IS NOT NULL"),
        ),
        Index(
            "uq_inc_inv_ephemeral",
            "incident_id",
            "ephemeral_investigation_id",
            unique=True,
            postgresql_where=text("ephemeral_investigation_id IS NOT NULL"),
            sqlite_where=text("ephemeral_investigation_id IS NOT NULL"),
        ),
        Index("ix_inc_inv_cluster_incident", "cluster_id", "incident_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    cluster_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("clusters.id"), nullable=False)
    investigation_history_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigation_history.id", ondelete="SET NULL"), nullable=True
    )
    ephemeral_investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    intent_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    plan_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    timeline_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    evidence_explorer_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    explainable_rca_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    trace_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    evidence_refs_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    symptom_codes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    snapshot_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    snapshot_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class IncidentRemediation(Base):
    __tablename__ = "incident_remediations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_rem_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("incident_id", "proposal_id", name="uq_inc_rem_incident_proposal"),
        Index("ix_inc_rem_cluster_proposal", "cluster_id", "proposal_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    proposal_id: Mapped[int] = mapped_column(
        ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=False
    )
    cluster_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("clusters.id"), nullable=False)
    linked_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class ResolutionVerification(Base):
    __tablename__ = "resolution_verifications"
    __table_args__ = (
        ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_res_ver_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "run_status IN ('pending', 'recovered', 'partially_recovered', 'unresolved', 'inconclusive')",
            name="ck_res_ver_run_status",
        ),
        CheckConstraint(
            "aggregate_status_after IN ('pending', 'recovered', 'partially_recovered', 'unresolved', 'inconclusive')",
            name="ck_res_ver_agg_status",
        ),
        CheckConstraint("clean_run_streak_after >= 0", name="ck_res_ver_streak_nonneg"),
        CheckConstraint("window_seconds >= 0", name="ck_res_ver_window_nonneg"),
        Index(
            "uq_res_ver_idempotency",
            "incident_id",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
            sqlite_where=text("idempotency_key IS NOT NULL"),
        ),
        Index("ix_res_ver_cluster_incident_time", "cluster_id", "incident_id", "completed_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    proposal_id: Mapped[int | None] = mapped_column(
        ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=True
    )
    cluster_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("clusters.id"), nullable=False)
    triggered_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    run_sequence: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    run_status: Mapped[str] = mapped_column(String(30), nullable=False)
    aggregate_status_after: Mapped[str] = mapped_column(String(30), nullable=False)
    clean_run_streak_after: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    eligible_for_streak: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    too_soon: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    checks_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    evidence_refs_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    failure_reasons_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    policy_version: Mapped[str] = mapped_column(String(20), nullable=False, default="rv_v1")
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class IncidentLink(Base):
    __tablename__ = "incident_links"
    __table_args__ = (
        ForeignKeyConstraint(
            ["source_incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_links_source_same_cluster",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["target_incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_links_target_same_cluster",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("source_incident_id", "target_incident_id", "link_type", name="uq_inc_links_src_tgt_type"),
        CheckConstraint("source_incident_id <> target_incident_id", name="ck_inc_links_not_self"),
        CheckConstraint(
            "link_type IN ('recurrence_of', 'related_symptom', 'shared_workload', 'duplicate_of')",
            name="ck_inc_links_type",
        ),
        CheckConstraint(
            "similarity_score IS NULL OR (similarity_score >= 0.0 AND similarity_score <= 1.0)",
            name="ck_inc_links_similarity_bounds",
        ),
        Index("ix_inc_links_cluster_source", "cluster_id", "source_incident_id", "link_type"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    source_incident_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    target_incident_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    cluster_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("clusters.id"), nullable=False)
    link_type: Mapped[str] = mapped_column(String(30), nullable=False)
    similarity_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    match_reasons: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class IncidentKnowledgeRecord(Base):
    __tablename__ = "incident_knowledge_records"
    __table_args__ = (
        ForeignKeyConstraint(
            ["incident_id", "cluster_id"],
            ["incidents.id", "incidents.cluster_id"],
            name="fk_inc_kn_incident_same_cluster",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "knowledge_tier IN ('historical_only', 'provisional', 'evidence_supported', 'verified_outcome')",
            name="ck_inc_kn_tier",
        ),
        CheckConstraint(
            "knowledge_status IN ('not_eligible', 'eligible', 'promoted', 'stale', 'superseded', 'retracted')",
            name="ck_inc_kn_status",
        ),
        Index(
            "uq_inc_kn_active_promoted",
            "cluster_id",
            "incident_id",
            "policy_version",
            unique=True,
            postgresql_where=text("knowledge_status = 'promoted'"),
            sqlite_where=text("knowledge_status = 'promoted'"),
        ),
        Index("ix_inc_kn_cluster_fingerprint", "cluster_id", "fingerprint", "knowledge_status", "knowledge_tier"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cluster_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("clusters.id"), nullable=False)
    incident_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    source_investigation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    remediation_proposal_id: Mapped[int | None] = mapped_column(
        ForeignKey("remediation_proposals.id", ondelete="RESTRICT"), nullable=True
    )
    verification_ids_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    knowledge_tier: Mapped[str] = mapped_column(String(30), nullable=False)
    knowledge_status: Mapped[str] = mapped_column(String(30), nullable=False)
    rca_provenance: Mapped[str | None] = mapped_column(String(30), nullable=True)
    outcome_classification: Mapped[str] = mapped_column(String(50), nullable=False)
    fingerprint_version: Mapped[str] = mapped_column(String(20), nullable=False, default="fp_v1")
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(20), nullable=False, default="kp_v1")
    kubernetes_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    summary_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    warning_notes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    positive_recommendation_allowed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    promoted_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    superseded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("incident_knowledge_records.id", ondelete="SET NULL"), nullable=True
    )
    retracted_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    retraction_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    metadata_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    promoted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    stale_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retracted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


MULTI_CLUSTER_TABLE_NAMES = frozenset(
    {
        "clusters",
        "cluster_registration_tokens",
        "cluster_agent_credentials",
        "cluster_connections",
    }
)


INCIDENT_MEMORY_TABLE_NAMES = frozenset(
    {
        "incidents",
        "incident_investigations",
        "incident_remediations",
        "resolution_verifications",
        "incident_links",
        "incident_knowledge_records",
    }
)


CLUSTER_RBAC_TABLE_NAMES = frozenset(
    {
        "user_cluster_bindings",
    }
)


AUTH03_A1_TABLE_NAMES = frozenset(
    {
        "enrollment_transactions",
        "admin_auth_nonces",
        "internal_request_nonces",
        "internal_revoked_certs",
    }
)



class EnrollmentTransaction(Base):
    """Canonical v2 enrollment authorization, challenge, lease, and issuance record (ADR-AUTH-03-A1)."""

    __tablename__ = "enrollment_transactions"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_enrollment_transactions_token_hash"),
        CheckConstraint(
            "state IN ('AUTHORIZED', 'PROCESSING', 'ISSUED', 'ACKNOWLEDGED', 'REVOKED', 'EXPIRED')",
            name="ck_enrollment_transactions_state",
        ),
        CheckConstraint(
            "lease_token_hash IS NULL OR length(lease_token_hash) = 32",
            name="ck_enrollment_transactions_lease_hash_len",
        ),
        CheckConstraint(
            "state <> 'PROCESSING' OR ("
            "lease_token_hash IS NOT NULL "
            "AND lease_owner IS NOT NULL "
            "AND lease_expires_at IS NOT NULL "
            "AND request_fingerprint IS NOT NULL)",
            name="ck_enrollment_transactions_processing_requires_lease",
        ),
        Index(
            "ix_enrollment_transactions_cluster_state",
            "cluster_id",
            "state",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    cluster_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("clusters.id"), nullable=False, index=True
    )
    expected_agent_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), nullable=False
    )
    expected_pubkey_sha256: Mapped[str] = mapped_column(
        String(64), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    challenge_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    request_fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    state: Mapped[str] = mapped_column(
        String(20), nullable=False, default="AUTHORIZED"
    )
    lease_owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_token_hash: Mapped[bytes | None] = mapped_column(
        LargeBinary(32), nullable=True
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    issued_credential_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("cluster_agent_credentials.id"),
        nullable=True,
    )
    cert_bundle_enc: Mapped[bytes | None] = mapped_column(
        LargeBinary, nullable=True
    )
    recovery_key_version: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    recovery_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )


class AdminAuthNonce(Base):
    """Single-use replay protection for Ed25519 administrator authorization-intent JWS."""

    __tablename__ = "admin_auth_nonces"

    nonce: Mapped[str] = mapped_column(String(128), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class InternalRequestNonce(Base):
    """Single-use replay protection for internal mTLS signer requests."""

    __tablename__ = "internal_request_nonces"

    nonce: Mapped[str] = mapped_column(String(128), primary_key=True)
    client_san: Mapped[str] = mapped_column(String(256), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class InternalRevokedCert(Base):
    """Issuer-bound revocation record for internal mTLS client certificates."""

    __tablename__ = "internal_revoked_certs"
    __table_args__ = (
        CheckConstraint(
            "length(issuer_cert_sha256) = 64",
            name="ck_internal_revoked_certs_issuer_len_hex",
        ),
    )

    issuer_cert_sha256: Mapped[str] = mapped_column(
        String(64), primary_key=True
    )
    serial_canonical_hex: Mapped[str] = mapped_column(
        String(40), primary_key=True
    )
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    reason: Mapped[str] = mapped_column(String(256), nullable=False)
    revoked_by: Mapped[str] = mapped_column(String(128), nullable=False)
    cert_not_after: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )


def _multi_cluster_schema_ready() -> bool:
    """Return True only when all Alembic-managed multi-cluster tables exist."""
    existing = set(inspect(engine).get_table_names())
    return MULTI_CLUSTER_TABLE_NAMES.issubset(existing)


def _incident_memory_schema_ready(target_engine=None) -> bool:
    """Return True only when all six Alembic-managed Batch 5 tables exist."""
    check_engine = target_engine or engine
    existing = set(inspect(check_engine).get_table_names())
    return INCIDENT_MEMORY_TABLE_NAMES.issubset(existing)

def _build_legacy_metadata() -> MetaData:
    """
    Build legacy table metadata without Alembic-managed cluster_id columns.

    PostgreSQL startup creates legacy tables before Alembic runs.
    The cluster_id columns and their foreign keys are exclusively
    created by the multi-cluster Alembic migration.
    """
    legacy_metadata = MetaData()

    for source_table in Base.metadata.sorted_tables:
        if (
            source_table.name in MULTI_CLUSTER_TABLE_NAMES
            or source_table.name in INCIDENT_MEMORY_TABLE_NAMES
            or source_table.name in AUTH03_A1_TABLE_NAMES
            or source_table.name in CLUSTER_RBAC_TABLE_NAMES
        ):
            continue

        legacy_table = source_table.to_metadata(legacy_metadata)

        if "cluster_id" not in legacy_table.c:
            continue

        cluster_column = legacy_table.c.cluster_id

        # Remove cluster_id foreign-key constraints.
        for constraint in list(legacy_table.foreign_key_constraints):
            if any(
                element.parent.name == "cluster_id"
                or element.target_fullname == "clusters.id"
                for element in constraint.elements
            ):
                legacy_table.constraints.remove(constraint)

        # Remove foreign keys from the table-level collection.
        for foreign_key in list(legacy_table.foreign_keys):
            if (
                foreign_key.parent.name == "cluster_id"
                or foreign_key.target_fullname == "clusters.id"
            ):
                legacy_table.foreign_keys.remove(foreign_key)

        # Remove foreign keys from the column-level collection.
        for foreign_key in list(cluster_column.foreign_keys):
            cluster_column.foreign_keys.remove(foreign_key)

        # Remove indexes involving cluster_id.
        for index in list(legacy_table.indexes):
            if any(
                column.name == "cluster_id"
                for column in index.columns
            ):
                legacy_table.indexes.remove(index)

        # Remove cluster_id from the cloned table.
        legacy_table._columns.remove(cluster_column)

    return legacy_metadata

def init_db() -> None:
    """Initialize legacy tables and ensure Local Cluster when Alembic migration is applied.

    On PostgreSQL, Alembic owns all multi-cluster schema changes
    (``MULTI_CLUSTER_TABLE_NAMES`` and ``cluster_id`` columns). Startup never
    creates multi-cluster tables before Alembic runs and never executes
    migrations automatically. On SQLite test databases
    (``KUBE_INSIGHTAI_TESTING=1``), all tables are created for fast unit tests.
    """
    from app.services.cluster_registry import ensure_local_cluster

    if engine.dialect.name != "postgresql":
        if (
            os.getenv("KUBE_INSIGHTAI_TESTING") == "1"
            and engine.dialect.name == "sqlite"
        ):
            Base.metadata.create_all(bind=engine)
            with SessionLocal() as db:
                ensure_local_cluster(db)
            return

        raise RuntimeError(
            "Kube-InsightAI requires PostgreSQL."
        )

    # Create legacy tables without Alembic-managed cluster_id columns.
    # Alembic exclusively owns those columns and their foreign keys.
    legacy_metadata = _build_legacy_metadata()

    legacy_tables = list(legacy_metadata.sorted_tables)

    legacy_metadata.create_all(
        bind=engine,
        tables=legacy_tables,
        checkfirst=True,
    )

    # Retain legacy remediation_proposals compatibility checks.
    with engine.begin() as connection:
        connection.execute(
            text(
                "ALTER TABLE remediation_proposals "
                "ADD COLUMN IF NOT EXISTS resource_kind VARCHAR(63) "
                "NOT NULL DEFAULT 'Deployment'"
            )
        )

        connection.execute(
            text(
                "ALTER TABLE remediation_proposals "
                "ADD COLUMN IF NOT EXISTS resource_name VARCHAR(253) "
                "NOT NULL DEFAULT ''"
            )
        )

        connection.execute(
            text(
                "ALTER TABLE remediation_proposals "
                "ADD COLUMN IF NOT EXISTS label_selector VARCHAR(253)"
            )
        )

        connection.execute(
            text(
                "ALTER TABLE remediation_proposals "
                "ADD COLUMN IF NOT EXISTS execution_status VARCHAR(30) "
                "NOT NULL DEFAULT 'not_started'"
            )
        )

        # Backfill generic targets for historical Deployment proposals.
        connection.execute(
            text(
                "UPDATE remediation_proposals "
                "SET resource_kind = 'Deployment', "
                "resource_name = deployment "
                "WHERE resource_name = '' AND deployment IS NOT NULL"
            )
        )

    # Seed Local Cluster only after Alembic has created the multi-cluster schema.
    if not _multi_cluster_schema_ready():
        logging.getLogger(__name__).warning(
            "Multi-cluster schema is not yet migrated. "
            "Run 'alembic upgrade head' before using cluster registry features."
        )
        return

    with SessionLocal() as db:
        ensure_local_cluster(db)
