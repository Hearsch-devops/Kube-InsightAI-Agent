import os
import uuid
from datetime import datetime, timezone

import logging

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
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


MULTI_CLUSTER_TABLE_NAMES = frozenset(
    {
        "clusters",
        "cluster_registration_tokens",
        "cluster_agent_credentials",
        "cluster_connections",
    }
)


def _multi_cluster_schema_ready() -> bool:
    """Return True only when all Alembic-managed multi-cluster tables exist."""
    existing = set(inspect(engine).get_table_names())
    return MULTI_CLUSTER_TABLE_NAMES.issubset(existing)

def _build_legacy_metadata() -> MetaData:
    """
    Build legacy table metadata without Alembic-managed cluster_id columns.

    PostgreSQL startup creates legacy tables before Alembic runs.
    The cluster_id columns and their foreign keys are exclusively
    created by the multi-cluster Alembic migration.
    """
    legacy_metadata = MetaData()

    source_tables = [
        table
        for table in Base.metadata.sorted_tables
        if table.name not in MULTI_CLUSTER_TABLE_NAMES
    ]

    # First create table and column definitions, excluding cluster_id.
    for source_table in source_tables:
        columns = [
            column._copy()
            for column in source_table.columns
            if column.name != "cluster_id"
        ]

        Table(
            source_table.name,
            legacy_metadata,
            *columns,
            schema=source_table.schema,
        )

    # Copy table-level constraints that do not involve cluster_id.
    for source_table in source_tables:
        target_table = legacy_metadata.tables[source_table.key]

        for constraint in source_table.constraints:
            if any(
                column.name == "cluster_id"
                for column in constraint.columns
            ):
                continue

            constraint.copy(target_table=target_table)

        # Recreate indexes, excluding indexes involving cluster_id.
        for source_index in source_table.indexes:
            index_columns = list(source_index.columns)

            if any(
                column.name == "cluster_id"
                for column in index_columns
            ):
                continue

            expressions = [
                target_table.c[column.name]
                for column in index_columns
            ]

            dialect_options = dict(source_index.dialect_kwargs)

            Index(
                source_index.name,
                *expressions,
                unique=source_index.unique,
                **dialect_options,
            )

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
