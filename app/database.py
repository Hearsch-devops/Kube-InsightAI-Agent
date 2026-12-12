
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    create_engine,
    UniqueConstraint,
    Index,
    text,
)

from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


DATABASE_URL = os.getenv("DATABASE_URL")

ALLOW_SQLITE_TEST_DATABASE = (
    os.getenv("KUBE_INSIGHTAI_TESTING") == "1"
)

if not DATABASE_URL.startswith("postgresql+psycopg://"):
    if not (
        ALLOW_SQLITE_TEST_DATABASE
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

class RemediationProposal(Base):
    __tablename__ = "remediation_proposals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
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



def init_db() -> None:
    """Create tables and safely migrate existing PostgreSQL remediation proposals."""
    if engine.dialect.name != "postgresql":
        if (
            os.getenv("KUBE_INSIGHTAI_TESTING") == "1"
            and engine.dialect.name == "sqlite"
        ):
            Base.metadata.create_all(bind=engine)
            return

        raise RuntimeError(
            "Kube-InsightAI requires PostgreSQL."
        )

    # Create tables that do not yet exist.
    Base.metadata.create_all(bind=engine)

    # Migrate existing remediation proposal tables.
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
