"""SQLAlchemy 2.0 ORM models for PostgreSQL + pgvector RAG subsystem.

Strictly additive models sharing ``app.database.Base`` and reusing
``app.llm.crypto`` (Fernet via ``LLM_ENCRYPTION_KEY``). Does NOT modify
``app/database.py``, ``llm_config``, or ``init_db()``.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import UserDefinedType

from app.database import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


class _PgVectorFallback(UserDefinedType):
    cache_ok = True

    def __init__(self, dim: int | None = None) -> None:
        self.dim = dim

    def get_col_spec(self, **_kw: Any) -> str:
        return f"vector({self.dim})" if self.dim is not None else "vector"


try:
    from pgvector.sqlalchemy import Vector as VectorType  # type: ignore[import-not-found]
except ImportError:
    VectorType = _PgVectorFallback  # type: ignore[misc,assignment]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _redact_config(row: "LLMProviderConfig") -> dict[str, Any]:
    """Return a safe, redacted representation that never exposes credentials."""
    return {
        "id": str(row.id),
        "provider_name": row.provider_name,
        "provider_type": row.provider_type,
        "purpose": row.purpose,
        "model_id": row.model_id,
        "embedding_model_id": row.embedding_model_id,
        "embedding_dimensions": row.embedding_dimensions,
        "api_endpoint": row.api_endpoint,
        "auth_header": row.auth_header,
        "has_api_key": bool(row.encrypted_api_key),
        "enabled": row.enabled,
        "is_default": row.is_default,
        "config_metadata": row.config_metadata or {},
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


class LLMProviderConfig(Base):
    """Embedding-provider configuration (chat remains owned by ``llm_config``)."""

    __tablename__ = "llm_provider_configs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    provider_name: Mapped[str] = mapped_column(String(100), nullable=False)
    provider_type: Mapped[str] = mapped_column(String(50), nullable=False)
    purpose: Mapped[str] = mapped_column(String(20), nullable=False, default="embedding")
    model_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    embedding_model_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    embedding_dimensions: Mapped[int | None] = mapped_column(Integer, nullable=True)
    api_endpoint: Mapped[str] = mapped_column(Text, nullable=False, default="")
    auth_header: Mapped[str] = mapped_column(
        String(255), nullable=False, default="Authorization: Bearer"
    )
    encrypted_api_key: Mapped[str] = mapped_column(Text, nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    config_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )

    __table_args__ = (
        UniqueConstraint(
            "provider_name", "purpose", name="uq_llm_provider_configs_name_purpose"
        ),
        CheckConstraint("purpose = 'embedding'", name="ck_llm_provider_configs_purpose"),
        CheckConstraint(
            "embedding_dimensions IS NULL OR embedding_dimensions > 0",
            name="ck_llm_provider_configs_embed_dim_pos",
        ),
        CheckConstraint(
            "purpose = 'embedding' AND embedding_model_id IS NOT NULL",
            name="ck_llm_provider_configs_purpose_model",
        ),
        Index("ix_llm_provider_configs_purpose_enabled", "purpose", "enabled"),
        Index(
            "uq_llm_provider_configs_single_default_embedding",
            "purpose",
            unique=True,
            postgresql_where=text("is_default IS TRUE"),
            sqlite_where=text("is_default = 1"),
        ),
    )

    def to_safe_dict(self) -> dict[str, Any]:
        return _redact_config(self)


class RagDocument(Base):
    """Source document metadata with strict scope isolation and RESTRICT cluster delete."""

    __tablename__ = "rag_documents"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("clusters.id", ondelete="RESTRICT"),
        nullable=True,
    )
    scope: Mapped[str] = mapped_column(String(20), nullable=False, default="cluster")
    source_identifier: Mapped[str] = mapped_column(String(512), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False, default="general")
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    doc_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    indexing_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="pending"
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    indexed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )

    chunks: Mapped[list["RagChunk"]] = relationship(
        back_populates="document",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        CheckConstraint(
            "scope IN ('global', 'cluster', 'incident')",
            name="ck_rag_documents_scope",
        ),
        CheckConstraint(
            "(scope = 'global' AND cluster_id IS NULL) OR "
            "(scope IN ('cluster', 'incident') AND cluster_id IS NOT NULL)",
            name="ck_rag_documents_scope_cluster_match",
        ),
        CheckConstraint(
            "indexing_status IN ('pending', 'indexing', 'indexed', 'failed', 'stale')",
            name="ck_rag_documents_indexing_status",
        ),
        Index("ix_rag_documents_cluster_status", "cluster_id", "indexing_status"),
        Index("ix_rag_documents_scope_category", "scope", "category"),
        Index("ix_rag_documents_content_hash", "content_hash"),
        Index(
            "uq_rag_documents_global_source",
            "source_identifier",
            unique=True,
            postgresql_where=text("cluster_id IS NULL"),
            sqlite_where=text("cluster_id IS NULL"),
        ),
        Index(
            "uq_rag_documents_cluster_source",
            "cluster_id",
            "source_identifier",
            unique=True,
            postgresql_where=text("cluster_id IS NOT NULL"),
            sqlite_where=text("cluster_id IS NOT NULL"),
        ),
        Index("ix_rag_documents_metadata_gin", "doc_metadata", postgresql_using="gin"),
    )


class RagChunk(Base):
    """Chunked document text with flexible pgvector embedding and per-row dim enforcement."""

    __tablename__ = "rag_chunks"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    document_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("rag_documents.id", ondelete="CASCADE"),
        nullable=False,
    )
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[Any] = mapped_column(
        JSON().with_variant(VectorType(), "postgresql"),
        nullable=True,
    )
    embedding_model_id: Mapped[str] = mapped_column(String(255), nullable=False)
    embedding_dimensions: Mapped[int] = mapped_column(Integer, nullable=False)
    chunk_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    document: Mapped["RagDocument"] = relationship(back_populates="chunks")

    __table_args__ = (
        UniqueConstraint(
            "document_id", "chunk_index", name="uq_rag_chunks_document_chunk_idx"
        ),
        CheckConstraint("chunk_index >= 0", name="ck_rag_chunks_chunk_index_nonneg"),
        CheckConstraint("embedding_dimensions > 0", name="ck_rag_chunks_embed_dim_pos"),
        CheckConstraint(
            "embedding IS NULL OR vector_dims(embedding) = embedding_dimensions",
            name="ck_rag_chunks_vector_dims_match",
        ).ddl_if(dialect="postgresql"),
        Index("ix_rag_chunks_document_id", "document_id"),
        Index("ix_rag_chunks_embedding_model", "embedding_model_id"),
        Index("ix_rag_chunks_metadata_gin", "chunk_metadata", postgresql_using="gin"),
    )


class RagEvaluationRun(Base):
    """Persisted snapshot of an admin-triggered RAG retrieval & isolation evaluation run."""

    __tablename__ = "rag_evaluation_runs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    ran_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    ran_by_user_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    top_k: Mapped[int] = mapped_column(Integer, nullable=False)
    min_similarity: Mapped[float] = mapped_column(Float, nullable=False)
    total_queries: Mapped[int] = mapped_column(Integer, nullable=False)
    recall_at_k: Mapped[float] = mapped_column(Float, nullable=False)
    mrr: Mapped[float] = mapped_column(Float, nullable=False)
    cross_cluster_leaks: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    missing_knowledge_passed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    missing_knowledge_total: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    active_model_id: Mapped[str] = mapped_column(String(255), nullable=False)
    active_dimensions: Mapped[int] = mapped_column(Integer, nullable=False)
    indexed_documents_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    per_query_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONType, nullable=False, default=list
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    __table_args__ = (
        CheckConstraint("status IN ('passed', 'warning', 'failed')", name="ck_rag_eval_runs_status"),
        CheckConstraint("top_k >= 1 AND top_k <= 10", name="ck_rag_eval_runs_top_k"),
        CheckConstraint(
            "min_similarity >= 0.0 AND min_similarity <= 1.0",
            name="ck_rag_eval_runs_min_sim",
        ),
        CheckConstraint("active_dimensions > 0", name="ck_rag_eval_runs_active_dims"),
        Index("ix_rag_evaluation_runs_ran_at", "ran_at"),
    )

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "status": self.status,
            "ran_at": self.ran_at.isoformat() if self.ran_at else None,
            "total_queries": self.total_queries,
            "top_k": self.top_k,
            "min_similarity": self.min_similarity,
            "recall_at_k": self.recall_at_k,
            "mrr": self.mrr,
            "cross_cluster_leaks": self.cross_cluster_leaks,
            "missing_knowledge_passed": self.missing_knowledge_passed,
            "missing_knowledge_total": self.missing_knowledge_total,
            "active_model_id": self.active_model_id,
            "active_dimensions": self.active_dimensions,
            "indexed_documents_count": self.indexed_documents_count,
            "per_query": self.per_query_json if isinstance(self.per_query_json, list) else [],
            "persisted": True,
        }
