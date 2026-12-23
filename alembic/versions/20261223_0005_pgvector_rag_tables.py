"""Add PostgreSQL + pgvector RAG schema tables (llm_provider_configs, rag_documents, rag_chunks).

Revision ID: 20261223_0005
Revises: 20261222_0004
Create Date: 2026-12-23

Strictly additive migration — does NOT modify or drop any existing tables,
does NOT alter ``llm_config``, does NOT run automatically at startup, and does
NOT touch production data.

Key guarantees:
  - H-1 (Retention): ``rag_documents.cluster_id`` uses ``ON DELETE RESTRICT`` to
    prevent accidental deletion of historical incident/cluster knowledge when a
    cluster record is deleted. ``rag_chunks.document_id`` retains
    ``ON DELETE CASCADE`` so deleting a document removes its owned chunks.
  - H-2 (LLM coexistence): Existing ``llm_config`` remains authoritative for
    chat configuration. ``llm_provider_configs`` is strictly scoped to
    ``purpose = 'embedding'`` and includes ``is_default`` + partial unique index
    ``uq_llm_provider_configs_single_default_embedding`` for deterministic selection.
  - H-4 (Extension privileges): Does NOT assume ``svc_db_migrator`` (``NOLOGIN
    NOSUPERUSER``) can run ``CREATE EXTENSION``. Checks ``pg_extension`` first
    and raises an actionable ``RuntimeError`` if not pre-provisioned by a DBA.
  - Lifecycle tracking: Includes ``error_message`` on ``rag_documents`` for
    failed/interrupted ingestion observability.
  - ``downgrade()`` intentionally does NOT drop the ``vector`` extension.
"""

from __future__ import annotations

from typing import Any, Sequence, Union

from alembic import context, op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.types import UserDefinedType


revision: str = "20261223_0005"
down_revision: Union[str, Sequence[str], None] = "20261222_0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


class _PgVectorType(UserDefinedType):
    cache_ok = True

    def get_col_spec(self, **_kw: Any) -> str:
        return "vector"


def _verify_pgvector_extension(bind: sa.engine.Connection) -> str:
    """Verify pgvector is already installed in this database without escalating privileges."""
    installed = bind.execute(
        sa.text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
    ).scalar_one_or_none()
    if installed is not None:
        return str(installed)

    available = bind.execute(
        sa.text(
            "SELECT default_version FROM pg_available_extensions WHERE name = 'vector'"
        )
    ).scalar_one_or_none()
    if available is None:
        raise RuntimeError(
            "pgvector extension ('vector') binaries are NOT available on this PostgreSQL server. "
            "Ensure the database runs a pgvector-enabled image (e.g. pgvector/pgvector:pg17), "
            "have a privileged DBA/owner pre-install the extension with "
            "'CREATE EXTENSION IF NOT EXISTS vector;', and re-run this migration."
        )
    raise RuntimeError(
        f"pgvector extension ('vector' v{available}) is available on the server but is NOT "
        "enabled in the current database. Have a privileged DBA/bootstrap role run "
        "'CREATE EXTENSION IF NOT EXISTS vector;' separately before running this migration "
        "as svc_db_migrator. Do NOT grant SUPERUSER to svc_db_migrator."
    )


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    json_type = postgresql.JSONB(astext_type=sa.Text()) if is_pg else sa.JSON()
    vector_col_type: sa.types.TypeEngine[Any] = _PgVectorType() if is_pg else sa.JSON()

    if is_pg:
        if context.is_offline_mode():
            # Offline SQL generation has no live DB connection; emit a server-side
            # preflight check that executes before any table DDL is created.
            op.execute(
                """DO $$
DECLARE
    v_extversion TEXT;
    v_available  TEXT;
BEGIN
    SELECT extversion INTO v_extversion
    FROM pg_extension
    WHERE extname = 'vector';

    IF v_extversion IS NULL THEN
        SELECT default_version INTO v_available
        FROM pg_available_extensions
        WHERE name = 'vector';

        IF v_available IS NULL THEN
            RAISE EXCEPTION
                'pgvector extension (''vector'') binaries are NOT available on this PostgreSQL server. '
                'Ensure the database runs a pgvector-enabled image (e.g. pgvector/pgvector:pg17), '
                'have a privileged DBA/bootstrap role pre-install the extension with '
                '''CREATE EXTENSION IF NOT EXISTS vector;'', and re-run this migration.';
        ELSE
            RAISE EXCEPTION
                'pgvector extension (''vector'' v%) is available on the server but is NOT enabled '
                'in the current database. Have a privileged DBA/bootstrap role execute '
                '''CREATE EXTENSION IF NOT EXISTS vector;'' separately before running this migration. '
                'Do NOT grant SUPERUSER to svc_db_migrator.',
                v_available;
        END IF;
    END IF;
END $$;"""
            )
        else:
            _verify_pgvector_extension(bind)

    # 1. llm_provider_configs (embedding-only; existing llm_config owns chat)
    op.create_table(
        "llm_provider_configs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("provider_name", sa.String(length=100), nullable=False),
        sa.Column("provider_type", sa.String(length=50), nullable=False),
        sa.Column("purpose", sa.String(length=20), nullable=False, server_default="embedding"),
        sa.Column("model_id", sa.String(length=255), nullable=True),
        sa.Column("embedding_model_id", sa.String(length=255), nullable=True),
        sa.Column("embedding_dimensions", sa.Integer(), nullable=True),
        sa.Column("api_endpoint", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "auth_header",
            sa.String(length=255),
            nullable=False,
            server_default="Authorization: Bearer",
        ),
        sa.Column("encrypted_api_key", sa.Text(), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "is_default",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "config_metadata",
            json_type,
            nullable=False,
            server_default=sa.text("'{}'::jsonb") if is_pg else sa.text("'{}'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.UniqueConstraint(
            "provider_name", "purpose", name="uq_llm_provider_configs_name_purpose"
        ),
        sa.CheckConstraint(
            "purpose = 'embedding'",
            name="ck_llm_provider_configs_purpose",
        ),
        sa.CheckConstraint(
            "embedding_dimensions IS NULL OR embedding_dimensions > 0",
            name="ck_llm_provider_configs_embed_dim_pos",
        ),
        sa.CheckConstraint(
            "purpose = 'embedding' AND embedding_model_id IS NOT NULL",
            name="ck_llm_provider_configs_purpose_model",
        ),
    )
    op.create_index(
        "ix_llm_provider_configs_purpose_enabled",
        "llm_provider_configs",
        ["purpose", "enabled"],
    )
    if is_pg:
        op.execute(
            "CREATE UNIQUE INDEX uq_llm_provider_configs_single_default_embedding "
            "ON public.llm_provider_configs (purpose) "
            "WHERE is_default IS TRUE;"
        )
    else:
        op.execute(
            "CREATE UNIQUE INDEX uq_llm_provider_configs_single_default_embedding "
            "ON llm_provider_configs (purpose) "
            "WHERE is_default = 1;"
        )

    # 2. rag_documents (strict cluster/global/incident ownership; RESTRICT cluster delete)
    op.create_table(
        "rag_documents",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "cluster_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("clusters.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("scope", sa.String(length=20), nullable=False, server_default="cluster"),
        sa.Column("source_identifier", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False, server_default="general"),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "doc_metadata",
            json_type,
            nullable=False,
            server_default=sa.text("'{}'::jsonb") if is_pg else sa.text("'{}'"),
        ),
        sa.Column(
            "indexing_status",
            sa.String(length=20),
            nullable=False,
            server_default="pending",
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("indexed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "scope IN ('global', 'cluster', 'incident')",
            name="ck_rag_documents_scope",
        ),
        sa.CheckConstraint(
            "(scope = 'global' AND cluster_id IS NULL) OR "
            "(scope IN ('cluster', 'incident') AND cluster_id IS NOT NULL)",
            name="ck_rag_documents_scope_cluster_match",
        ),
        sa.CheckConstraint(
            "indexing_status IN ('pending', 'indexing', 'indexed', 'failed', 'stale')",
            name="ck_rag_documents_indexing_status",
        ),
    )
    op.create_index(
        "ix_rag_documents_cluster_status",
        "rag_documents",
        ["cluster_id", "indexing_status"],
    )
    op.create_index(
        "ix_rag_documents_scope_category",
        "rag_documents",
        ["scope", "category"],
    )
    op.create_index(
        "ix_rag_documents_content_hash",
        "rag_documents",
        ["content_hash"],
    )

    if is_pg:
        op.execute(
            "CREATE UNIQUE INDEX uq_rag_documents_global_source "
            "ON public.rag_documents (source_identifier) "
            "WHERE cluster_id IS NULL;"
        )
        op.execute(
            "CREATE UNIQUE INDEX uq_rag_documents_cluster_source "
            "ON public.rag_documents (cluster_id, source_identifier) "
            "WHERE cluster_id IS NOT NULL;"
        )
        op.execute(
            "CREATE INDEX ix_rag_documents_metadata_gin "
            "ON public.rag_documents USING gin (doc_metadata);"
        )

    # 3. rag_chunks (flexible vector column with per-row dimension check)
    chunk_checks = [
        sa.CheckConstraint("chunk_index >= 0", name="ck_rag_chunks_chunk_index_nonneg"),
        sa.CheckConstraint("embedding_dimensions > 0", name="ck_rag_chunks_embed_dim_pos"),
    ]
    if is_pg:
        chunk_checks.append(
            sa.CheckConstraint(
                "embedding IS NULL OR vector_dims(embedding) = embedding_dimensions",
                name="ck_rag_chunks_vector_dims_match",
            )
        )

    op.create_table(
        "rag_chunks",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "document_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("rag_documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("chunk_index", sa.Integer(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("embedding", vector_col_type, nullable=True),
        sa.Column("embedding_model_id", sa.String(length=255), nullable=False),
        sa.Column("embedding_dimensions", sa.Integer(), nullable=False),
        sa.Column(
            "chunk_metadata",
            json_type,
            nullable=False,
            server_default=sa.text("'{}'::jsonb") if is_pg else sa.text("'{}'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.UniqueConstraint(
            "document_id", "chunk_index", name="uq_rag_chunks_document_chunk_idx"
        ),
        *chunk_checks,
    )
    op.create_index("ix_rag_chunks_document_id", "rag_chunks", ["document_id"])
    op.create_index(
        "ix_rag_chunks_embedding_model", "rag_chunks", ["embedding_model_id"]
    )
    if is_pg:
        op.execute(
            "CREATE INDEX ix_rag_chunks_metadata_gin "
            "ON public.rag_chunks USING gin (chunk_metadata);"
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    if is_pg:
        op.execute("DROP INDEX IF EXISTS public.ix_rag_chunks_metadata_gin;")
    op.drop_index("ix_rag_chunks_embedding_model", table_name="rag_chunks")
    op.drop_index("ix_rag_chunks_document_id", table_name="rag_chunks")
    op.drop_table("rag_chunks")

    if is_pg:
        op.execute("DROP INDEX IF EXISTS public.ix_rag_documents_metadata_gin;")
        op.execute("DROP INDEX IF EXISTS public.uq_rag_documents_cluster_source;")
        op.execute("DROP INDEX IF EXISTS public.uq_rag_documents_global_source;")
    op.drop_index("ix_rag_documents_content_hash", table_name="rag_documents")
    op.drop_index("ix_rag_documents_scope_category", table_name="rag_documents")
    op.drop_index("ix_rag_documents_cluster_status", table_name="rag_documents")
    op.drop_table("rag_documents")

    if is_pg:
        op.execute(
            "DROP INDEX IF EXISTS public.uq_llm_provider_configs_single_default_embedding;"
        )
    else:
        op.execute(
            "DROP INDEX IF EXISTS uq_llm_provider_configs_single_default_embedding;"
        )
    op.drop_index(
        "ix_llm_provider_configs_purpose_enabled", table_name="llm_provider_configs"
    )
    op.drop_table("llm_provider_configs")
