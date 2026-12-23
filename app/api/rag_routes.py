"""Authenticated FastAPI routes for PostgreSQL + pgvector RAG (Layers 2, 3, 4, 7, 8).

Mount in ``app/main.py`` with:
    from app.api.rag_routes import router as rag_router
    app.include_router(rag_router, prefix="/api")

Security invariants:
  - Embedding provider CRUD is ``admin``-only and NEVER returns plaintext or
    encrypted API keys.
  - Document ingestion, listing, deletion, and retrieval enforce authenticated
    caller identity and independent cluster authorization before touching SQL.
  - Errors are sanitized via ``sanitize_error_message``.
  - Does NOT modify existing ``/api/llm-config`` or ``llm_config`` chat table.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import inspect, select, text, update
from sqlalchemy.orm import Session

from app.auth import get_current_user, get_db, require_roles
from app.database import User
from app.rag.ingestion import (
    DEFAULT_CHUNK_OVERLAP,
    DEFAULT_CHUNK_SIZE,
    IngestionDocument,
    delete_document_pg,
    ingest_document_pg,
    mark_stale_for_model_change,
    recover_stale_indexing,
)
from app.rag.llm_bridge import is_pgvector_rag_enabled
from app.rag.pg_embedding_service import (
    EmbeddingServiceError,
    build_client_from_db,
    get_default_embedding_config_row,
    save_embedding_provider_config,
)
from app.rag.pg_retriever import (
    DEFAULT_MIN_SIMILARITY,
    DEFAULT_TOP_K,
    get_active_rag_backend,
    retrieve_pgvector,
)
from app.rag.security import (
    ClusterAuthorizationError,
    authorize_cluster_access,
    sanitize_error_message,
)
from app.rag_models import LLMProviderConfig, RagDocument

router = APIRouter(prefix="/rag", tags=["RAG"])


class EmbeddingConfigRequest(BaseModel):
    provider_name: str = Field(min_length=2, max_length=100)
    provider_type: Literal["gemini", "openai", "openai_compatible"]
    embedding_model_id: str = Field(min_length=2, max_length=255)
    embedding_dimensions: int = Field(gt=0, le=16000)
    api_endpoint: str = Field(min_length=8, max_length=512)
    api_token: str | None = Field(default=None, description="Optional on update; never returned.")
    auth_header: str = Field(default="Authorization: Bearer", max_length=255)
    enabled: bool = True
    is_default: bool = False
    config_metadata: dict[str, Any] = Field(default_factory=dict)


class IngestDocumentRequest(BaseModel):
    source_identifier: str = Field(min_length=1, max_length=512)
    title: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1)
    scope: Literal["global", "cluster", "incident"] = "cluster"
    cluster_id: str | None = None
    category: str = Field(default="general", max_length=100)
    metadata: dict[str, Any] = Field(default_factory=dict)
    chunk_size: int = Field(default=DEFAULT_CHUNK_SIZE, ge=100, le=8000)
    chunk_overlap: int = Field(default=DEFAULT_CHUNK_OVERLAP, ge=0, le=2000)
    force_reindex: bool = False


class RetrieveRequest(BaseModel):
    query: str = Field(min_length=1, max_length=4000)
    cluster_id: str | None = None
    include_global: bool = True
    include_incident_scope: bool = True
    category: str | None = None
    metadata_filter: dict[str, Any] | None = None
    top_k: int = Field(default=DEFAULT_TOP_K, ge=1, le=50)
    min_similarity: float = Field(default=DEFAULT_MIN_SIMILARITY, ge=0.0, le=1.0)


def _get_user_allowed_clusters(user: User) -> list[str]:
    """Extract server-side authorized cluster IDs attached to the authenticated user."""
    raw = getattr(user, "allowed_cluster_ids", None)
    if raw is None:
        return []
    return [str(cid) for cid in raw]


REQUIRED_RAG_TABLES = ("llm_provider_configs", "rag_documents", "rag_chunks")
TARGET_RAG_MIGRATION_REVISION = "20261223_0005"


def _inspect_rag_provisioning(db: Session) -> dict[str, Any]:
    """Read-only check of pgvector extension, Alembic revision, and RAG table existence.

    Never executes DDL or mutates database state.
    """
    bind = db.get_bind()
    dialect = getattr(getattr(bind, "dialect", None), "name", "")
    existing_tables: set[str] = set()
    try:
        existing_tables = set(inspect(bind).get_table_names())
    except Exception:
        existing_tables = set()

    present_tables = [t for t in REQUIRED_RAG_TABLES if t in existing_tables]
    missing_tables = [t for t in REQUIRED_RAG_TABLES if t not in existing_tables]
    schema_provisioned = len(missing_tables) == 0

    alembic_revision: str | None = None
    if "alembic_version" in existing_tables:
        try:
            row = db.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).fetchone()
            if row and row[0]:
                alembic_revision = str(row[0])
        except Exception:
            alembic_revision = None

    ext_installed = False
    ext_version: str | None = None
    ext_status = "missing"
    if dialect == "postgresql":
        try:
            row = db.execute(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector' LIMIT 1")
            ).fetchone()
            if row:
                ext_installed = True
                ext_version = str(row[0]) if row[0] is not None else None
                ext_status = "available"
        except Exception:
            ext_installed = False
            ext_status = "unavailable"
    elif dialect == "sqlite":
        ext_status = "sqlite_test"

    migration_status = "applied" if schema_provisioned else "pending"
    return {
        "pgvector_extension": {
            "installed": ext_installed,
            "version": ext_version,
            "status": ext_status,
        },
        "schema_tables": {
            "required": list(REQUIRED_RAG_TABLES),
            "present": present_tables,
            "missing": missing_tables,
            "provisioned": schema_provisioned,
        },
        "alembic_revision": alembic_revision,
        "target_migration_revision": TARGET_RAG_MIGRATION_REVISION,
        "migration_status": migration_status,
    }


def _require_rag_schema(db: Session) -> None:
    """Return HTTP 503 with a safe message when RAG tables are not yet provisioned."""
    info = _inspect_rag_provisioning(db)
    if not info["schema_tables"]["provisioned"]:
        missing = ", ".join(info["schema_tables"]["missing"])
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"RAG schema is not provisioned (migration {TARGET_RAG_MIGRATION_REVISION} pending; "
                f"missing tables: {missing})."
            ),
        )


@router.get("/health")
def rag_health(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    del current_user  # authenticated access enforced
    provisioning = _inspect_rag_provisioning(db)
    schema_provisioned = provisioning["schema_tables"]["provisioned"]
    default_cfg: dict[str, Any] | None = None
    if schema_provisioned:
        try:
            default_cfg = get_default_embedding_config_row(db).to_safe_dict()
        except Exception:
            default_cfg = None

    has_enabled_default = bool(default_cfg and default_cfg.get("enabled"))
    ext_ok = provisioning["pgvector_extension"]["installed"] or provisioning["pgvector_extension"]["status"] == "sqlite_test"
    if not ext_ok and provisioning["pgvector_extension"]["status"] != "available":
        readiness = "not_ready"
        readiness_reason = "PostgreSQL pgvector extension is not available."
    elif not schema_provisioned:
        readiness = "not_ready"
        readiness_reason = (
            f"RAG schema is not provisioned (migration {TARGET_RAG_MIGRATION_REVISION} pending)."
        )
    elif not has_enabled_default:
        readiness = "not_ready"
        readiness_reason = "No enabled default embedding provider configured in llm_provider_configs."
    else:
        readiness = "ready"
        readiness_reason = "pgvector extension, RAG schema, and default embedding provider are ready."

    return {
        "backend": get_active_rag_backend(),
        "pgvector_rag_enabled": is_pgvector_rag_enabled(),
        "chat_config_authority": "llm_config",
        "embedding_config_authority": "llm_provider_configs",
        "default_embedding_config": default_cfg,
        "chroma_retained": True,
        "pgvector_extension": provisioning["pgvector_extension"],
        "schema_tables": provisioning["schema_tables"],
        "alembic_revision": provisioning["alembic_revision"],
        "target_migration_revision": provisioning["target_migration_revision"],
        "migration_status": provisioning["migration_status"],
        "operational_readiness": readiness,
        "readiness_reason": readiness_reason,
        "evaluation_status": "not_run" if not schema_provisioned else "ready_for_eval",
    }


@router.get("/embedding-configs")
def list_embedding_configs(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    del current_user
    _require_rag_schema(db)
    rows = (
        db.execute(
            select(LLMProviderConfig)
            .where(LLMProviderConfig.purpose == "embedding")
            .order_by(LLMProviderConfig.provider_name.asc())
        )
        .scalars()
        .all()
    )
    return [r.to_safe_dict() for r in rows]


@router.post("/embedding-configs", status_code=status.HTTP_201_CREATED)
def upsert_embedding_config(
    payload: EmbeddingConfigRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    del current_user
    _require_rag_schema(db)
    try:
        return save_embedding_provider_config(
            db,
            provider_name=payload.provider_name,
            provider_type=payload.provider_type,
            embedding_model_id=payload.embedding_model_id,
            embedding_dimensions=payload.embedding_dimensions,
            api_endpoint=payload.api_endpoint,
            api_token=payload.api_token,
            auth_header=payload.auth_header,
            enabled=payload.enabled,
            is_default=payload.is_default,
            config_metadata=payload.config_metadata,
        )
    except EmbeddingServiceError as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc)) from None


@router.post("/embedding-configs/{config_id}/set-default")
def set_default_embedding_config(
    config_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    del current_user
    _require_rag_schema(db)
    try:
        cid = uuid.UUID(config_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid config_id.") from None

    target = db.get(LLMProviderConfig, cid)
    if target is None or target.purpose != "embedding":
        raise HTTPException(status_code=404, detail="Embedding provider config not found.")

    db.execute(
        update(LLMProviderConfig)
        .where(LLMProviderConfig.purpose == "embedding")
        .values(is_default=False)
    )
    target.is_default = True
    target.enabled = True
    db.commit()
    db.refresh(target)
    return target.to_safe_dict()


@router.post("/documents/ingest")
def ingest_document(
    payload: IngestDocumentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        auth_cluster = authorize_cluster_access(
            user_role=current_user.role,
            allowed_cluster_ids=_get_user_allowed_clusters(current_user),
            requested_cluster_id=payload.cluster_id,
            scope=payload.scope,
            is_write=True,
        )
        _require_rag_schema(db)
        embedder = build_client_from_db(db)
        result = ingest_document_pg(
            db,
            IngestionDocument(
                source_identifier=payload.source_identifier,
                title=payload.title,
                content=payload.content,
                scope=payload.scope,
                cluster_id=auth_cluster,
                category=payload.category,
                metadata=payload.metadata,
            ),
            embedder,
            chunk_size=payload.chunk_size,
            chunk_overlap=payload.chunk_overlap,
            force_reindex=payload.force_reindex,
        )
        return result.__dict__
    except ClusterAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except (EmbeddingServiceError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc)) from None


@router.get("/documents")
def list_documents(
    cluster_id: str | None = Query(default=None),
    include_global: bool = Query(default=True),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        scope = "global" if cluster_id is None else "cluster"
        auth_cluster = authorize_cluster_access(
            user_role=current_user.role,
            allowed_cluster_ids=_get_user_allowed_clusters(current_user),
            requested_cluster_id=cluster_id,
            scope=scope,
            allow_global_read=include_global,
            is_write=False,
        )
    except ClusterAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None

    _require_rag_schema(db)
    stmt = select(RagDocument)
    if auth_cluster is None:
        stmt = stmt.where(RagDocument.cluster_id.is_(None))
    elif include_global:
        stmt = stmt.where(
            RagDocument.cluster_id.is_(None)
            | (RagDocument.cluster_id == uuid.UUID(auth_cluster))
        )
    else:
        stmt = stmt.where(RagDocument.cluster_id == uuid.UUID(auth_cluster))

    rows = db.execute(stmt.order_by(RagDocument.updated_at.desc())).scalars().all()
    return [
        {
            "id": str(r.id),
            "cluster_id": str(r.cluster_id) if r.cluster_id else None,
            "scope": r.scope,
            "source_identifier": r.source_identifier,
            "title": r.title,
            "category": r.category,
            "content_hash": r.content_hash,
            "indexing_status": r.indexing_status,
            "error_message": r.error_message,
            "indexed_at": r.indexed_at.isoformat() if r.indexed_at else None,
        }
        for r in rows
    ]


@router.delete("/documents/{document_id}")
def remove_document(
    document_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        did = uuid.UUID(document_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid document_id.") from None

    _require_rag_schema(db)
    doc = db.get(RagDocument, did)
    if doc is None:
        raise HTTPException(status_code=404, detail="Document not found.")

    try:
        authorize_cluster_access(
            user_role=current_user.role,
            allowed_cluster_ids=_get_user_allowed_clusters(current_user),
            requested_cluster_id=str(doc.cluster_id) if doc.cluster_id else None,
            scope=doc.scope,
            is_write=True,
        )
    except ClusterAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None

    deleted = delete_document_pg(db, document_id=did)
    return {"deleted": deleted, "document_id": str(did)}


@router.post("/documents/reconcile")
def reconcile_documents(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    del current_user
    _require_rag_schema(db)
    recovered = recover_stale_indexing(db)
    stale_marked = 0
    try:
        default_cfg = get_default_embedding_config_row(db)
        if default_cfg.embedding_model_id and default_cfg.embedding_dimensions:
            stale_marked = mark_stale_for_model_change(
                db,
                active_model_id=default_cfg.embedding_model_id,
                active_dimensions=int(default_cfg.embedding_dimensions),
            )
    except EmbeddingServiceError:
        pass
    return {"recovered_stuck_indexing": recovered, "marked_stale_model_mismatch": stale_marked}


@router.post("/retrieve")
def retrieve_knowledge(
    payload: RetrieveRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _require_rag_schema(db)
    try:
        embedder = build_client_from_db(db)
        query_vec = embedder.embed_query(payload.query)
        chunks = retrieve_pgvector(
            db,
            query_text=payload.query,
            query_embedding=query_vec,
            active_model_id=embedder.model_id,
            active_dimensions=embedder.dimensions,
            user_role=current_user.role,
            allowed_cluster_ids=_get_user_allowed_clusters(current_user),
            requested_cluster_id=payload.cluster_id,
            include_global=payload.include_global,
            include_incident_scope=payload.include_incident_scope,
            category=payload.category,
            metadata_filter=payload.metadata_filter,
            top_k=payload.top_k,
            min_similarity=payload.min_similarity,
        )
        return {
            "count": len(chunks),
            "embedding_model_id": embedder.model_id,
            "embedding_dimensions": embedder.dimensions,
            "results": [c.__dict__ for c in chunks],
        }
    except ClusterAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except (EmbeddingServiceError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc)) from None
