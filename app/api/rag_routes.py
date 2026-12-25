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

import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import inspect, or_, select, text, update
from sqlalchemy.exc import OperationalError, ProgrammingError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import get_current_user, get_db, require_roles
from app.services.cluster_registry import get_user_cluster_ids
from app.database import Cluster, User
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
    update_embedding_provider_config,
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
from app.rag_models import LLMProviderConfig, RagDocument, RagEvaluationRun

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


def _get_user_allowed_clusters(db: Session, user: User) -> list[str]:
    """Return cluster UUID strings explicitly bound to user via user_cluster_bindings."""
    return [str(cid) for cid in get_user_cluster_ids(db, user)]


def _resolve_cluster_id(db: Session, cluster_id: str | None) -> str | None:
    """Resolve the ``'local'`` UI alias to the canonical local cluster UUID."""
    if cluster_id is None:
        return None
    cleaned = str(cluster_id).strip()
    if not cleaned:
        return None
    if cleaned.lower() == "local":
        local_id = db.execute(
            select(Cluster.id)
            .where(Cluster.connection_method == "local")
            .limit(1)
        ).scalar_one_or_none()
        return str(local_id) if local_id is not None else cleaned
    return cleaned


_REQUIRED_RAG_TABLES = ("llm_provider_configs", "rag_documents", "rag_chunks")
_TARGET_MIGRATION_REVISION = "20261223_0005"
_EVAL_LOCK = threading.Lock()
_LATEST_EVALUATION: dict[str, Any] | None = None


def _is_missing_table_error(exc: BaseException) -> bool:
    """Return True only when a DB error explicitly indicates a missing table/relation."""
    if not isinstance(exc, (ProgrammingError, OperationalError)):
        return False
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    if sqlstate == "42P01":
        return True
    orig_name = type(orig).__name__ if orig is not None else ""
    if orig_name == "UndefinedTable":
        return True
    msg = str(orig or exc).lower()
    return (
        "undefined table" in msg
        or "no such table" in msg
        or ("relation " in msg and " does not exist" in msg)
    )


@router.get("/health")
def rag_health(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    del current_user  # authenticated access enforced
    bind = db.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    # 1. Inspect required RAG schema tables.
    try:
        existing_tables = set(inspect(bind).get_table_names(schema="public" if is_pg else None))
    except SQLAlchemyError:
        existing_tables = set()
    present_tables = [t for t in _REQUIRED_RAG_TABLES if t in existing_tables]
    missing_tables = [t for t in _REQUIRED_RAG_TABLES if t not in existing_tables]
    schema_provisioned = len(missing_tables) == 0

    # 2. Check live Alembic revision.
    alembic_revision: str | None = None
    try:
        alembic_revision = db.execute(
            text("SELECT version_num FROM public.alembic_version LIMIT 1" if is_pg else "SELECT version_num FROM alembic_version LIMIT 1")
        ).scalar_one_or_none()
    except (ProgrammingError, OperationalError) as exc:
        if not _is_missing_table_error(exc):
            raise
        db.rollback()
        alembic_revision = None

    # 3. Check pgvector extension status (PostgreSQL only).
    if is_pg:
        try:
            ext_version = db.execute(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            ).scalar_one_or_none()
            pgvector_extension = {
                "installed": ext_version is not None,
                "version": str(ext_version) if ext_version is not None else None,
                "status": "available" if ext_version is not None else "missing",
            }
        except SQLAlchemyError:
            db.rollback()
            pgvector_extension = {"installed": False, "version": None, "status": "unavailable"}
    else:
        pgvector_extension = {"installed": False, "version": None, "status": "unavailable"}

    # 4. Read default embedding provider config safely.
    default_cfg: dict[str, Any] | None = None
    if schema_provisioned:
        try:
            default_cfg = get_default_embedding_config_row(db).to_safe_dict()
        except EmbeddingServiceError:
            default_cfg = None
        except (ProgrammingError, OperationalError) as exc:
            if not _is_missing_table_error(exc):
                raise
            db.rollback()
            default_cfg = None

    migration_applied = schema_provisioned and bool(alembic_revision and alembic_revision >= _TARGET_MIGRATION_REVISION)
    migration_status = "applied" if migration_applied else "pending"

    if not schema_provisioned:
        operational_readiness = "not_ready"
        readiness_reason = f"RAG schema is not provisioned (migration {_TARGET_MIGRATION_REVISION} pending)."
    elif is_pg and not pgvector_extension["installed"]:
        operational_readiness = "not_ready"
        readiness_reason = "pgvector extension ('vector') is not installed."
    elif default_cfg is None:
        operational_readiness = "not_ready"
        readiness_reason = "No default embedding provider configured."
    else:
        operational_readiness = "ready"
        readiness_reason = "RAG schema provisioned and default embedding provider configured."

    return {
        "backend": get_active_rag_backend(),
        "pgvector_rag_enabled": is_pgvector_rag_enabled(),
        "chat_config_authority": "llm_config",
        "embedding_config_authority": "llm_provider_configs",
        "default_embedding_config": default_cfg,
        "chroma_retained": True,
        "alembic_revision": alembic_revision,
        "target_migration_revision": _TARGET_MIGRATION_REVISION,
        "migration_status": migration_status,
        "operational_readiness": operational_readiness,
        "readiness_reason": readiness_reason,
        "pgvector_extension": pgvector_extension,
        "schema_tables": {
            "required": list(_REQUIRED_RAG_TABLES),
            "present": present_tables,
            "missing": missing_tables,
            "provisioned": schema_provisioned,
        },
        "evaluation_status": (_LATEST_EVALUATION["status"] if _LATEST_EVALUATION else "not_run"),
        "latest_evaluation": _LATEST_EVALUATION,
    }


@router.get("/embedding-configs")
def list_embedding_configs(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    del current_user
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


@router.put("/embedding-configs/{config_id}")
def update_embedding_config(
    config_id: str,
    payload: EmbeddingConfigRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    """Edit an existing embedding provider config by ID (blank api_token preserves existing key)."""
    del current_user
    try:
        cid = uuid.UUID(config_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid config_id.") from None

    try:
        return update_embedding_provider_config(
            db,
            config_id=cid,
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
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except (EmbeddingServiceError, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc)) from None


@router.delete("/embedding-configs/{config_id}")
def delete_embedding_config(
    config_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    """Delete an embedding provider configuration by ID."""
    del current_user
    try:
        cid = uuid.UUID(config_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid config_id.") from None

    target = db.get(LLMProviderConfig, cid)
    if target is None or target.purpose != "embedding":
        raise HTTPException(status_code=404, detail="Embedding provider config not found.")

    was_default = bool(target.is_default)
    db.delete(target)
    db.commit()
    return {
        "deleted": True,
        "config_id": str(cid),
        "was_default": was_default,
    }


@router.post("/documents/ingest")
def ingest_document(
    payload: IngestDocumentRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        auth_cluster = authorize_cluster_access(
            user_role=current_user.role,
            allowed_cluster_ids=_get_user_allowed_clusters(db, current_user),
            requested_cluster_id=_resolve_cluster_id(db, payload.cluster_id),
            scope=payload.scope,
            is_write=True,
        )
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
        resolved_cluster_id = _resolve_cluster_id(db, cluster_id)
        scope = "global" if resolved_cluster_id is None else "cluster"
        auth_cluster = authorize_cluster_access(
            user_role=current_user.role,
            allowed_cluster_ids=_get_user_allowed_clusters(db, current_user),
            requested_cluster_id=resolved_cluster_id,
            scope=scope,
            allow_global_read=include_global,
            is_write=False,
        )
    except ClusterAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None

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

    doc = db.get(RagDocument, did)
    if doc is None:
        raise HTTPException(status_code=404, detail="Document not found.")

    try:
        authorize_cluster_access(
            user_role=current_user.role,
            allowed_cluster_ids=_get_user_allowed_clusters(db, current_user),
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
            allowed_cluster_ids=_get_user_allowed_clusters(db, current_user),
            requested_cluster_id=_resolve_cluster_id(db, payload.cluster_id),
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


_GENERIC_DOC_TITLES = frozenset(
    {
        "readme",
        "index",
        "overview",
        "guide",
        "runbook",
        "troubleshooting",
        "documentation",
        "docs",
        "document",
        "untitled",
        "notes",
        "summary",
        "manual",
    }
)


def _humanize_source_stem(source_identifier: str | None) -> str:
    raw = (source_identifier or "").strip().replace("\\", "/")
    basename = raw.rsplit("/", 1)[-1]
    stem = basename.rsplit(".", 1)[0] if "." in basename else basename
    humanized = stem.replace("-", " ").replace("_", " ").strip()
    return " ".join(humanized.split()) or raw


def _build_eval_probe_query(doc: Any, title_counts: dict[str, int]) -> str:
    """Use doc.title when descriptive and unique; otherwise fall back to filename stem."""
    raw_title = " ".join((getattr(doc, "title", None) or "").strip().split())
    norm_title = raw_title.lower().rstrip(":.-")
    source_id = getattr(doc, "source_identifier", None) or ""
    stem = _humanize_source_stem(source_id)

    if not raw_title or norm_title in _GENERIC_DOC_TITLES:
        return stem
    if title_counts.get(norm_title, 0) > 1 and stem and stem.lower() != norm_title:
        return f"{raw_title} {stem}"
    return raw_title


def _eval_table_exists(db: Session) -> bool:
    try:
        bind = db.get_bind()
        schema = "public" if bind.dialect.name == "postgresql" else None
        return "rag_evaluation_runs" in inspect(bind).get_table_names(schema=schema)
    except SQLAlchemyError:
        return False


class EvaluationRunRequest(BaseModel):
    top_k: int = Field(default=3, ge=1, le=10)
    min_similarity: float = Field(default=DEFAULT_MIN_SIMILARITY, ge=0.0, le=1.0)
    max_probes: int = Field(default=12, ge=1, le=25)


@router.get("/evaluation/latest")
def get_latest_evaluation(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    del current_user
    if _eval_table_exists(db):
        try:
            row = (
                db.execute(
                    select(RagEvaluationRun)
                    .order_by(RagEvaluationRun.ran_at.desc())
                    .limit(1)
                )
                .scalars()
                .first()
            )
            if row is not None:
                return row.to_summary_dict()
        except (ProgrammingError, OperationalError) as exc:
            db.rollback()
            if not _is_missing_table_error(exc):
                raise
    with _EVAL_LOCK:
        return _LATEST_EVALUATION or {"status": "not_run"}


@router.get("/evaluation/history")
def get_evaluation_history(
    limit: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    """Return recent persisted RAG evaluation runs ordered newest first."""
    del current_user
    if not _eval_table_exists(db):
        with _EVAL_LOCK:
            runs = [_LATEST_EVALUATION] if _LATEST_EVALUATION else []
        return {"persisted": False, "count": len(runs), "runs": runs}
    try:
        rows = (
            db.execute(
                select(RagEvaluationRun)
                .order_by(RagEvaluationRun.ran_at.desc())
                .limit(limit)
            )
            .scalars()
            .all()
        )
        runs = [r.to_summary_dict() for r in rows]
        return {"persisted": True, "count": len(runs), "runs": runs}
    except (ProgrammingError, OperationalError) as exc:
        db.rollback()
        if not _is_missing_table_error(exc):
            raise
        with _EVAL_LOCK:
            runs = [_LATEST_EVALUATION] if _LATEST_EVALUATION else []
        return {"persisted": False, "count": len(runs), "runs": runs}


@router.post("/evaluation/run")
def run_rag_evaluation(
    payload: EvaluationRunRequest | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
):
    """Run live retrieval quality & cluster-isolation probes against indexed pgvector documents."""
    global _LATEST_EVALUATION
    req = payload or EvaluationRunRequest()

    try:
        embedder = build_client_from_db(db)
    except (EmbeddingServiceError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc)) from None

    allowed_clusters = _get_user_allowed_clusters(db, current_user)
    allowed_set = set(allowed_clusters)
    allowed_uuids: list[uuid.UUID] = []
    for cid in allowed_set:
        try:
            allowed_uuids.append(uuid.UUID(cid))
        except ValueError:
            continue

    scope_filter = or_(
        RagDocument.scope != "cluster",
        RagDocument.cluster_id.is_(None),
        *(
            (RagDocument.cluster_id.in_(allowed_uuids),)
            if allowed_uuids
            else ()
        ),
    )

    indexed_docs = (
        db.execute(
            select(RagDocument)
            .where(RagDocument.indexing_status == "indexed")
            .where(scope_filter)
            .order_by(RagDocument.updated_at.desc())
            .limit(req.max_probes)
        )
        .scalars()
        .all()
    )
    if not indexed_docs:
        raise HTTPException(
            status_code=400,
            detail="No indexed documents found. Index at least one Markdown document before running evaluation.",
        )

    title_counts: dict[str, int] = {}
    for doc in indexed_docs:
        norm = " ".join((getattr(doc, "title", None) or "").strip().split()).lower().rstrip(":.-")
        if norm:
            title_counts[norm] = title_counts.get(norm, 0) + 1

    recall_scores: list[float] = []
    rr_scores: list[float] = []
    leaks = 0
    per_query: list[dict[str, Any]] = []

    try:
        for doc in indexed_docs:
            probe_query = _build_eval_probe_query(doc, title_counts)
            req_cluster_id = str(doc.cluster_id) if doc.cluster_id else None
            if doc.scope == "cluster" and req_cluster_id and req_cluster_id not in allowed_set:
                continue

            q_vec = embedder.embed_query(probe_query)
            hits = retrieve_pgvector(
                db,
                query_text=probe_query,
                query_embedding=q_vec,
                active_model_id=embedder.model_id,
                active_dimensions=embedder.dimensions,
                user_role=current_user.role,
                allowed_cluster_ids=allowed_clusters,
                requested_cluster_id=req_cluster_id,
                include_global=True,
                include_incident_scope=True,
                top_k=req.top_k,
                min_similarity=req.min_similarity,
            )

            returned_sources = [h.source_identifier for h in hits]
            query_leaks = 0
            for h in hits:
                h_cluster = getattr(h, "cluster_id", None)
                if getattr(h, "scope", None) == "cluster" and h_cluster and str(h_cluster) not in allowed_set:
                    query_leaks += 1
            leaks += query_leaks

            hit_rank: int | None = None
            hit_score: float | None = None
            for idx, h in enumerate(hits, start=1):
                if h.source_identifier == doc.source_identifier:
                    hit_rank = idx
                    hit_score = round(float(h.similarity), 3)
                    break

            recall = 1.0 if hit_rank is not None else 0.0
            rr = (1.0 / hit_rank) if hit_rank is not None else 0.0
            recall_scores.append(recall)
            rr_scores.append(rr)

            per_query.append(
                {
                    "query": probe_query,
                    "expected_source": doc.source_identifier,
                    "top_match": f"#{hit_rank} ({hit_score})" if hit_rank is not None else (returned_sources[0] if returned_sources else "None"),
                    "recall_at_k": recall,
                    "reciprocal_rank": round(rr, 4),
                    "isolation": "Pass" if query_leaks == 0 else "Leak detected",
                }
            )

        # Negative / empty-query guard probe
        neg_query = "zzzz-nonexistent-kube-insight-eval-sentinel-98234"
        neg_vec = embedder.embed_query(neg_query)
        neg_hits = retrieve_pgvector(
            db,
            query_text=neg_query,
            query_embedding=neg_vec,
            active_model_id=embedder.model_id,
            active_dimensions=embedder.dimensions,
            user_role=current_user.role,
            allowed_cluster_ids=allowed_clusters,
            requested_cluster_id=None,
            include_global=True,
            include_incident_scope=True,
            top_k=req.top_k,
            min_similarity=max(req.min_similarity, 0.8),
        )
        empty_ok = len(neg_hits) == 0
        per_query.append(
            {
                "query": "Unrelated sentinel query",
                "expected_source": "(expect empty)",
                "top_match": "None" if empty_ok else neg_hits[0].source_identifier,
                "recall_at_k": 1.0 if empty_ok else 0.0,
                "reciprocal_rank": 1.0 if empty_ok else 0.0,
                "isolation": "Pass" if empty_ok else "Unexpected hit",
            }
        )
    except (EmbeddingServiceError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=sanitize_error_message(exc)) from None

    avg_recall = round(sum(recall_scores) / len(recall_scores), 4) if recall_scores else 0.0
    avg_mrr = round(sum(rr_scores) / len(rr_scores), 4) if rr_scores else 0.0
    eval_status = "passed" if (leaks == 0 and avg_recall >= 0.5 and empty_ok) else "warning"
    ran_at_dt = datetime.now(timezone.utc)

    summary: dict[str, Any] = {
        "status": eval_status,
        "ran_at": ran_at_dt.isoformat(),
        "total_queries": len(per_query),
        "top_k": req.top_k,
        "min_similarity": req.min_similarity,
        "recall_at_k": avg_recall,
        "mrr": avg_mrr,
        "cross_cluster_leaks": leaks,
        "missing_knowledge_passed": 1 if empty_ok else 0,
        "missing_knowledge_total": 1,
        "active_model_id": embedder.model_id,
        "active_dimensions": embedder.dimensions,
        "indexed_documents_count": len(indexed_docs),
        "per_query": per_query,
        "persisted": False,
    }

    if _eval_table_exists(db):
        try:
            row = RagEvaluationRun(
                id=uuid.uuid4(),
                status=eval_status,
                ran_at=ran_at_dt,
                ran_by_user_id=getattr(current_user, "id", None),
                top_k=req.top_k,
                min_similarity=req.min_similarity,
                total_queries=len(per_query),
                recall_at_k=avg_recall,
                mrr=avg_mrr,
                cross_cluster_leaks=leaks,
                missing_knowledge_passed=1 if empty_ok else 0,
                missing_knowledge_total=1,
                active_model_id=embedder.model_id,
                active_dimensions=embedder.dimensions,
                indexed_documents_count=len(indexed_docs),
                per_query_json=per_query,
                created_at=ran_at_dt,
            )
            db.add(row)
            db.commit()
            summary["id"] = str(row.id)
            summary["persisted"] = True
        except (ProgrammingError, OperationalError) as exc:
            db.rollback()
            if not _is_missing_table_error(exc):
                raise

    with _EVAL_LOCK:
        _LATEST_EVALUATION = summary
    return summary
