"""PostgreSQL + pgvector cosine-similarity retriever with SQL-first authorization (Layer 4).

Safety invariants:
  1. Caller authorization (``authorize_cluster_access``) MUST run BEFORE SQL.
  2. Scope (``global`` vs ``authorized_cluster_id``), ``embedding_model_id``,
     ``embedding_dimensions``, and ``indexing_status = 'indexed'`` are filtered
     in SQL ``WHERE`` BEFORE similarity ranking and ``LIMIT``.
  3. Zero full-table Python vector scans on PostgreSQL.
  4. Production retrieval cutover remains disabled by default
     (``RAG_BACKEND=chroma``).
"""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from typing import Any

from app.rag.security import (
    ClusterAuthorizationError,
    authorize_cluster_access,
    build_safe_sql_scope_filter,
    neutralize_retrieved_text,
)

DEFAULT_TOP_K = 5
DEFAULT_MIN_SIMILARITY = 0.25


def get_active_rag_backend() -> str:
    """Return active backend flag: 'chroma' (default), 'pgvector', or 'shadow'."""
    val = (os.getenv("RAG_BACKEND", "chroma") or "chroma").strip().lower()
    if val not in ("chroma", "pgvector", "shadow"):
        return "chroma"
    return val


@dataclass(frozen=True)
class RetrievedChunk:
    chunk_id: str
    document_id: str
    source_identifier: str
    title: str
    scope: str
    cluster_id: str | None
    category: str
    chunk_index: int
    content: str
    similarity: float
    lexical_score: float = 0.0
    combined_score: float = 0.0
    embedding_model_id: str = ""
    embedding_dimensions: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)
    indexed_at: str | None = None
    indexing_status: str = "indexed"


def cosine_similarity(a: list[float], b: list[float]) -> float:
    """Pure-Python cosine similarity used for offline evaluation and unit tests."""
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def lexical_overlap_score(query: str, text: str) -> float:
    """Lightweight normalized token-overlap boost for Kubernetes identifiers/error codes."""
    q_tokens = {t for t in re.findall(r"[a-z0-9_.\-]{3,}", (query or "").lower())}
    if not q_tokens:
        return 0.0
    t_tokens = {t for t in re.findall(r"[a-z0-9_.\-]{3,}", (text or "").lower())}
    if not t_tokens:
        return 0.0
    return len(q_tokens & t_tokens) / len(q_tokens)


def build_pgvector_search_sql(
    *,
    authorized_cluster_id: str | None,
    include_global: bool = True,
    category: str | None = None,
    metadata_filter_json: str | None = None,
    embedding_dimensions: int,
    include_incident_scope: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Build parameterized PostgreSQL pgvector cosine-distance SQL.

    Uses ``1 - (c.embedding::vector(D) <=> CAST(:query_vec AS vector(D)))``
    so HNSW indexes on ``vector(D)`` can be matched by the planner when present,
    with ALL authorization, status, model, and dimension predicates inside ``WHERE``.
    """
    scope_clause, params = build_safe_sql_scope_filter(
        authorized_cluster_id=authorized_cluster_id,
        include_global=include_global,
    )
    where_parts = [
        scope_clause,
        "d.indexing_status = 'indexed'",
        "c.embedding IS NOT NULL",
        "c.embedding_model_id = :active_model",
        "c.embedding_dimensions = :active_dim",
    ]
    if not include_incident_scope:
        where_parts.append("d.scope <> 'incident'")
    if category:
        where_parts.append("d.category = :category")
        params["category"] = category.strip()
    if metadata_filter_json:
        where_parts.append("d.doc_metadata @> CAST(:meta_filter AS jsonb)")
        params["meta_filter"] = metadata_filter_json

    dim = int(embedding_dimensions)
    if dim <= 0:
        raise ValueError("embedding_dimensions must be positive.")

    sql = f"""
        SELECT
            c.id::text AS chunk_id,
            d.id::text AS document_id,
            d.source_identifier,
            d.title,
            d.scope,
            d.cluster_id::text AS cluster_id,
            d.category,
            c.chunk_index,
            c.content,
            c.embedding_model_id,
            c.embedding_dimensions,
            c.chunk_metadata,
            d.indexing_status,
            d.indexed_at,
            (1.0 - (c.embedding::vector({dim}) <=> CAST(:query_vec AS vector({dim})))) AS similarity
        FROM public.rag_chunks c
        JOIN public.rag_documents d ON d.id = c.document_id
        WHERE {' AND '.join(where_parts)}
          AND (1.0 - (c.embedding::vector({dim}) <=> CAST(:query_vec AS vector({dim})))) >= :min_similarity
        ORDER BY c.embedding::vector({dim}) <=> CAST(:query_vec AS vector({dim})) ASC
        LIMIT :top_k
    """
    return sql, params


def retrieve_pgvector(
    db: Any,
    *,
    query_text: str,
    query_embedding: list[float],
    active_model_id: str,
    active_dimensions: int,
    user_role: str,
    allowed_cluster_ids: list[str] | None,
    requested_cluster_id: str | None = None,
    include_global: bool = True,
    include_incident_scope: bool = True,
    category: str | None = None,
    metadata_filter: dict[str, Any] | None = None,
    top_k: int = DEFAULT_TOP_K,
    min_similarity: float = DEFAULT_MIN_SIMILARITY,
    lexical_weight: float = 0.15,
) -> list[RetrievedChunk]:
    """Execute authorized PostgreSQL pgvector similarity retrieval with optional lexical boost."""
    import json
    from sqlalchemy import text

    if len(query_embedding) != active_dimensions:
        raise ValueError(
            f"Query embedding dimension mismatch: expected {active_dimensions}, "
            f"got {len(query_embedding)}."
        )

    scope = "global" if requested_cluster_id is None else "cluster"
    auth_cluster_id = authorize_cluster_access(
        user_role=user_role,
        allowed_cluster_ids=allowed_cluster_ids,
        requested_cluster_id=requested_cluster_id,
        scope=scope,
        allow_global_read=include_global,
        is_write=False,
    )

    meta_json = json.dumps(metadata_filter) if metadata_filter else None
    bounded_k = max(1, min(int(top_k), 50))
    # Over-fetch slightly when applying lexical re-ranking inside authorized candidate set.
    sql_limit = min(50, bounded_k * 2) if lexical_weight > 0 else bounded_k

    sql, params = build_pgvector_search_sql(
        authorized_cluster_id=auth_cluster_id,
        include_global=include_global,
        category=category,
        metadata_filter_json=meta_json,
        embedding_dimensions=active_dimensions,
        include_incident_scope=include_incident_scope,
    )
    vec_literal = "[" + ",".join(f"{float(v):.8f}" for v in query_embedding) + "]"
    params.update(
        {
            "active_model": active_model_id,
            "active_dim": int(active_dimensions),
            "query_vec": vec_literal,
            "min_similarity": float(min_similarity),
            "top_k": sql_limit,
        }
    )

    rows = db.execute(text(sql), params).mappings().all()
    results: list[RetrievedChunk] = []
    for row in rows:
        sim = float(row["similarity"] or 0.0)
        safe_content = neutralize_retrieved_text(row["content"] or "")
        lex = lexical_overlap_score(query_text, safe_content) if lexical_weight > 0 else 0.0
        combined = (1.0 - lexical_weight) * sim + lexical_weight * lex
        indexed_at = row["indexed_at"].isoformat() if row["indexed_at"] else None
        results.append(
            RetrievedChunk(
                chunk_id=str(row["chunk_id"]),
                document_id=str(row["document_id"]),
                source_identifier=str(row["source_identifier"]),
                title=str(row["title"]),
                scope=str(row["scope"]),
                cluster_id=str(row["cluster_id"]) if row["cluster_id"] else None,
                category=str(row["category"]),
                chunk_index=int(row["chunk_index"]),
                content=safe_content,
                similarity=sim,
                lexical_score=lex,
                combined_score=combined,
                embedding_model_id=str(row["embedding_model_id"]),
                embedding_dimensions=int(row["embedding_dimensions"]),
                metadata=dict(row["chunk_metadata"] or {}),
                indexed_at=indexed_at,
                indexing_status=str(row["indexing_status"]),
            )
        )

    results.sort(key=lambda r: r.combined_score, reverse=True)
    return results[:bounded_k]


def retrieve_in_memory(
    *,
    candidates: list[dict[str, Any]],
    query_text: str,
    query_embedding: list[float],
    active_model_id: str,
    active_dimensions: int,
    user_role: str,
    allowed_cluster_ids: list[str] | None,
    requested_cluster_id: str | None = None,
    include_global: bool = True,
    include_incident_scope: bool = True,
    top_k: int = DEFAULT_TOP_K,
    min_similarity: float = DEFAULT_MIN_SIMILARITY,
    lexical_weight: float = 0.15,
) -> list[RetrievedChunk]:
    """Reference mirror of ``retrieve_pgvector`` for offline evaluation & isolation tests."""
    scope = "global" if requested_cluster_id is None else "cluster"
    auth_cluster_id = authorize_cluster_access(
        user_role=user_role,
        allowed_cluster_ids=allowed_cluster_ids,
        requested_cluster_id=requested_cluster_id,
        scope=scope,
        allow_global_read=include_global,
        is_write=False,
    )

    scored: list[RetrievedChunk] = []
    for item in candidates:
        item_scope = item.get("scope", "cluster")
        item_cid = item.get("cluster_id")
        if item.get("indexing_status", "indexed") != "indexed":
            continue
        if item.get("embedding_model_id") != active_model_id:
            continue
        if item.get("embedding_dimensions") != active_dimensions:
            continue
        if not include_incident_scope and item_scope == "incident":
            continue
        # Enforce scope isolation strictly before scoring.
        if item_scope == "global":
            if not include_global or item_cid is not None:
                continue
        else:
            if auth_cluster_id is None or str(item_cid) != auth_cluster_id:
                continue

        sim = cosine_similarity(query_embedding, item.get("embedding", []))
        if sim < min_similarity:
            continue
        safe_content = neutralize_retrieved_text(item.get("content", ""))
        lex = lexical_overlap_score(query_text, safe_content) if lexical_weight > 0 else 0.0
        combined = (1.0 - lexical_weight) * sim + lexical_weight * lex
        scored.append(
            RetrievedChunk(
                chunk_id=str(item.get("chunk_id", "")),
                document_id=str(item.get("document_id", "")),
                source_identifier=str(item.get("source_identifier", "")),
                title=str(item.get("title", "")),
                scope=item_scope,
                cluster_id=str(item_cid) if item_cid else None,
                category=str(item.get("category", "general")),
                chunk_index=int(item.get("chunk_index", 0)),
                content=safe_content,
                similarity=sim,
                lexical_score=lex,
                combined_score=combined,
                embedding_model_id=active_model_id,
                embedding_dimensions=active_dimensions,
                metadata=dict(item.get("metadata") or {}),
                indexed_at=item.get("indexed_at"),
                indexing_status=item.get("indexing_status", "indexed"),
            )
        )

    scored.sort(key=lambda r: r.combined_score, reverse=True)
    return scored[: max(1, int(top_k))]
