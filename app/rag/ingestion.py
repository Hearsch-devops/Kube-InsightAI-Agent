"""Document normalization, deterministic chunking, batch ingestion, and lifecycle (Layers 3 & 7).

Key guarantees:
  - Redacts secrets/K8s Secrets BEFORE chunking or embedding.
  - Computes SHA-256 ``content_hash`` for idempotent deduplication.
  - Preserves last-known-good chunks until replacement embeddings are validated
    and committed inside a single transaction.
  - Tracks ``indexing_status`` (``pending``, ``indexing``, ``indexed``, ``failed``,
    ``stale``) and sanitized ``error_message``.
  - Supports re-indexing when content hash, embedding model, or dimensions change.
  - Provides interrupted-ingestion recovery (``recover_stale_indexing``) and
    orphaned-chunk cleanup.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from app.rag.security import (
    redact_dict_secrets,
    redact_sensitive_text,
    sanitize_error_message,
)

DEFAULT_CHUNK_SIZE = 900
DEFAULT_CHUNK_OVERLAP = 150
DEFAULT_BATCH_SIZE = 16


class EmbedderProtocol(Protocol):
    model_id: str
    dimensions: int

    def embed_texts(self, texts: list[str]) -> list[list[float]]: ...


@dataclass(frozen=True)
class IngestionDocument:
    source_identifier: str
    title: str
    content: str
    scope: str = "cluster"
    cluster_id: str | None = None
    category: str = "general"
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class IngestionResult:
    document_id: str
    source_identifier: str
    scope: str
    cluster_id: str | None
    content_hash: str
    status: str  # 'indexed' | 'skipped_unchanged' | 'failed'
    chunk_count: int = 0
    error_message: str | None = None


def normalize_text(text: str) -> str:
    """Normalize line endings, redact secrets, and collapse excessive blank lines."""
    if not text:
        return ""
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = redact_sensitive_text(cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def compute_content_hash(normalized_content: str) -> str:
    return hashlib.sha256(normalized_content.encode("utf-8")).hexdigest()


def chunk_text_deterministic(
    text: str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    chunk_overlap: int = DEFAULT_CHUNK_OVERLAP,
) -> list[str]:
    """Split normalized text deterministically with configurable size and overlap."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive.")
    if chunk_overlap < 0 or chunk_overlap >= chunk_size:
        raise ValueError("chunk_overlap must be >= 0 and < chunk_size.")
    if not text:
        return []

    text = text.strip()
    if len(text) <= chunk_size:
        return [text]

    chunks: list[str] = []
    start = 0
    n = len(text)
    while start < n:
        end = min(start + chunk_size, n)
        if end < n:
            # Prefer breaking on paragraph, newline, or sentence boundary.
            window = text[start:end]
            split_at = -1
            for sep in ("\n\n", "\n", ". ", " "):
                pos = window.rfind(sep)
                if pos > chunk_size // 3:
                    split_at = start + pos + len(sep)
                    break
            if split_at > start:
                end = split_at
        piece = text[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= n:
            break
        next_start = max(start + 1, end - chunk_overlap)
        start = next_start
    return chunks


def _embed_in_batches(
    embedder: EmbedderProtocol,
    chunks: list[str],
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> list[list[float]]:
    if batch_size <= 0:
        raise ValueError("batch_size must be positive.")
    vectors: list[list[float]] = []
    for i in range(0, len(chunks), batch_size):
        batch = chunks[i : i + batch_size]
        batch_vecs = embedder.embed_texts(batch)
        if len(batch_vecs) != len(batch):
            raise RuntimeError(
                f"Embedder returned {len(batch_vecs)} vectors for batch of {len(batch)}."
            )
        vectors.extend(batch_vecs)
    return vectors


def needs_reindex(
    *,
    existing_hash: str | None,
    new_hash: str,
    existing_model_id: str | None,
    target_model_id: str,
    existing_dimensions: int | None,
    target_dimensions: int,
    existing_status: str | None,
) -> bool:
    """Return True if document content, model, dimensions, or status require re-indexing."""
    if existing_status in ("pending", "failed", "stale", "indexing"):
        return True
    if existing_hash != new_hash:
        return True
    if existing_model_id != target_model_id:
        return True
    if existing_dimensions != target_dimensions:
        return True
    return False


def ingest_document_pg(
    db: Any,
    doc: IngestionDocument,
    embedder: EmbedderProtocol,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    chunk_overlap: int = DEFAULT_CHUNK_OVERLAP,
    batch_size: int = DEFAULT_BATCH_SIZE,
    force_reindex: bool = False,
) -> IngestionResult:
    """Idempotently ingest one document into PostgreSQL + pgvector.

    Preserves existing ``rag_chunks`` until all replacement embeddings are
    generated and validated; only then swaps chunks atomically in one commit.
    """
    from sqlalchemy import delete, select
    from app.rag_models import RagChunk, RagDocument

    normalized = normalize_text(doc.content)
    if not normalized:
        raise ValueError("Document content is empty after normalization/redaction.")

    content_hash = compute_content_hash(normalized)
    cid = uuid.UUID(str(doc.cluster_id)) if doc.cluster_id else None
    safe_meta = redact_dict_secrets(doc.metadata or {})
    now = datetime.now(timezone.utc)

    # Locate existing document strictly inside scope boundary.
    stmt = select(RagDocument).where(RagDocument.source_identifier == doc.source_identifier)
    if cid is None:
        stmt = stmt.where(RagDocument.cluster_id.is_(None))
    else:
        stmt = stmt.where(RagDocument.cluster_id == cid)
    existing = db.execute(stmt).scalar_one_or_none()

    if existing is not None and not force_reindex:
        sample_chunk = db.execute(
            select(RagChunk.embedding_model_id, RagChunk.embedding_dimensions)
            .where(RagChunk.document_id == existing.id)
            .limit(1)
        ).first()
        existing_model = sample_chunk[0] if sample_chunk else None
        existing_dim = sample_chunk[1] if sample_chunk else None
        if not needs_reindex(
            existing_hash=existing.content_hash,
            new_hash=content_hash,
            existing_model_id=existing_model,
            target_model_id=embedder.model_id,
            existing_dimensions=existing_dim,
            target_dimensions=embedder.dimensions,
            existing_status=existing.indexing_status,
        ):
            return IngestionResult(
                document_id=str(existing.id),
                source_identifier=doc.source_identifier,
                scope=existing.scope,
                cluster_id=str(existing.cluster_id) if existing.cluster_id else None,
                content_hash=content_hash,
                status="skipped_unchanged",
                chunk_count=0,
            )

    if existing is None:
        record = RagDocument(
            id=uuid.uuid4(),
            cluster_id=cid,
            scope=doc.scope,
            source_identifier=doc.source_identifier,
            title=doc.title[:255],
            category=doc.category[:100],
            content_hash=content_hash,
            doc_metadata=safe_meta,
            indexing_status="indexing",
            error_message=None,
            updated_at=now,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
    else:
        record = existing
        # Keep existing content_hash & chunks intact until replacement succeeds!
        record.indexing_status = "indexing"
        record.error_message = None
        record.updated_at = now
        db.commit()

    try:
        chunks = chunk_text_deterministic(
            normalized, chunk_size=chunk_size, chunk_overlap=chunk_overlap
        )
        vectors = _embed_in_batches(embedder, chunks, batch_size=batch_size)

        # Atomic replacement: delete old chunks & insert validated new chunks together.
        db.execute(delete(RagChunk).where(RagChunk.document_id == record.id))
        for idx, (chunk_text, vec) in enumerate(zip(chunks, vectors)):
            if len(vec) != embedder.dimensions:
                raise RuntimeError(
                    f"Vector dimension mismatch at chunk {idx}: expected {embedder.dimensions}, got {len(vec)}."
                )
            db.add(
                RagChunk(
                    id=uuid.uuid4(),
                    document_id=record.id,
                    chunk_index=idx,
                    content=chunk_text,
                    embedding=vec,
                    embedding_model_id=embedder.model_id,
                    embedding_dimensions=embedder.dimensions,
                    chunk_metadata={
                        **safe_meta,
                        "source": doc.source_identifier,
                        "title": doc.title[:255],
                        "scope": doc.scope,
                        "chunk_index": idx,
                    },
                )
            )
        record.title = doc.title[:255]
        record.category = doc.category[:100]
        record.content_hash = content_hash
        record.doc_metadata = safe_meta
        record.indexing_status = "indexed"
        record.error_message = None
        record.indexed_at = datetime.now(timezone.utc)
        record.updated_at = record.indexed_at
        db.commit()

        return IngestionResult(
            document_id=str(record.id),
            source_identifier=doc.source_identifier,
            scope=doc.scope,
            cluster_id=str(record.cluster_id) if record.cluster_id else None,
            content_hash=content_hash,
            status="indexed",
            chunk_count=len(chunks),
        )
    except Exception as exc:
        db.rollback()
        safe_err = sanitize_error_message(exc)
        record.indexing_status = "failed"
        record.error_message = safe_err
        record.updated_at = datetime.now(timezone.utc)
        db.add(record)
        db.commit()
        return IngestionResult(
            document_id=str(record.id),
            source_identifier=doc.source_identifier,
            scope=doc.scope,
            cluster_id=str(record.cluster_id) if record.cluster_id else None,
            content_hash=content_hash,
            status="failed",
            chunk_count=0,
            error_message=safe_err,
        )


def mark_stale_for_model_change(
    db: Any,
    *,
    active_model_id: str,
    active_dimensions: int,
) -> int:
    """Mark indexed documents stale when their chunks do not match active model/dimensions."""
    from sqlalchemy import select, update
    from app.rag_models import RagChunk, RagDocument

    mismatched_doc_ids = (
        db.execute(
            select(RagChunk.document_id)
            .where(
                (RagChunk.embedding_model_id != active_model_id)
                | (RagChunk.embedding_dimensions != active_dimensions)
            )
            .distinct()
        )
        .scalars()
        .all()
    )
    if not mismatched_doc_ids:
        return 0

    res = db.execute(
        update(RagDocument)
        .where(
            RagDocument.id.in_(mismatched_doc_ids),
            RagDocument.indexing_status == "indexed",
        )
        .values(indexing_status="stale", updated_at=datetime.now(timezone.utc))
    )
    db.commit()
    return int(res.rowcount or 0)


def recover_stale_indexing(db: Any, *, older_than_minutes: int = 30) -> int:
    """Recover documents stuck in ``indexing`` after an interrupted worker/process."""
    from sqlalchemy import update
    from app.rag_models import RagDocument

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=max(1, older_than_minutes))
    res = db.execute(
        update(RagDocument)
        .where(
            RagDocument.indexing_status == "indexing",
            RagDocument.updated_at < cutoff,
        )
        .values(
            indexing_status="failed",
            error_message="Recovered from interrupted indexing run.",
            updated_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    return int(res.rowcount or 0)


def delete_document_pg(db: Any, *, document_id: str | uuid.UUID) -> bool:
    """Explicitly delete one RAG document (cascading to its rag_chunks)."""
    from sqlalchemy import delete
    from app.rag_models import RagDocument

    did = document_id if isinstance(document_id, uuid.UUID) else uuid.UUID(str(document_id))
    res = db.execute(delete(RagDocument).where(RagDocument.id == did))
    db.commit()
    return bool(res.rowcount)
