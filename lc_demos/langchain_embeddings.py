"""Backward-compatible re-export for production GeminiEmbeddings."""

from app.rag.embeddings import (
    BASE_URL,
    EMBEDDING_MODEL,
    MAX_RETRIES,
    REQUEST_TIMEOUT,
    GeminiEmbeddings,
)

__all__ = [
    "BASE_URL",
    "EMBEDDING_MODEL",
    "MAX_RETRIES",
    "REQUEST_TIMEOUT",
    "GeminiEmbeddings",
]