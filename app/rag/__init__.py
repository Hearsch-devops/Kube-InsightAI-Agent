"""Production RAG package decoupled from lc_demos."""

from app.rag.embeddings import GeminiEmbeddings
from app.rag.formatting import format_documents
from app.rag.retriever import (
    CHROMA_PATH,
    COLLECTION_NAME,
    DEFAULT_TOP_K,
    EmbeddingCompatibilityError,
    RAGUnavailableError,
    get_embeddings,
    get_retriever,
    retriever,
)

__all__ = [
    "CHROMA_PATH",
    "COLLECTION_NAME",
    "DEFAULT_TOP_K",
    "EmbeddingCompatibilityError",
    "GeminiEmbeddings",
    "RAGUnavailableError",
    "format_documents",
    "get_embeddings",
    "get_retriever",
    "retriever",
]
