"""Production ChromaDB retriever with Runnable compatibility and non-destructive checks."""

from __future__ import annotations

import logging
from pathlib import Path
from threading import Lock
from typing import Any

from langchain_core.runnables import Runnable, RunnableConfig

from app.rag.embeddings import GeminiEmbeddings

logger = logging.getLogger(__name__)

COLLECTION_NAME = "kubernetes_docs"
DEFAULT_TOP_K = 5
CHROMA_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "retrieval-augmented-generation"
    / "chroma_db"
)

COMPATIBILITY_VERIFIED = "verified_compatible"
COMPATIBILITY_INCOMPATIBLE = "verified_incompatible"
COMPATIBILITY_UNKNOWN = "compatibility_unknown"


class RAGUnavailableError(RuntimeError):
    """Raised when the persisted Chroma knowledge base or collection is unavailable."""


class EmbeddingCompatibilityError(RuntimeError):
    """Raised when active embedding config is incompatible or cannot be safely verified."""


_lock = Lock()
_embeddings_instance: GeminiEmbeddings | None = None
_vectorstore_instance: Any = None
_retriever_instance: Any = None


def get_embeddings() -> GeminiEmbeddings:
    """Return the shared lazy-initialized GeminiEmbeddings instance."""
    global _embeddings_instance
    if _embeddings_instance is None:
        with _lock:
            if _embeddings_instance is None:
                _embeddings_instance = GeminiEmbeddings()
    return _embeddings_instance


def _extract_collection_names(collections: list[Any]) -> set[str]:
    names: set[str] = set()
    for item in collections:
        if isinstance(item, str):
            names.add(item)
        else:
            name = getattr(item, "name", None)
            if isinstance(name, str):
                names.add(name)
    return names


def _infer_persisted_dimension(collection: Any) -> int | None:
    """Inspect existing collection metadata or stored vector without network calls."""
    metadata = getattr(collection, "metadata", None) or {}
    if metadata.get("embedding_dimension") is not None:
        try:
            return int(metadata["embedding_dimension"])
        except (TypeError, ValueError):
            return None

    peek = getattr(collection, "peek", None)
    if callable(peek):
        try:
            sample = peek(limit=1)
            vectors = (sample or {}).get("embeddings")
            if vectors and len(vectors) > 0 and vectors[0] is not None:
                return len(vectors[0])
        except Exception:
            return None

    return None


def _assess_index_compatibility(
    collection: Any,
    embeddings: GeminiEmbeddings,
    expected_model: str,
) -> tuple[str, str]:
    """Classify persisted index compatibility without rebuilding or mutating metadata."""
    metadata = getattr(collection, "metadata", None) or {}
    persisted_model = metadata.get("embedding_model")
    persisted_dim = _infer_persisted_dimension(collection)

    if persisted_model and persisted_model != expected_model:
        return (
            COMPATIBILITY_INCOMPATIBLE,
            f"Persisted Chroma index uses embedding model '{persisted_model}', "
            f"which is incompatible with active model '{expected_model}'. "
            "Refusing to rebuild or overwrite the index automatically.",
        )

    if persisted_dim is not None:
        sample = embeddings.embed_query("dimension compatibility check")
        if len(sample) != persisted_dim:
            return (
                COMPATIBILITY_INCOMPATIBLE,
                f"Persisted Chroma index expects embedding dimension {persisted_dim}, "
                f"but active model '{expected_model}' returned dimension {len(sample)}. "
                "Refusing to rebuild or overwrite the index automatically.",
            )

    if persisted_model == expected_model:
        return (COMPATIBILITY_VERIFIED, "Persisted embedding model matches active model.")

    if persisted_dim is not None:
        return (
            COMPATIBILITY_UNKNOWN,
            f"Persisted Chroma index lacks 'embedding_model' metadata (dimension={persisted_dim}). "
            "Matching dimensions alone do not guarantee semantic compatibility between "
            f"embedding models. Verify the index was built with '{expected_model}' and record "
            "its model metadata explicitly; refusing to rebuild or overwrite the index.",
        )

    return (
        COMPATIBILITY_UNKNOWN,
        "Persisted Chroma index has no embedding model or dimension metadata. "
        f"Cannot safely verify compatibility with '{expected_model}'; "
        "refusing to rebuild or overwrite the index automatically.",
    )


def _check_index_compatibility(
    collection: Any,
    embeddings: GeminiEmbeddings,
    expected_model: str,
) -> str:
    """Validate compatibility and raise EmbeddingCompatibilityError unless verified."""
    status, reason = _assess_index_compatibility(
        collection, embeddings, expected_model
    )
    if status != COMPATIBILITY_VERIFIED:
        raise EmbeddingCompatibilityError(reason)
    return status


def get_retriever(
    *,
    chroma_path: Path | None = None,
    collection_name: str = COLLECTION_NAME,
    top_k: int = DEFAULT_TOP_K,
    embeddings: GeminiEmbeddings | None = None,
) -> Any:
    """Open an existing Chroma collection without creating or rebuilding it."""
    global _vectorstore_instance, _retriever_instance

    target_path = Path(chroma_path) if chroma_path is not None else CHROMA_PATH
    use_cache = (
        chroma_path is None
        and collection_name == COLLECTION_NAME
        and top_k == DEFAULT_TOP_K
        and embeddings is None
    )

    if use_cache and _retriever_instance is not None:
        return _retriever_instance

    if not target_path.exists() or not target_path.is_dir():
        raise RAGUnavailableError(
            f"Chroma knowledge base directory not found at '{target_path}'."
        )

    if not any(target_path.iterdir()):
        raise RAGUnavailableError(
            f"Chroma knowledge base directory '{target_path}' is empty."
        )

    with _lock:
        if use_cache and _retriever_instance is not None:
            return _retriever_instance

        try:
            import chromadb
        except ImportError as exc:
            raise RAGUnavailableError(
                "chromadb is not installed; RAG retrieval is unavailable."
            ) from exc

        try:
            from langchain_chroma import Chroma
        except ImportError as exc:
            raise RAGUnavailableError(
                "langchain_chroma is not installed; RAG retrieval is unavailable."
            ) from exc

        try:
            client = chromadb.PersistentClient(path=str(target_path))
            existing_names = _extract_collection_names(client.list_collections())
            if collection_name not in existing_names:
                raise RAGUnavailableError(
                    f"Chroma collection '{collection_name}' does not exist at '{target_path}'. "
                    "Refusing to create a new empty collection automatically."
                )
            existing_collection = client.get_collection(name=collection_name)
        except RAGUnavailableError:
            raise
        except Exception as exc:
            raise RAGUnavailableError(
                f"Unable to inspect existing Chroma knowledge base at '{target_path}': "
                f"{type(exc).__name__}"
            ) from exc

        emb = embeddings or get_embeddings()
        _check_index_compatibility(existing_collection, emb, emb.model_name)

        try:
            vectorstore = Chroma(
                client=client,
                collection_name=collection_name,
                embedding_function=emb,
            )
            created_retriever = vectorstore.as_retriever(
                search_kwargs={"k": top_k}
            )
        except Exception as exc:
            raise RAGUnavailableError(
                f"Unable to open Chroma collection '{collection_name}' at '{target_path}': "
                f"{type(exc).__name__}"
            ) from exc

        if use_cache:
            _vectorstore_instance = vectorstore
            _retriever_instance = created_retriever

        return created_retriever


def reset_retriever_cache() -> None:
    """Reset cached retriever/vectorstore instances (intended for tests)."""
    global _embeddings_instance, _vectorstore_instance, _retriever_instance
    with _lock:
        _embeddings_instance = None
        _vectorstore_instance = None
        _retriever_instance = None


class _LazyRetrieverProxy(Runnable[str, Any]):
    """LangChain Runnable-compatible lazy proxy avoiding import-time Chroma I/O."""

    def invoke(
        self,
        input: str,
        config: RunnableConfig | None = None,
        **kwargs: Any,
    ) -> Any:
        active = get_retriever()
        if config is not None:
            return active.invoke(input, config=config, **kwargs)
        return active.invoke(input, **kwargs)

    async def ainvoke(
        self,
        input: str,
        config: RunnableConfig | None = None,
        **kwargs: Any,
    ) -> Any:
        active = get_retriever()
        if hasattr(active, "ainvoke"):
            if config is not None:
                return await active.ainvoke(input, config=config, **kwargs)
            return await active.ainvoke(input, **kwargs)
        if config is not None:
            return active.invoke(input, config=config, **kwargs)
        return active.invoke(input, **kwargs)


retriever = _LazyRetrieverProxy()
