"""Production RAG document formatter with zero LLM or network imports."""

from __future__ import annotations

from typing import Iterable, Any


def format_documents(docs: Iterable[Any]) -> str:
    """Format retrieved documents into the existing LangGraph RAG context string."""
    context_parts = []

    for i, doc in enumerate(docs, start=1):
        metadata = getattr(doc, "metadata", None) or {}
        source = metadata.get("source", "unknown")
        chunk = metadata.get("chunk_index", "unknown")
        page_content = getattr(doc, "page_content", "")

        context_parts.append(
            f"""
--- Document {i} ---
Source: {source}
Chunk: {chunk}

{page_content}
"""
        )

    return "\n".join(context_parts)
