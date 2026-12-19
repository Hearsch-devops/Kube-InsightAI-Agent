"""Backward-compatible re-export for production RAG retriever."""

from app.rag.embeddings import BASE_URL, EMBEDDING_MODEL, GeminiEmbeddings
from app.rag.retriever import (
    CHROMA_PATH,
    COLLECTION_NAME,
    get_embeddings,
    get_retriever,
    retriever,
)

# Preserve legacy module attribute without triggering network or Chroma I/O at import time.
embeddings = get_embeddings()

__all__ = [
    "BASE_URL",
    "CHROMA_PATH",
    "COLLECTION_NAME",
    "EMBEDDING_MODEL",
    "GeminiEmbeddings",
    "embeddings",
    "get_embeddings",
    "get_retriever",
    "retriever",
]

if __name__ == "__main__":
    query = "Why is my Kubernetes Pod stuck in Pending state?"
    docs = retriever.invoke(query)

    print("\n==============================================")
    print("LangChain Retriever Results")
    print("==============================================")
    print(f"\nRetrieved documents: {len(docs)}")

    for i, doc in enumerate(docs, start=1):
        print(f"\n----------- Result {i} -----------")
        print("Source:", doc.metadata.get("source"))
        print("Chunk:", doc.metadata.get("chunk_index"))
        print("\nContent:")
        print(doc.page_content[:500])
