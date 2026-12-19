"""Backward-compatible RAG chain demo re-exporting production formatting/retriever.

No OpenAI client is instantiated at import time; the client is created lazily
only if call_llm() or rag_chain.invoke() is explicitly executed.
"""

from __future__ import annotations

from langchain_core.output_parsers import StrOutputParser
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.runnables import (
    RunnableLambda,
    RunnableParallel,
    RunnablePassthrough,
)

from app.llm.config_service import get_active_llm_config
from app.rag.formatting import format_documents
from app.rag.retriever import retriever

# --------------------------------------------------
# 1. Prompt template (demo chain)
# --------------------------------------------------

prompt = ChatPromptTemplate.from_template(
    """
You are a Kubernetes troubleshooting assistant.

Answer the user's question using only the provided context.

If the answer is not present in the context, say:
"I don't have enough information in the provided context."

Explain the answer clearly and include kubectl commands when useful.

Context:
{context}

User Question:
{question}
"""
)


# --------------------------------------------------
# 2. Lazy LLM client creation (no import-time side effects)
# --------------------------------------------------

def _get_demo_openai_client():
    import os
    from openai import OpenAI

    cfg = None
    try:
        cfg = get_active_llm_config()
    except Exception:
        cfg = None

    token = (
        (cfg.get("api_token") if cfg else None)
        or os.getenv("LLMFOUNDRY_TOKEN")
    )
    if not token:
        raise ValueError("LLM API token is not configured.")

    base_url = (
        (cfg.get("base_url") if cfg else None)
        or "https://llmfoundry.straive.com/gemini/v1beta/openai"
    )
    return OpenAI(api_key=token, base_url=base_url)


def call_llm(prompt_value):
    client = _get_demo_openai_client()
    messages = [
        {
            "role": message.type,
            "content": message.content,
        }
        for message in prompt_value.to_messages()
    ]

    for message in messages:
        if message["role"] == "human":
            message["role"] = "user"
        elif message["role"] == "ai":
            message["role"] = "assistant"

    response = client.chat.completions.create(
        model="models/gemini-2.5-flash",
        messages=messages,
        temperature=0,
    )

    return response.choices[0].message.content


# --------------------------------------------------
# 3. Build the demo RAG chain lazily around shared retriever
# --------------------------------------------------

rag_chain = (
    RunnableParallel(
        context=retriever | RunnableLambda(format_documents),
        question=RunnablePassthrough(),
    )
    | prompt
    | RunnableLambda(call_llm)
    | StrOutputParser()
)

__all__ = ["call_llm", "format_documents", "prompt", "rag_chain", "retriever"]
