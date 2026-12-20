"""Batch 2 regression tests: RAG decoupling, Runnable parity, Chroma safety, and config hygiene."""

from __future__ import annotations

import ast
import concurrent.futures
import importlib
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_production_rag_module_imports_without_token(monkeypatch):
    monkeypatch.delenv("LLMFOUNDRY_TOKEN", raising=False)
    monkeypatch.delenv("EMBEDDING_API_TOKEN", raising=False)

    import app.rag as rag

    assert rag.COLLECTION_NAME == "kubernetes_docs"
    assert rag.DEFAULT_TOP_K == 5
    assert callable(rag.format_documents)
    assert callable(rag.get_retriever)
    assert hasattr(rag.retriever, "invoke")
    assert hasattr(rag.retriever, "ainvoke")


def test_retriever_is_langchain_runnable_and_supports_pipe():
    from langchain_core.runnables import Runnable, RunnableLambda
    from app.rag import format_documents, retriever

    assert isinstance(retriever, Runnable)
    chain = retriever | RunnableLambda(format_documents)
    assert isinstance(chain, Runnable)


def test_rag_chain_import_and_mocked_invoke(monkeypatch):
    monkeypatch.delenv("LLMFOUNDRY_TOKEN", raising=False)
    from lc_demos.langchain_rag_chain import rag_chain

    mock_docs = [
        SimpleNamespace(
            metadata={"source": "sop.md", "chunk_index": 0},
            page_content="Restart pod after checking logs.",
        )
    ]
    mock_active = MagicMock()
    mock_active.invoke.return_value = mock_docs

    retriever_module = importlib.import_module("app.rag.retriever")
    with patch.object(retriever_module, "get_retriever", return_value=mock_active), patch.object(
        rag_chain.steps[2], "func", return_value="Check pod logs first."
    ):
        result = rag_chain.invoke("Why is my pod crashing?")

    assert result == "Check pod logs first."
    mock_active.invoke.assert_called_once()


def test_rag_modules_do_not_instantiate_openai_at_import_time():
    for rel_path in (
        "app/rag/__init__.py",
        "app/rag/formatting.py",
        "app/rag/embeddings.py",
        "app/rag/retriever.py",
        "lc_demos/langchain_embeddings.py",
        "lc_demos/langchain_retriever_demo.py",
        "lc_demos/langchain_rag_chain.py",
    ):
        tree = ast.parse((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Assign):
                src = ast.unparse(node)
                assert "OpenAI(" not in src, f"Import-time OpenAI() found in {rel_path}"


def test_lc_demos_reexports_preserve_compatibility(monkeypatch):
    monkeypatch.delenv("LLMFOUNDRY_TOKEN", raising=False)
    import app.rag as prod_rag
    from lc_demos import langchain_embeddings, langchain_retriever_demo

    assert langchain_embeddings.GeminiEmbeddings is prod_rag.GeminiEmbeddings
    assert langchain_retriever_demo.retriever is prod_rag.retriever
    assert langchain_retriever_demo.CHROMA_PATH == prod_rag.CHROMA_PATH
    assert langchain_retriever_demo.COLLECTION_NAME == prod_rag.COLLECTION_NAME


def test_langgraph_imports_production_rag_not_lc_demos():
    source = (REPO_ROOT / "app/langgraph/graph.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imports = [
        node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
    ]
    assert "app.rag" in imports
    assert not any(m.startswith("lc_demos") for m in imports)


def test_format_documents_preserves_exact_output_contract():
    from app.rag.formatting import format_documents

    docs = [
        SimpleNamespace(
            metadata={"source": "sop-pending.md", "chunk_index": 2},
            page_content="Check pod events and node resources.",
        ),
        SimpleNamespace(
            metadata={},
            page_content="Check image pull secrets.",
        ),
    ]
    out = format_documents(docs)
    assert out == (
        "\n--- Document 1 ---\n"
        "Source: sop-pending.md\n"
        "Chunk: 2\n\n"
        "Check pod events and node resources.\n\n\n"
        "--- Document 2 ---\n"
        "Source: unknown\n"
        "Chunk: unknown\n\n"
        "Check image pull secrets.\n"
    )


def test_embedding_config_rejects_incompatible_chat_provider(monkeypatch):
    monkeypatch.delenv("EMBEDDING_BASE_URL", raising=False)
    monkeypatch.delenv("EMBEDDING_API_TOKEN", raising=False)
    monkeypatch.delenv("LLMFOUNDRY_TOKEN", raising=False)
    from app.llm.config_service import LLMConfigError, get_active_embedding_config

    incompatible_chat = {
        "provider": "anthropic",
        "model": "claude-3-5-sonnet",
        "base_url": "https://api.anthropic.com",
        "api_token": "secret",
        "auth_header": "x-api-key",
    }
    with patch(
        "app.llm.config_service.get_active_llm_config", return_value=incompatible_chat
    ):
        with pytest.raises(LLMConfigError):
            get_active_embedding_config()


def test_embedding_config_never_reuses_chat_model(monkeypatch):
    monkeypatch.delenv("EMBEDDING_MODEL", raising=False)
    monkeypatch.delenv("EMBEDDING_BASE_URL", raising=False)
    from app.llm.config_service import get_active_embedding_config

    chat_cfg = {
        "provider": "gemini",
        "model": "models/gemini-2.5-flash",
        "base_url": "https://llmfoundry.straive.com/gemini/v1beta/openai",
        "api_token": "central-token",
        "auth_header": "Authorization: Bearer",
    }
    with patch("app.llm.config_service.get_active_llm_config", return_value=chat_cfg):
        emb_cfg = get_active_embedding_config()

    assert emb_cfg["model"] == "models/gemini-embedding-001"
    assert emb_cfg["model"] != chat_cfg["model"]
    assert emb_cfg["api_token"] == "central-token"


def test_embedding_config_explicit_endpoint_overrides_chat(monkeypatch):
    monkeypatch.setenv("EMBEDDING_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("EMBEDDING_PROVIDER", "openai")
    monkeypatch.setenv("EMBEDDING_MODEL", "text-embedding-3-small")
    monkeypatch.setenv("EMBEDDING_API_TOKEN", "emb-token")
    from app.llm.config_service import get_active_embedding_config

    with patch("app.llm.config_service.get_active_llm_config", return_value=None):
        emb_cfg = get_active_embedding_config()

    assert emb_cfg["base_url"] == "https://api.openai.com/v1"
    assert emb_cfg["provider"] == "openai"
    assert emb_cfg["model"] == "text-embedding-3-small"
    assert emb_cfg["api_token"] == "emb-token"


def test_missing_token_raises_clear_error(monkeypatch):
    monkeypatch.delenv("LLMFOUNDRY_TOKEN", raising=False)
    monkeypatch.delenv("EMBEDDING_API_TOKEN", raising=False)
    from app.rag.embeddings import GeminiEmbeddings

    with patch("app.llm.config_service.get_active_llm_config", return_value=None):
        emb = GeminiEmbeddings()
        with pytest.raises(ValueError, match="API token is not configured"):
            emb.embed_query("test")


def test_gemini_embeddings_uses_centralized_config_service(monkeypatch):
    monkeypatch.delenv("LLMFOUNDRY_TOKEN", raising=False)
    from app.rag.embeddings import GeminiEmbeddings

    fake_cfg = {
        "provider": "gemini",
        "model": "models/gemini-embedding-001",
        "base_url": "https://llmfoundry.straive.com/gemini/v1beta/openai",
        "api_token": "central-test-token",
        "auth_header": "Authorization: Bearer",
    }

    fake_response = MagicMock()
    fake_response.raise_for_status.return_value = None
    fake_response.json.return_value = {"data": [{"embedding": [0.1, 0.2, 0.3]}]}

    fake_client = MagicMock()
    fake_client.__enter__.return_value = fake_client
    fake_client.__exit__.return_value = False
    fake_client.post.return_value = fake_response

    with patch(
        "app.rag.embeddings.get_active_embedding_config", return_value=fake_cfg
    ), patch("app.rag.embeddings.httpx.Client", return_value=fake_client):
        emb = GeminiEmbeddings()
        vec = emb.embed_query("pod pending")

    assert vec == [0.1, 0.2, 0.3]
    assert fake_client.post.call_args.args[0] == (
        "https://llmfoundry.straive.com/gemini/v1beta/openai/embeddings"
    )
    assert fake_client.post.call_args.kwargs["headers"]["Authorization"] == (
        "Bearer central-test-token"
    )


def test_missing_and_empty_chroma_db_raise_rag_unavailable(tmp_path):
    from app.rag.retriever import RAGUnavailableError, get_retriever

    missing = tmp_path / "does_not_exist"
    with pytest.raises(RAGUnavailableError):
        get_retriever(chroma_path=missing)
    assert not missing.exists()

    empty = tmp_path / "empty_chroma"
    empty.mkdir()
    with pytest.raises(RAGUnavailableError):
        get_retriever(chroma_path=empty)


def test_existing_chroma_dir_without_expected_collection_does_not_create(tmp_path):
    from app.rag.retriever import RAGUnavailableError, get_retriever

    db_dir = tmp_path / "chroma"
    db_dir.mkdir()
    (db_dir / "chroma.sqlite3").write_bytes(b"sqlite")

    fake_client = MagicMock()
    fake_client.list_collections.return_value = [SimpleNamespace(name="other_docs")]

    fake_chromadb = SimpleNamespace(PersistentClient=MagicMock(return_value=fake_client))
    fake_chroma_cls = MagicMock()
    fake_langchain_chroma = SimpleNamespace(Chroma=fake_chroma_cls)

    with patch.dict(
        sys.modules,
        {"chromadb": fake_chromadb, "langchain_chroma": fake_langchain_chroma},
    ):
        with pytest.raises(RAGUnavailableError, match="does not exist"):
            get_retriever(chroma_path=db_dir, collection_name="kubernetes_docs")

    fake_client.create_collection.assert_not_called()
    fake_client.get_or_create_collection.assert_not_called()
    fake_chroma_cls.assert_not_called()


def test_existing_chroma_collection_opens_when_verified(tmp_path):
    from app.rag.retriever import get_retriever

    db_dir = tmp_path / "chroma"
    db_dir.mkdir()
    (db_dir / "chroma.sqlite3").write_bytes(b"sqlite")

    existing_collection = SimpleNamespace(
        name="kubernetes_docs",
        metadata={"embedding_model": "models/gemini-embedding-001", "embedding_dimension": 3},
    )
    fake_client = MagicMock()
    fake_client.list_collections.return_value = [existing_collection]
    fake_client.get_collection.return_value = existing_collection

    fake_vectorstore = MagicMock()
    fake_retriever = MagicMock()
    fake_vectorstore.as_retriever.return_value = fake_retriever
    fake_chroma_cls = MagicMock(return_value=fake_vectorstore)

    fake_emb = MagicMock()
    fake_emb.model_name = "models/gemini-embedding-001"
    fake_emb.embed_query.return_value = [0.1, 0.2, 0.3]

    with patch.dict(
        sys.modules,
        {
            "chromadb": SimpleNamespace(PersistentClient=MagicMock(return_value=fake_client)),
            "langchain_chroma": SimpleNamespace(Chroma=fake_chroma_cls),
        },
    ):
        r = get_retriever(chroma_path=db_dir, embeddings=fake_emb)

    assert r is fake_retriever
    fake_client.create_collection.assert_not_called()


def test_index_compatibility_states():
    from app.rag.retriever import (
        COMPATIBILITY_INCOMPATIBLE,
        COMPATIBILITY_UNKNOWN,
        COMPATIBILITY_VERIFIED,
        EmbeddingCompatibilityError,
        _assess_index_compatibility,
        _check_index_compatibility,
    )

    emb = MagicMock()
    emb.embed_query.return_value = [0.0] * 3

    # Verified compatible
    ok_col = SimpleNamespace(
        metadata={"embedding_model": "models/gemini-embedding-001", "embedding_dimension": 3}
    )
    status, _ = _assess_index_compatibility(ok_col, emb, "models/gemini-embedding-001")
    assert status == COMPATIBILITY_VERIFIED

    # Mismatched model
    bad_model = SimpleNamespace(metadata={"embedding_model": "models/other"})
    status, _ = _assess_index_compatibility(bad_model, emb, "models/gemini-embedding-001")
    assert status == COMPATIBILITY_INCOMPATIBLE

    # Mismatched dimension
    bad_dim = SimpleNamespace(
        metadata={"embedding_model": "models/gemini-embedding-001", "embedding_dimension": 768}
    )
    status, _ = _assess_index_compatibility(bad_dim, emb, "models/gemini-embedding-001")
    assert status == COMPATIBILITY_INCOMPATIBLE

    # Legacy collection: reliable dimension via peek(), no model metadata -> UNKNOWN
    legacy_peek = MagicMock()
    legacy_peek.metadata = {}
    legacy_peek.peek.return_value = {"embeddings": [[0.1, 0.2, 0.3]]}
    status, reason = _assess_index_compatibility(
        legacy_peek, emb, "models/gemini-embedding-001"
    )
    assert status == COMPATIBILITY_UNKNOWN
    assert "Matching dimensions alone" in reason
    with pytest.raises(EmbeddingCompatibilityError):
        _check_index_compatibility(legacy_peek, emb, "models/gemini-embedding-001")

    # Legacy collection: no model or dimension metadata -> UNKNOWN
    legacy_empty = MagicMock()
    legacy_empty.metadata = {}
    legacy_empty.peek.return_value = {"embeddings": []}
    status, _ = _assess_index_compatibility(
        legacy_empty, emb, "models/gemini-embedding-001"
    )
    assert status == COMPATIBILITY_UNKNOWN


@pytest.mark.asyncio
async def test_lazy_retriever_invoke_and_ainvoke():
    from app.rag import retriever as proxy

    mock_active = MagicMock()
    mock_active.invoke.return_value = ["sync-doc"]
    mock_active.ainvoke = AsyncMock(return_value=["async-doc"])

    retriever_module = importlib.import_module("app.rag.retriever")
    with patch.object(retriever_module, "get_retriever", return_value=mock_active):
        assert proxy.invoke("q") == ["sync-doc"]
        assert await proxy.ainvoke("q") == ["async-doc"]


def test_concurrent_get_embeddings_returns_single_shared_instance():
    from app.rag.retriever import get_embeddings, reset_retriever_cache

    reset_retriever_cache()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        instances = list(pool.map(lambda _: get_embeddings(), range(12)))
    assert len({id(i) for i in instances}) == 1


def test_explicit_private_proxy_embedding_endpoint_allowed(monkeypatch):
    monkeypatch.setenv("EMBEDDING_BASE_URL", "https://llm-proxy.internal.corp/v1/")
    monkeypatch.setenv("EMBEDDING_PROVIDER", "openai")
    monkeypatch.setenv("EMBEDDING_API_TOKEN", "proxy-token")
    monkeypatch.delenv("EMBEDDING_MODEL", raising=False)
    from app.llm.config_service import get_active_embedding_config

    with patch("app.llm.config_service.get_active_llm_config", return_value=None):
        cfg = get_active_embedding_config()

    assert cfg["base_url"] == "https://llm-proxy.internal.corp/v1"
    assert cfg["provider"] == "openai"
    assert cfg["model"] == "models/gemini-embedding-001"
    assert cfg["api_token"] == "proxy-token"


def test_explicit_gemini_embedding_endpoint_allowed(monkeypatch):
    monkeypatch.setenv(
        "EMBEDDING_BASE_URL",
        "https://generativelanguage.googleapis.com/v1beta/openai/",
    )
    monkeypatch.setenv("EMBEDDING_PROVIDER", "gemini")
    monkeypatch.setenv("LLMFOUNDRY_TOKEN", "env-gemini-token")
    monkeypatch.delenv("EMBEDDING_API_TOKEN", raising=False)
    from app.llm.config_service import get_active_embedding_config

    with patch("app.llm.config_service.get_active_llm_config", return_value=None):
        cfg = get_active_embedding_config()

    assert cfg["base_url"] == "https://generativelanguage.googleapis.com/v1beta/openai"
    assert cfg["api_token"] == "env-gemini-token"


@pytest.mark.parametrize(
    "bad_url",
    [
        "not-a-url",
        "https://",
        "https://example.com /v1",
        "ftp://llm.internal.corp/v1",
        "file:///tmp/embeddings",
        "https://api.anthropic.com/v1",
        "https://sub.anthropic.com/openai",
    ],
)
def test_invalid_explicit_embedding_endpoint_rejected_without_chat_fallback(
    monkeypatch, bad_url
):
    monkeypatch.setenv("EMBEDDING_BASE_URL", bad_url)
    monkeypatch.setenv("EMBEDDING_PROVIDER", "openai")
    from app.llm.config_service import LLMConfigError, get_active_embedding_config

    valid_chat_cfg = {
        "provider": "gemini",
        "model": "models/gemini-2.5-flash",
        "base_url": "https://llmfoundry.straive.com/gemini/v1beta/openai",
        "api_token": "central-token",
        "auth_header": "Authorization: Bearer",
    }
    with patch(
        "app.llm.config_service.get_active_llm_config", return_value=valid_chat_cfg
    ):
        with pytest.raises(LLMConfigError):
            get_active_embedding_config()


def test_explicit_embedding_endpoint_precedence_and_env_token_compat(monkeypatch):
    monkeypatch.setenv("EMBEDDING_BASE_URL", "https://custom-emb.internal.corp/embed")
    monkeypatch.setenv("EMBEDDING_PROVIDER", "openai")
    monkeypatch.setenv("EMBEDDING_MODEL", "custom-embed-model")
    monkeypatch.delenv("EMBEDDING_API_TOKEN", raising=False)
    monkeypatch.delenv("LLMFOUNDRY_TOKEN", raising=False)
    from app.llm.config_service import get_active_embedding_config

    chat_cfg = {
        "provider": "gemini",
        "model": "models/gemini-2.5-flash",
        "base_url": "https://llmfoundry.straive.com/gemini/v1beta/openai",
        "api_token": "central-encrypted-token",
        "auth_header": "Authorization: Bearer",
    }
    with patch("app.llm.config_service.get_active_llm_config", return_value=chat_cfg):
        cfg = get_active_embedding_config()

    assert cfg["base_url"] == "https://custom-emb.internal.corp/embed"
    assert cfg["provider"] == "openai"
    assert cfg["model"] == "custom-embed-model"
    assert cfg["api_token"] == "central-encrypted-token"
