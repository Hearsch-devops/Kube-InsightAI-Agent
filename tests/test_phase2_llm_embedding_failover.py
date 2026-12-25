"""Unit tests for Phase 2 Option A LLM & Embedding failover and circuit breaker."""

import ast
import asyncio
import json
import os
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from app.llm.resilience import (
    ProviderCircuitBreaker,
    classify_error_reason,
    get_circuit_breaker,
    is_retryable_provider_error,
    reset_circuit_breakers,
)
from app.rag.pg_embedding_service import (
    EmbeddingProviderClient,
    EmbeddingServiceError,
    FailoverEmbeddingClient,
    load_compatible_embedding_fallbacks,
)

LLM_PY_PATH = Path(__file__).resolve().parent.parent / "app" / "llm" / "llm.py"


class _FakeHTTPError(Exception):
    def __init__(self, status_code: int, message: str = "upstream error"):
        super().__init__(message)
        self.status_code = status_code


def _load_failover_chat_model_cls():
    source = LLM_PY_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(LLM_PY_PATH))
    cls_node = next(
        n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "FailoverChatModel"
    )
    ns = {
        "get_circuit_breaker": get_circuit_breaker,
        "is_retryable_provider_error": is_retryable_provider_error,
        "classify_error_reason": classify_error_reason,
        "_record_breaker_trip_metric": lambda *a, **kw: None,
        "_record_failover_metric": lambda *a, **kw: None,
        "logger": types.SimpleNamespace(warning=lambda *a, **kw: None),
        "Any": object,
    }
    exec(compile(ast.Module(body=[cls_node], type_ignores=[]), str(LLM_PY_PATH), "exec"), ns)
    return ns["FailoverChatModel"]


class _FakeChatModel:
    def __init__(self, model_name: str, behavior):
        self.model = model_name
        self.model_name = model_name
        self._behavior = behavior
        self.calls = 0

    def invoke(self, prompt, config=None, **kwargs):
        self.calls += 1
        return self._behavior(prompt)

    async def ainvoke(self, prompt, config=None, **kwargs):
        self.calls += 1
        return self._behavior(prompt)

    def bind_tools(self, tools, **kwargs):
        return self


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict | None = None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class TestCircuitBreakerAndClassification(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()

    def test_circuit_breaker_closed_open_half_open_closed(self):
        now = [100.0]
        cb = ProviderCircuitBreaker(
            name="llm:primary",
            failure_threshold=2,
            reset_seconds=30.0,
            clock=lambda: now[0],
        )
        self.assertEqual(cb.state, "closed")
        self.assertTrue(cb.allow_request())

        self.assertFalse(cb.record_failure())
        self.assertEqual(cb.state, "closed")

        self.assertTrue(cb.record_failure())
        self.assertEqual(cb.state, "open")
        self.assertFalse(cb.allow_request())

        now[0] = 131.0
        self.assertEqual(cb.state, "half_open")
        self.assertTrue(cb.allow_request())

        cb.record_success()
        self.assertEqual(cb.state, "closed")

    def test_half_open_failure_reopens_circuit(self):
        now = [10.0]
        cb = ProviderCircuitBreaker(
            name="embedding:primary",
            failure_threshold=1,
            reset_seconds=5.0,
            clock=lambda: now[0],
        )
        self.assertTrue(cb.record_failure())
        now[0] = 16.0
        self.assertEqual(cb.state, "half_open")
        self.assertTrue(cb.record_failure())
        self.assertEqual(cb.state, "open")

    def test_is_retryable_provider_error(self):
        for code in (429, 500, 502, 503, 504):
            self.assertTrue(is_retryable_provider_error(_FakeHTTPError(code)))
        for code in (400, 401, 403, 404):
            self.assertFalse(is_retryable_provider_error(_FakeHTTPError(code)))
        self.assertTrue(is_retryable_provider_error(TimeoutError("timed out")))
        self.assertTrue(is_retryable_provider_error(ConnectionError("refused")))
        self.assertTrue(
            is_retryable_provider_error(EmbeddingServiceError("HTTP 503 from embedding provider"))
        )
        self.assertFalse(
            is_retryable_provider_error(
                EmbeddingServiceError("Embedding provider rejected request (HTTP 400).")
            )
        )


class TestFailoverChatModel(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()
        self.FailoverChatModel = _load_failover_chat_model_cls()

    def test_failover_on_429_and_circuit_skip(self):
        def fail_429(_prompt):
            raise _FakeHTTPError(429, "rate limited")

        primary = _FakeChatModel("m1", fail_429)
        fallback = _FakeChatModel("m2", lambda p: types.SimpleNamespace(content=f"fb:{p}"))
        wrapper = self.FailoverChatModel([("p1:m1", primary), ("p2:m2", fallback)])

        with patch.dict(os.environ, {"AI_CB_FAILURE_THRESHOLD": "1", "AI_CB_RESET_SECONDS": "60"}):
            out1 = wrapper.invoke("hello")
            self.assertEqual(out1.content, "fb:hello")
            self.assertEqual(primary.calls, 1)
            self.assertEqual(fallback.calls, 1)

            # Second call should skip primary because its circuit is open.
            out2 = asyncio.run(wrapper.ainvoke("world"))
            self.assertEqual(out2.content, "fb:world")
            self.assertEqual(primary.calls, 1)
            self.assertEqual(fallback.calls, 2)

    def test_non_retryable_400_does_not_fail_over(self):
        def fail_400(_prompt):
            raise _FakeHTTPError(400, "bad request")

        primary = _FakeChatModel("m1", fail_400)
        fallback = _FakeChatModel("m2", lambda p: types.SimpleNamespace(content="should-not-run"))
        wrapper = self.FailoverChatModel([("p1:m1", primary), ("p2:m2", fallback)])

        with self.assertRaises(_FakeHTTPError):
            wrapper.invoke("hello")
        self.assertEqual(fallback.calls, 0)


class TestFailoverEmbeddingClient(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()

    def _ok_post(self, vec):
        return lambda url, headers, json, timeout: _FakeResponse(
            200,
            {"model": "models/gemini-embedding-001", "data": [{"index": 0, "embedding": vec}]},
        )

    def _err_post(self, code):
        return lambda url, headers, json, timeout: _FakeResponse(code)

    def test_compatible_fallback_loader_refuses_mismatched_model_or_dims(self):
        raw = json.dumps(
            [
                {
                    "provider_type": "gemini",
                    "model_id": "text-embedding-3-small",
                    "dimensions": 768,
                    "api_endpoint": "https://bad-model.example/v1",
                    "api_token": "tok-1",
                },
                {
                    "provider_type": "gemini",
                    "model_id": "models/gemini-embedding-001",
                    "dimensions": 1536,
                    "api_endpoint": "https://bad-dims.example/v1",
                    "api_token": "tok-2",
                },
                {
                    "provider_type": "openai_compatible",
                    "model_id": "gemini-embedding-001",
                    "dimensions": 768,
                    "api_endpoint": "https://ok-fallback.example/v1",
                    "api_token": "tok-3",
                },
            ]
        )
        clients = load_compatible_embedding_fallbacks(
            primary_model_id="models/gemini-embedding-001",
            primary_dimensions=768,
            primary_endpoint="https://primary.example/v1",
            raw_json=raw,
        )
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0].api_endpoint, "https://ok-fallback.example/v1")

    def test_embedding_failover_on_503(self):
        vec = [0.1, 0.2, 0.3, 0.4]
        primary = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=4,
            api_endpoint="https://primary.example/v1",
            api_token="tok-p",
            max_retries=0,
            http_post=self._err_post(503),
        )
        fallback = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=4,
            api_endpoint="https://fallback.example/v1",
            api_token="tok-f",
            max_retries=0,
            http_post=self._ok_post(vec),
        )
        client = FailoverEmbeddingClient([("primary", primary), ("fallback", fallback)])
        out = client.embed_query("kube-system crashloop")
        self.assertEqual(out, vec)

    def test_embedding_wrapper_rejects_incompatible_dimensions(self):
        p = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=4,
            api_endpoint="https://primary.example/v1",
            api_token="tok-p",
            max_retries=0,
        )
        bad = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=8,
            api_endpoint="https://fallback.example/v1",
            api_token="tok-f",
            max_retries=0,
        )
        with self.assertRaises(EmbeddingServiceError):
            FailoverEmbeddingClient([("primary", p), ("bad", bad)])

    def test_embedding_non_retryable_400_does_not_fail_over(self):
        called_fb = [False]

        def fb_post(url, headers, json, timeout):
            called_fb[0] = True
            return _FakeResponse(
                200,
                {"model": "models/gemini-embedding-001", "data": [{"index": 0, "embedding": [1.0, 2.0]}]},
            )

        primary = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=2,
            api_endpoint="https://primary.example/v1",
            api_token="tok-p",
            max_retries=0,
            http_post=self._err_post(400),
        )
        fallback = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=2,
            api_endpoint="https://fallback.example/v1",
            api_token="tok-f",
            max_retries=0,
            http_post=fb_post,
        )
        client = FailoverEmbeddingClient([("primary", primary), ("fallback", fallback)])
        with self.assertRaises(EmbeddingServiceError):
            client.embed_query("test")
        self.assertFalse(called_fb[0])


if __name__ == "__main__":
    unittest.main()
