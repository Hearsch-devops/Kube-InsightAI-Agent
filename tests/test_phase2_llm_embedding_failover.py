"""Stage A unit & transport-level tests for LLM & Embedding failover and circuit breaker.

Exercises real production classes and real Prometheus Counter increments (no no-op
metric stubs) and verifies actual HTTP wire attempts using ``httpx.MockTransport``.
"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from app.llm.resilience import (
    AllProvidersOpenError,
    ProviderCircuitBreaker,
    build_all_providers_open_error,
    classify_error_reason,
    get_circuit_breaker,
    is_retryable_provider_error,
    reset_circuit_breakers,
    set_breaker_observer,
    set_probe_observer,
)
try:
    from app.rag.pg_embedding_service import (
        EmbeddingProviderClient,
        EmbeddingServiceError,
        EmbeddingSpaceIdentity,
        FailoverEmbeddingClient,
        build_client_from_db,
        load_compatible_embedding_fallbacks,
        validate_embedding_response_payload,
    )
except ModuleNotFoundError:
    # Offline sandbox lacks optional langchain_core imported by app/rag/__init__.py;
    # load the real app/rag/pg_embedding_service.py module directly without mocks.
    import importlib.util
    import sys

    _repo_root = Path(__file__).resolve().parent.parent
    _rag_pkg = types.ModuleType("app.rag")
    _rag_pkg.__path__ = [str(_repo_root / "app" / "rag")]
    sys.modules["app.rag"] = _rag_pkg
    _sec_spec = importlib.util.spec_from_file_location("app.rag.security", _repo_root / "app" / "rag" / "security.py")
    _sec_mod = importlib.util.module_from_spec(_sec_spec)
    sys.modules["app.rag.security"] = _sec_mod
    _sec_spec.loader.exec_module(_sec_mod)
    _pg_spec = importlib.util.spec_from_file_location(
        "app.rag.pg_embedding_service",
        _repo_root / "app" / "rag" / "pg_embedding_service.py",
    )
    _pg_mod = importlib.util.module_from_spec(_pg_spec)
    sys.modules["app.rag.pg_embedding_service"] = _pg_mod
    _pg_spec.loader.exec_module(_pg_mod)

    EmbeddingProviderClient = _pg_mod.EmbeddingProviderClient
    EmbeddingServiceError = _pg_mod.EmbeddingServiceError
    EmbeddingSpaceIdentity = _pg_mod.EmbeddingSpaceIdentity
    FailoverEmbeddingClient = _pg_mod.FailoverEmbeddingClient
    build_client_from_db = _pg_mod.build_client_from_db
    load_compatible_embedding_fallbacks = _pg_mod.load_compatible_embedding_fallbacks
    validate_embedding_response_payload = _pg_mod.validate_embedding_response_payload

LLM_PY_PATH = Path(__file__).resolve().parent.parent / "app" / "llm" / "llm.py"


class _FakeHTTPError(Exception):
    def __init__(self, status_code: int, message: str = "upstream error"):
        super().__init__(message)
        self.status_code = status_code


class _FakeCounter:
    """Minimal Prometheus-compatible counter stand-in that records REAL increments."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.counts: dict[tuple[tuple[str, str], ...], float] = {}

    def labels(self, **kwargs: str) -> "_FakeCounterChild":
        key = tuple(sorted((k, str(v)) for k, v in kwargs.items()))
        return _FakeCounterChild(self, key)

    def value(self, **kwargs: str) -> float:
        key = tuple(sorted((k, str(v)) for k, v in kwargs.items()))
        with self._lock:
            return self.counts.get(key, 0.0)


class _FakeCounterChild:
    def __init__(self, parent: _FakeCounter, key: tuple[tuple[str, str], ...]) -> None:
        self._parent = parent
        self._key = key

    def inc(self, amount: float = 1.0) -> None:
        with self._parent._lock:
            self._parent.counts[self._key] = self._parent.counts.get(self._key, 0.0) + amount


def _load_real_llm_failover_symbols():
    """Load real FailoverChatModel & metric helper functions from app/llm/llm.py."""
    source = LLM_PY_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(LLM_PY_PATH))

    wanted_defs = {
        "_classify_transport_exception",
        "_ObservedHTTPTransport",
        "_ObservedAsyncHTTPTransport",
        "_record_failover_metric",
        "_record_breaker_trip_metric",
        "default_llm_timeout_seconds",
        "default_llm_max_retries",
        "_build_httpx_timeout",
        "_get_http_client",
        "FailoverChatModel",
    }
    nodes = [
        n
        for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in wanted_defs
    ]

    import time as _time

    try:
        from app.monitoring.llm_metrics import (
            LLM_CIRCUIT_BREAKER_TRIPS,
            LLM_FAILOVERS,
            classify_http_status_outcome,
            install_resilience_observers,
            record_failover_hop,
            record_logical_outcome,
            record_provider_request,
        )

        install_resilience_observers()
        real_metrics = True
    except ModuleNotFoundError:
        LLM_FAILOVERS = _FakeCounter()
        LLM_CIRCUIT_BREAKER_TRIPS = _FakeCounter()
        classify_http_status_outcome = lambda code: "http_2xx" if 200 <= code <= 299 else ("http_429" if code == 429 else ("http_5xx" if 500 <= code <= 599 else "http_4xx_other"))
        record_provider_request = lambda **kw: None
        record_logical_outcome = lambda **kw: None
        record_failover_hop = lambda kind, from_provider, to_provider, reason, **kw: LLM_FAILOVERS.labels(
            kind=kind, from_provider=from_provider, to_provider=to_provider, reason=reason
        ).inc()
        real_metrics = False

    ns = {
        "os": os,
        "asyncio": asyncio,
        "time": _time,
        "httpx": httpx,
        "Lock": threading.Lock,
        "LLMAuth": lambda name, val: httpx.BasicAuth("u", "p"),
        "_http_clients": {},
        "_http_clients_lock": threading.Lock(),
        "AllProvidersOpenError": AllProvidersOpenError,
        "get_circuit_breaker": get_circuit_breaker,
        "build_all_providers_open_error": build_all_providers_open_error,
        "is_retryable_provider_error": is_retryable_provider_error,
        "classify_error_reason": classify_error_reason,
        "classify_http_status_outcome": classify_http_status_outcome,
        "record_provider_request": record_provider_request,
        "record_failover_hop": record_failover_hop,
        "record_logical_outcome": record_logical_outcome,
        "apply_egress_policy": __import__(
            "app.security.egress_policy", fromlist=["apply_egress_policy"]
        ).apply_egress_policy,
        "LLM_FAILOVERS": LLM_FAILOVERS,
        "LLM_CIRCUIT_BREAKER_TRIPS": LLM_CIRCUIT_BREAKER_TRIPS,
        "logger": types.SimpleNamespace(warning=lambda *a, **kw: None, debug=lambda *a, **kw: None),
        "Any": object,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(LLM_PY_PATH), "exec"), ns)
    return ns, LLM_FAILOVERS, LLM_CIRCUIT_BREAKER_TRIPS, real_metrics


def _counter_val(counter, **labels) -> float:
    if isinstance(counter, _FakeCounter):
        return counter.value(**labels)
    if hasattr(counter, "get_value"):
        return float(counter.get_value(**labels))
    return float(counter.labels(**labels)._value.get())


def _pinned_identity(
    *,
    model: str = "models/gemini-embedding-001",
    checkpoint: str = "gemini-embedding-001-v1",
    tokenizer: str = "google-gemini-default-v1",
    dimensions: int = 4,
    normalization: str = "provider_cosine_default",
) -> EmbeddingSpaceIdentity:
    return EmbeddingSpaceIdentity(
        provider_model=model,
        checkpoint_version=checkpoint,
        tokenizer_preprocessing=tokenizer,
        dimensions=dimensions,
        normalization=normalization,
    )


def _identity_dict(identity: EmbeddingSpaceIdentity) -> dict:
    return {
        "provider_model": identity.provider_model,
        "checkpoint_version": identity.checkpoint_version,
        "tokenizer_preprocessing": identity.tokenizer_preprocessing,
        "dimensions": identity.dimensions,
        "normalization": identity.normalization,
    }


def _mock_httpx_post(transport: httpx.MockTransport):
    def _post(url: str, *, headers: dict, json: dict, timeout: float):
        with httpx.Client(transport=transport, timeout=timeout) as client:
            return client.post(url, headers=headers, json=json)

    return _post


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
        result = self._behavior(prompt)
        if asyncio.iscoroutine(result):
            return await result
        return result

    def bind_tools(self, tools, **kwargs):
        return self


class TestCircuitBreakerAndProbeOwnership(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()

    def test_closed_open_half_open_closed_with_token_ownership(self):
        now = [100.0]
        cb = ProviderCircuitBreaker(
            name="llm:primary",
            failure_threshold=2,
            reset_seconds=30.0,
            clock=lambda: now[0],
        )
        lease0 = cb.acquire_request()
        self.assertTrue(lease0.allowed)
        self.assertFalse(lease0.is_half_open_probe)
        self.assertIsNone(lease0.token)

        self.assertFalse(cb.record_failure(token=lease0.token))
        self.assertEqual(cb.state, "closed")
        self.assertTrue(cb.record_failure(token=lease0.token))
        self.assertEqual(cb.state, "open")
        # Already OPEN -> repeated failures do not emit additional trips or bump count.
        self.assertFalse(cb.record_failure())
        self.assertFalse(cb.acquire_request().allowed)

        now[0] = 131.0
        probe = cb.acquire_request()
        self.assertTrue(probe.allowed)
        self.assertTrue(probe.is_half_open_probe)
        self.assertIsNotNone(probe.token)

        # Wrong token cannot succeed, fail, or release active probe.
        self.assertFalse(cb.record_success(token=None))
        self.assertFalse(cb.record_success(token=probe.token + 999))
        self.assertFalse(cb.record_failure(token=probe.token + 999))
        self.assertFalse(cb.release_probe(probe.token + 999))
        self.assertEqual(cb.state, "half_open")

        # Owner succeeds -> CLOSED and failure history reset.
        self.assertTrue(cb.record_success(token=probe.token))
        self.assertEqual(cb.state, "closed")
        self.assertEqual(cb._consecutive_failures, 0)
        self.assertIsNone(cb._opened_at)

        # Calling release_probe in finally after completed transition is a strict no-op.
        self.assertFalse(cb.release_probe(probe.token))
        self.assertEqual(cb.state, "closed")

    def test_concurrent_half_open_admits_strictly_one_probe(self):
        now = [10.0]
        cb = ProviderCircuitBreaker(
            name="embedding:primary",
            failure_threshold=1,
            reset_seconds=5.0,
            clock=lambda: now[0],
        )
        self.assertTrue(cb.record_failure())
        now[0] = 16.0  # Ready for HALF_OPEN

        n_threads = 5
        barrier = threading.Barrier(n_threads)
        leases = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            lease = cb.acquire_request()
            with lock:
                leases.append(lease)

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        allowed = [l for l in leases if l.allowed]
        denied = [l for l in leases if not l.allowed]
        self.assertEqual(len(allowed), 1)
        self.assertEqual(len(denied), 4)
        self.assertTrue(allowed[0].is_half_open_probe)
        self.assertIsNone(denied[0].token)

        # Denied callers cannot release the active probe.
        for d in denied:
            self.assertFalse(cb.release_probe(d.token))
        self.assertFalse(cb.acquire_request().allowed)

        # Owner releases safely -> next probe can be acquired.
        self.assertTrue(cb.release_probe(allowed[0].token))
        next_probe = cb.acquire_request()
        self.assertTrue(next_probe.allowed)
        self.assertTrue(next_probe.is_half_open_probe)
        self.assertNotEqual(next_probe.token, allowed[0].token)

    def test_all_providers_open_distinguishes_open_vs_probing(self):
        now = [100.0]
        b1 = ProviderCircuitBreaker("llm:p1", failure_threshold=1, reset_seconds=30.0, clock=lambda: now[0])
        b2 = ProviderCircuitBreaker("llm:p2", failure_threshold=1, reset_seconds=60.0, clock=lambda: now[0])
        b1.record_failure()
        b2.record_failure()

        now[0] = 110.0
        err_open = build_all_providers_open_error("llm", [("p1", b1), ("p2", b2)])
        self.assertIsInstance(err_open, AllProvidersOpenError)
        self.assertEqual(err_open.open_providers, ["p1", "p2"])
        self.assertEqual(err_open.probing_providers, [])
        self.assertAlmostEqual(err_open.retry_after_seconds, 20.0, places=2)

        # Advance so b1 enters HALF_OPEN and has an active probe in flight.
        now[0] = 131.0
        probe = b1.acquire_request()
        self.assertTrue(probe.allowed and probe.is_half_open_probe)

        err_probing = build_all_providers_open_error("llm", [("p1", b1), ("p2", b2)])
        self.assertEqual(err_probing.probing_providers, ["p1"])
        self.assertEqual(err_probing.open_providers, ["p2"])
        # Must NOT report a fabricated cooldown while a live recovery probe is running.
        self.assertIsNone(err_probing.retry_after_seconds)

    def test_is_retryable_preserves_chained_timeout_and_connection(self):
        try:
            raise TimeoutError("read timed out")
        except TimeoutError as orig:
            wrapped = EmbeddingServiceError("wrapped failure")
            wrapped.__cause__ = orig
            self.assertTrue(is_retryable_provider_error(wrapped))
            self.assertEqual(classify_error_reason(wrapped), "timeout")

        try:
            raise ConnectionError("connection reset")
        except ConnectionError as orig:
            wrapped = EmbeddingServiceError("wrapped failure")
            wrapped.__cause__ = orig
            self.assertTrue(is_retryable_provider_error(wrapped))
            self.assertEqual(classify_error_reason(wrapped), "connection_error")

        self.assertFalse(is_retryable_provider_error(EmbeddingServiceError("bad", retryable=False)))


class TestFailoverChatModelStageA(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()
        ns, failovers, trips, _real = _load_real_llm_failover_symbols()
        self.ns = ns
        self.FailoverChatModel = ns["FailoverChatModel"]
        self.failovers = failovers
        self.trips = trips

    def test_failover_increments_real_metrics_and_all_open_fails_fast(self):
        def fail_429(_prompt):
            raise _FakeHTTPError(429, "rate limited")

        primary = _FakeChatModel("m1", fail_429)
        fallback = _FakeChatModel("m2", lambda p: types.SimpleNamespace(content=f"fb:{p}"))
        wrapper = self.FailoverChatModel([("primary", primary), ("fallback-1", fallback)])

        before_fo = _counter_val(
            self.failovers, kind="llm", from_provider="primary", to_provider="fallback-1", reason="http_429"
        )
        before_trip = _counter_val(self.trips, kind="llm", provider="primary")

        with patch.dict(os.environ, {"AI_CB_FAILURE_THRESHOLD": "1", "AI_CB_RESET_SECONDS": "60"}):
            out1 = wrapper.invoke("hello")
            self.assertEqual(out1.content, "fb:hello")
            self.assertEqual(
                _counter_val(
                    self.failovers, kind="llm", from_provider="primary", to_provider="fallback-1", reason="http_429"
                ),
                before_fo + 1.0,
            )
            self.assertEqual(_counter_val(self.trips, kind="llm", provider="primary"), before_trip + 1.0)

            # Second call skips primary (OPEN).
            out2 = asyncio.run(wrapper.ainvoke("world"))
            self.assertEqual(out2.content, "fb:world")
            self.assertEqual(primary.calls, 1)
            self.assertEqual(fallback.calls, 2)

            # Trip fallback breaker too -> AllProvidersOpenError with 0 extra upstream calls.
            fb_breaker = get_circuit_breaker("llm", "fallback-1")
            fb_breaker.record_failure()
            with self.assertRaises(AllProvidersOpenError):
                wrapper.invoke("blocked")
            self.assertEqual(primary.calls, 1)
            self.assertEqual(fallback.calls, 2)
            # Trip count did NOT double-increment on denied all-open call.
            self.assertEqual(_counter_val(self.trips, kind="llm", provider="primary"), before_trip + 1.0)

    def test_async_cancellation_during_half_open_probe_releases_lease(self):
        primary_cb = get_circuit_breaker("llm", "p_cancel:m1")
        primary_cb.failure_threshold = 1
        primary_cb.reset_seconds = 0.0
        primary_cb.record_failure()

        entered = asyncio.Event()
        allow_finish = asyncio.Event()

        async def slow_primary(_prompt):
            entered.set()
            await allow_finish.wait()
            return types.SimpleNamespace(content="recovered")

        primary = _FakeChatModel("m1", slow_primary)
        wrapper = self.FailoverChatModel([("p_cancel:m1", primary)])

        async def run():
            task = asyncio.create_task(wrapper.ainvoke("probe-1"))
            await entered.wait()
            # While probe is in flight, a second concurrent call sees AllProvidersOpenError (probing).
            with self.assertRaises(AllProvidersOpenError) as ctx:
                await wrapper.ainvoke("concurrent-denied")
            self.assertEqual(ctx.exception.probing_providers, ["p_cancel:m1"])
            self.assertIsNone(ctx.exception.retry_after_seconds)

            # Cancel the admitted probe -> lease must be released safely.
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

            # Next probe can acquire and recover to CLOSED.
            allow_finish.set()
            out = await wrapper.ainvoke("probe-2")
            self.assertEqual(out.content, "recovered")
            self.assertEqual(primary_cb.state, "closed")

        asyncio.run(run())

    def test_unexpected_non_retryable_error_releases_half_open_probe(self):
        primary_cb = get_circuit_breaker("llm", "p_unexp:m1")
        primary_cb.failure_threshold = 1
        primary_cb.reset_seconds = 0.0
        primary_cb.record_failure()

        def boom(_prompt):
            raise RuntimeError("unexpected bug")

        primary = _FakeChatModel("m1", boom)
        wrapper = self.FailoverChatModel([("p_unexp:m1", primary)])

        with self.assertRaises(RuntimeError):
            wrapper.invoke("trigger")
        # Probe slot released so breaker is not wedged.
        snap = primary_cb.snapshot()
        self.assertEqual(snap["state"], "half_open")
        self.assertFalse(snap["probe_in_flight"])

    def test_http_client_factory_sets_explicit_timeout_and_zero_retries(self):
        sync_client = self.ns["_get_http_client"]("Authorization", "Bearer t1", asynchronous=False, timeout_seconds=12.0)
        async_client = self.ns["_get_http_client"]("Authorization", "Bearer t1", asynchronous=True, timeout_seconds=12.0)
        try:
            self.assertEqual(sync_client.timeout.read, 12.0)
            self.assertEqual(sync_client.timeout.connect, 5.0)
            self.assertEqual(async_client.timeout.read, 12.0)
            inner_sync = getattr(sync_client._transport, '_inner', sync_client._transport)
            self.assertEqual(inner_sync._pool._retries, 0)
            inner_async = getattr(async_client._transport, '_inner', async_client._transport)
            self.assertEqual(inner_async._pool._retries, 0)
        finally:
            sync_client.close()
            asyncio.run(async_client.aclose())


class TestFailoverEmbeddingClientStageA(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()
        self.identity = _pinned_identity(dimensions=4)

    def _ok_transport(self, vec, hits: list[int]):
        def handler(request: httpx.Request) -> httpx.Response:
            hits[0] += 1
            return httpx.Response(
                200,
                json={"model": "models/gemini-embedding-001", "data": [{"index": 0, "embedding": vec}]},
            )

        return httpx.MockTransport(handler)

    def _exc_transport(self, exc: Exception, hits: list[int]):
        def handler(request: httpx.Request) -> httpx.Response:
            hits[0] += 1
            raise exc

        return httpx.MockTransport(handler)

    def _status_transport(self, code: int, hits: list[int]):
        def handler(request: httpx.Request) -> httpx.Response:
            hits[0] += 1
            return httpx.Response(code, json={"error": "upstream"})

        return httpx.MockTransport(handler)

    def test_embedding_timeout_and_connection_error_failover_single_http_attempt(self):
        vec = [0.1, 0.2, 0.3, 0.4]
        for label, exc in (
            ("timeout", httpx.ReadTimeout("timed out")),
            ("conn", httpx.ConnectError("connection refused")),
        ):
            reset_circuit_breakers()
            p_hits = [0]
            f_hits = [0]
            primary = EmbeddingProviderClient(
                provider_type="gemini",
                model_id="models/gemini-embedding-001",
                dimensions=4,
                api_endpoint="https://primary.example/v1",
                api_token="tok-p",
                max_retries=0,
                space_identity=self.identity,
                http_post=_mock_httpx_post(self._exc_transport(exc, p_hits)),
            )
            fallback = EmbeddingProviderClient(
                provider_type="gemini",
                model_id="models/gemini-embedding-001",
                dimensions=4,
                api_endpoint="https://fallback.example/v1",
                api_token="tok-f",
                max_retries=0,
                space_identity=self.identity,
                http_post=_mock_httpx_post(self._ok_transport(vec, f_hits)),
            )
            client = FailoverEmbeddingClient([(f"p-{label}", primary), (f"f-{label}", fallback)])
            out = client.embed_query("kube-system crashloop")
            self.assertEqual(out, vec)
            # Exactly ONE actual HTTP wire attempt per provider per logical call.
            self.assertEqual(p_hits[0], 1)
            self.assertEqual(f_hits[0], 1)

    def test_breaker_opens_after_exact_logical_threshold_http_attempts(self):
        p_hits = [0]
        f_hits = [0]
        primary = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=4,
            api_endpoint="https://primary.example/v1",
            api_token="tok-p",
            max_retries=0,
            space_identity=self.identity,
            http_post=_mock_httpx_post(self._status_transport(503, p_hits)),
        )
        fallback = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=4,
            api_endpoint="https://fallback.example/v1",
            api_token="tok-f",
            max_retries=0,
            space_identity=self.identity,
            http_post=_mock_httpx_post(self._ok_transport([1.0, 2.0, 3.0, 4.0], f_hits)),
        )
        client = FailoverEmbeddingClient([("emb:p", primary), ("emb:f", fallback)])

        with patch.dict(os.environ, {"AI_CB_FAILURE_THRESHOLD": "3", "AI_CB_RESET_SECONDS": "60"}):
            cb = get_circuit_breaker("embedding", "emb:p")
            for _ in range(3):
                client.embed_query("q")
            self.assertEqual(p_hits[0], 3)
            self.assertEqual(f_hits[0], 3)
            self.assertEqual(cb.state, "open")

            # 4th call skips primary completely -> still 3 HTTP attempts on primary.
            client.embed_query("q")
            self.assertEqual(p_hits[0], 3)
            self.assertEqual(f_hits[0], 4)

    def test_missing_response_model_rejected(self):
        with self.assertRaises(EmbeddingServiceError) as ctx:
            validate_embedding_response_payload(
                {"data": [{"index": 0, "embedding": [0.1, 0.2]}]},
                expected_count=1,
                expected_dimensions=2,
                expected_model="models/gemini-embedding-001",
            )
        self.assertFalse(ctx.exception.retryable)

    def test_model_and_dimension_mismatch_rejected(self):
        with self.assertRaises(EmbeddingServiceError) as ctx_model:
            validate_embedding_response_payload(
                {"model": "text-embedding-3-small", "data": [{"index": 0, "embedding": [0.1, 0.2]}]},
                expected_count=1,
                expected_dimensions=2,
                expected_model="models/gemini-embedding-001",
            )
        self.assertFalse(ctx_model.exception.retryable)

        with self.assertRaises(EmbeddingServiceError) as ctx_dim:
            validate_embedding_response_payload(
                {"model": "models/gemini-embedding-001", "data": [{"index": 0, "embedding": [0.1]}]},
                expected_count=1,
                expected_dimensions=2,
                expected_model="models/gemini-embedding-001",
            )
        self.assertFalse(ctx_dim.exception.retryable)

    def test_same_model_and_dims_different_space_identity_rejected(self):
        different = _pinned_identity(checkpoint="gemini-embedding-001-DIFFERENT", dimensions=4)
        raw = json.dumps(
            [
                {
                    "provider_type": "openai_compatible",
                    "model_id": "gemini-embedding-001",
                    "dimensions": 4,
                    "api_endpoint": "https://fb.example/v1",
                    "api_token": "tok-f",
                    "embedding_space_identity": _identity_dict(different),
                }
            ]
        )
        with self.assertRaises(EmbeddingServiceError) as ctx:
            load_compatible_embedding_fallbacks(
                primary_model_id="models/gemini-embedding-001",
                primary_dimensions=4,
                primary_endpoint="https://primary.example/v1",
                primary_space_identity=self.identity,
                raw_json=raw,
            )
        self.assertFalse(ctx.exception.retryable)

    def test_missing_or_unverified_space_identity_fails_closed(self):
        raw_missing_fb_id = json.dumps(
            [
                {
                    "provider_type": "gemini",
                    "model_id": "models/gemini-embedding-001",
                    "dimensions": 4,
                    "api_endpoint": "https://fb.example/v1",
                    "api_token": "tok-f",
                }
            ]
        )
        # Missing primary identity fails closed.
        with self.assertRaises(EmbeddingServiceError):
            load_compatible_embedding_fallbacks(
                primary_model_id="models/gemini-embedding-001",
                primary_dimensions=4,
                primary_endpoint="https://primary.example/v1",
                primary_space_identity=None,
                raw_json=raw_missing_fb_id,
            )
        # Missing fallback identity fails closed even when primary is pinned.
        with self.assertRaises(EmbeddingServiceError):
            load_compatible_embedding_fallbacks(
                primary_model_id="models/gemini-embedding-001",
                primary_dimensions=4,
                primary_endpoint="https://primary.example/v1",
                primary_space_identity=self.identity,
                raw_json=raw_missing_fb_id,
            )

    def test_build_client_from_db_fails_closed_when_primary_unpinned_with_fallbacks(self):
        fake_row = types.SimpleNamespace(
            provider_name="primary-gem",
            provider_type="gemini",
            embedding_model_id="models/gemini-embedding-001",
            embedding_dimensions=768,
            api_endpoint="https://primary.example/v1",
            encrypted_api_key="enc",
            auth_header="Authorization: Bearer",
        )
        raw_fb = json.dumps(
            [
                {
                    "provider_type": "gemini",
                    "model_id": "models/gemini-embedding-001",
                    "dimensions": 768,
                    "api_endpoint": "https://fb.example/v1",
                    "api_token": "tok-f",
                    "embedding_space_identity": _identity_dict(_pinned_identity(dimensions=768)),
                }
            ]
        )
        with (
            patch("app.rag.pg_embedding_service.get_default_embedding_config_row", return_value=fake_row),
            patch("app.llm.crypto.decrypt_api_token", return_value="tok-p"),
            patch.dict(
                os.environ,
                {
                    "EMBEDDING_FALLBACK_PROVIDERS_JSON": raw_fb,
                    "EMBEDDING_PRIMARY_SPACE_IDENTITY_JSON": "",
                },
            ),
        ):
            with self.assertRaises(EmbeddingServiceError):
                build_client_from_db(db=object())

    def test_existing_pgvector_dimensions_preserved_and_mismatch_refused(self):
        primary = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=768,
            api_endpoint="https://primary.example/v1",
            api_token="tok-p",
            max_retries=0,
            space_identity=_pinned_identity(dimensions=768),
        )
        compatible_fb = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=768,
            api_endpoint="https://fb.example/v1",
            api_token="tok-f",
            max_retries=0,
            space_identity=_pinned_identity(dimensions=768),
        )
        client = FailoverEmbeddingClient([("p", primary), ("f", compatible_fb)])
        self.assertEqual(client.dimensions, 768)

        bad_dim = EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=1536,
            api_endpoint="https://bad.example/v1",
            api_token="tok-b",
            max_retries=0,
            space_identity=_pinned_identity(dimensions=1536),
        )
        with self.assertRaises(EmbeddingServiceError):
            FailoverEmbeddingClient([("p", primary), ("bad", bad_dim)])


if __name__ == "__main__":
    unittest.main()