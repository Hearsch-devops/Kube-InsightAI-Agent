"""Stage B failover observability, cardinality, ordering, and wire-level metric tests.

Uses real ``prometheus_client`` metrics on an isolated ``CollectorRegistry`` when
available; falls back to a strict recording stand-in ONLY when ``prometheus_client``
is not installed (e.g., minimal offline sandbox). Never uses no-op metric stubs.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import json
import os
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent

from app.llm.resilience import (
    AllProvidersOpenError,
    BreakerProbeEvent,
    BreakerTransitionEvent,
    CircuitBreakerRegistry,
    ProviderCircuitBreaker,
    build_all_providers_open_error,
    classify_error_reason,
    get_circuit_breaker,
    is_retryable_provider_error,
    reset_circuit_breakers,
    set_breaker_observer,
    set_probe_observer,
)

# ---------------------------------------------------------------------------
# Load real app/monitoring/llm_metrics.py (using minimal recording stand-in ONLY
# if prometheus_client is absent in this offline environment).
# ---------------------------------------------------------------------------
_HAS_REAL_PROMETHEUS = False
try:
    import prometheus_client as _prom  # noqa: F401
    from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

    _HAS_REAL_PROMETHEUS = True
except ModuleNotFoundError:

    class _RecordingChild:
        def __init__(self, parent, key):
            self._parent = parent
            self._key = key

        def inc(self, amount: float = 1.0) -> None:
            with self._parent._lock:
                self._parent._values[self._key] = self._parent._values.get(self._key, 0.0) + amount

        def set(self, value: float) -> None:
            with self._parent._lock:
                self._parent._values[self._key] = float(value)

        def observe(self, value: float) -> None:
            with self._parent._lock:
                self._parent._values[self._key] = self._parent._values.get(self._key, 0.0) + 1.0
                self._parent._sums[self._key] = self._parent._sums.get(self._key, 0.0) + float(value)

    class _RecordingMetric:
        def __init__(self, name, doc, labelnames=(), **kwargs):
            self.name = name
            self.doc = doc
            self.labelnames = tuple(labelnames)
            self._lock = threading.Lock()
            self._values = {}
            self._sums = {}

        def labels(self, *args, **kwargs):
            if args:
                key = tuple(zip(self.labelnames, (str(a) for a in args)))
            else:
                key = tuple((k, str(kwargs[k])) for k in self.labelnames)
            return _RecordingChild(self, key)

        def get_value(self, **kwargs) -> float:
            key = tuple((k, str(kwargs[k])) for k in self.labelnames)
            with self._lock:
                return self._values.get(key, 0.0)

    def _install_fake_prom():
        mod = types.ModuleType("prometheus_client")
        mod.Counter = _RecordingMetric
        mod.Gauge = _RecordingMetric
        mod.Histogram = _RecordingMetric
        sys.modules["prometheus_client"] = mod

    _install_fake_prom()

from app.monitoring import llm_metrics  # noqa: E402


def _metric_val(metric, **labels) -> float:
    if _HAS_REAL_PROMETHEUS:
        if hasattr(metric.labels(**labels), "_value"):
            return float(metric.labels(**labels)._value.get())
        return float(metric.labels(**labels)._sum.get())
    return metric.get_value(**labels)


# ---------------------------------------------------------------------------
# Load real app/rag/pg_embedding_service.py without optional langchain_core
# ---------------------------------------------------------------------------
def _load_pg_embedding_service():
    try:
        from app.rag import pg_embedding_service as mod

        return mod
    except ModuleNotFoundError:
        rag_pkg = types.ModuleType("app.rag")
        rag_pkg.__path__ = [str(REPO_ROOT / "app" / "rag")]
        sys.modules["app.rag"] = rag_pkg
        sec_spec = importlib.util.spec_from_file_location("app.rag.security", REPO_ROOT / "app" / "rag" / "security.py")
        sec_mod = importlib.util.module_from_spec(sec_spec)
        sys.modules["app.rag.security"] = sec_mod
        sec_spec.loader.exec_module(sec_mod)
        pg_spec = importlib.util.spec_from_file_location(
            "app.rag.pg_embedding_service", REPO_ROOT / "app" / "rag" / "pg_embedding_service.py"
        )
        pg_mod = importlib.util.module_from_spec(pg_spec)
        sys.modules["app.rag.pg_embedding_service"] = pg_mod
        pg_spec.loader.exec_module(pg_mod)
        return pg_mod


pg_emb = _load_pg_embedding_service()


# ---------------------------------------------------------------------------
# Load real FailoverChatModel & _Observed*HTTPTransport from app/llm/llm.py
# ---------------------------------------------------------------------------
def _load_llm_stage_b_symbols():
    llm_path = REPO_ROOT / "app" / "llm" / "llm.py"
    source = llm_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(llm_path))
    wanted = {
        "_classify_transport_exception",
        "_ObservedHTTPTransport",
        "_ObservedAsyncHTTPTransport",
        "_record_failover_metric",
        "_record_breaker_trip_metric",
        "FailoverChatModel",
    }
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in wanted]
    ns = {
        "asyncio": asyncio,
        "httpx": httpx,
        "time": time,
        "Any": object,
        "AllProvidersOpenError": AllProvidersOpenError,
        "build_all_providers_open_error": build_all_providers_open_error,
        "get_circuit_breaker": get_circuit_breaker,
        "is_retryable_provider_error": is_retryable_provider_error,
        "classify_error_reason": classify_error_reason,
        "classify_http_status_outcome": llm_metrics.classify_http_status_outcome,
        "record_provider_request": llm_metrics.record_provider_request,
        "record_failover_hop": llm_metrics.record_failover_hop,
        "record_logical_outcome": llm_metrics.record_logical_outcome,
        "apply_egress_policy": __import__(
            "app.security.egress_policy", fromlist=["apply_egress_policy"]
        ).apply_egress_policy,
        "logger": types.SimpleNamespace(warning=lambda *a, **kw: None, debug=lambda *a, **kw: None),
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(llm_path), "exec"), ns)
    return ns


llm_ns = _load_llm_stage_b_symbols()


class _FakeHTTPError(Exception):
    def __init__(self, status_code: int, message: str = "err"):
        super().__init__(message)
        self.status_code = status_code


class _FakeChatModel:
    def __init__(self, name: str, behavior):
        self.model = name
        self.model_name = name
        self._behavior = behavior
        self.calls = 0

    def invoke(self, prompt, config=None, **kwargs):
        self.calls += 1
        return self._behavior(prompt)

    async def ainvoke(self, prompt, config=None, **kwargs):
        self.calls += 1
        res = self._behavior(prompt)
        if asyncio.iscoroutine(res):
            return await res
        return res


class TestStageBAllowlistAndIsolation(unittest.TestCase):
    def test_allowlist_defaults_absent_and_unknown_mapping(self):
        allowed = llm_metrics.build_allowed_providers("")
        self.assertEqual(len(allowed), len(llm_metrics.BUILTIN_CANONICAL_PROVIDERS))
        self.assertEqual(llm_metrics.normalize_provider_label("gemini", allowed=allowed), "gemini")
        self.assertEqual(
            llm_metrics.normalize_provider_label("https://evil.example/?key=secret", allowed=allowed),
            "unknown",
        )
        self.assertEqual(llm_metrics.normalize_provider_label("my-arbitrary-db-name", allowed=allowed), "unknown")

    def test_allowlist_exact_max_16_accepted(self):
        allowed = llm_metrics.build_allowed_providers("custom1,custom2,custom3,custom4")
        self.assertEqual(len(allowed), 16)
        self.assertIn("custom4", allowed)

    def test_allowlist_overflow_17_rejected(self):
        with self.assertRaises(ValueError):
            llm_metrics.build_allowed_providers("c1,c2,c3,c4,c5")

    def test_allowlist_duplicate_and_invalid_regex_rejected(self):
        with self.assertRaises(ValueError):
            llm_metrics.build_allowed_providers("gemini")  # collides with built-in
        with self.assertRaises(ValueError):
            llm_metrics.build_allowed_providers("bad!id")
        with self.assertRaises(ValueError):
            llm_metrics.build_allowed_providers("a,,b")

    def test_safe_metric_call_isolates_metric_and_logging_failures(self):
        def boom_metric():
            raise RuntimeError("secret-token-should-not-leak")

        def boom_log(*args, **kwargs):
            raise OSError("broken log handler")

        with patch.object(llm_metrics.logger, "debug", side_effect=boom_log):
            # Neither metric error nor logging error may propagate.
            llm_metrics._safe_metric_call("test_metric", boom_metric)


class TestStageBTransitionOrderingAndProbes(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()
        llm_metrics._last_transition_cursor.clear()
        llm_metrics.install_resilience_observers()

    def tearDown(self):
        set_breaker_observer(None)
        set_probe_observer(None)

    def test_out_of_order_callbacks_cannot_regress_state_gauge(self):
        # Apply newer event (gen=1, seq=2, closed)
        applied_new = llm_metrics.record_breaker_transition(
            kind="llm", provider="primary", state="closed", generation=1, seq=2
        )
        self.assertTrue(applied_new)
        self.assertEqual(_metric_val(llm_metrics.CIRCUIT_BREAKER_STATE, kind="llm", provider="primary"), 0.0)

        # Late stale event (gen=1, seq=1, open) MUST be dropped.
        applied_stale = llm_metrics.record_breaker_transition(
            kind="llm", provider="primary", state="open", generation=1, seq=1, is_trip_to_open=True
        )
        self.assertFalse(applied_stale)
        self.assertEqual(_metric_val(llm_metrics.CIRCUIT_BREAKER_STATE, kind="llm", provider="primary"), 0.0)

        # Recreated breaker with higher generation (gen=2, seq=1, open) IS accepted.
        applied_new_gen = llm_metrics.record_breaker_transition(
            kind="llm", provider="primary", state="open", generation=2, seq=1, is_trip_to_open=True
        )
        self.assertTrue(applied_new_gen)
        self.assertEqual(_metric_val(llm_metrics.CIRCUIT_BREAKER_STATE, kind="llm", provider="primary"), 2.0)

    def test_breaker_lifecycle_and_probe_events_emitted_outside_lock(self):
        before_admitted = _metric_val(
            llm_metrics.CIRCUIT_BREAKER_PROBES, kind="embedding", provider="fallback-1", event="admitted"
        )
        before_denied = _metric_val(
            llm_metrics.CIRCUIT_BREAKER_PROBES, kind="embedding", provider="fallback-1", event="denied"
        )
        before_recovered = _metric_val(
            llm_metrics.CIRCUIT_BREAKER_PROBES, kind="embedding", provider="fallback-1", event="recovered"
        )
        before_trips = _metric_val(
            llm_metrics.LLM_CIRCUIT_BREAKER_TRIPS, kind="embedding", provider="fallback-1"
        )

        cb = get_circuit_breaker("embedding", "fallback-1")
        cb.failure_threshold = 1
        cb.reset_seconds = 0.0
        self.assertTrue(cb.record_failure())
        self.assertEqual(_metric_val(llm_metrics.CIRCUIT_BREAKER_STATE, kind="embedding", provider="fallback-1"), 2.0)
        self.assertEqual(
            _metric_val(llm_metrics.LLM_CIRCUIT_BREAKER_TRIPS, kind="embedding", provider="fallback-1"),
            before_trips + 1.0,
        )

        # 5 concurrent threads race in HALF_OPEN -> 1 admitted, 4 denied.
        barrier = threading.Barrier(5)
        leases = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            lease = cb.acquire_request()
            with lock:
                leases.append(lease)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        owner = next(l for l in leases if l.allowed)
        self.assertEqual(
            _metric_val(llm_metrics.CIRCUIT_BREAKER_PROBES, kind="embedding", provider="fallback-1", event="admitted"),
            before_admitted + 1.0,
        )
        self.assertEqual(
            _metric_val(llm_metrics.CIRCUIT_BREAKER_PROBES, kind="embedding", provider="fallback-1", event="denied"),
            before_denied + 4.0,
        )
        self.assertEqual(_metric_val(llm_metrics.CIRCUIT_BREAKER_STATE, kind="embedding", provider="fallback-1"), 1.0)

        # Owner succeeds -> recovered & CLOSED (0).
        self.assertTrue(cb.record_success(token=owner.token))
        self.assertEqual(
            _metric_val(llm_metrics.CIRCUIT_BREAKER_PROBES, kind="embedding", provider="fallback-1", event="recovered"),
            before_recovered + 1.0,
        )
        self.assertEqual(_metric_val(llm_metrics.CIRCUIT_BREAKER_STATE, kind="embedding", provider="fallback-1"), 0.0)


class TestStageBWireTransportAndLogicalOutcomes(unittest.TestCase):
    def setUp(self):
        reset_circuit_breakers()
        llm_metrics._last_transition_cursor.clear()
        llm_metrics.install_resilience_observers()

    def tearDown(self):
        set_breaker_observer(None)
        set_probe_observer(None)

    def test_observed_http_transport_counts_sync_and_async_wire_requests(self):
        sync_hits = [0]
        async_hits = [0]

        def sync_handler(request: httpx.Request) -> httpx.Response:
            sync_hits[0] += 1
            return httpx.Response(200, json={"ok": True})

        async def async_handler(request: httpx.Request) -> httpx.Response:
            async_hits[0] += 1
            return httpx.Response(503, json={"err": True})

        before_2xx = _metric_val(
            llm_metrics.PROVIDER_REQUESTS, kind="llm", provider="gemini", role="primary", outcome="http_2xx"
        )
        before_5xx = _metric_val(
            llm_metrics.PROVIDER_REQUESTS, kind="llm", provider="gemini", role="primary", outcome="http_5xx"
        )

        sync_transport = llm_ns["_ObservedHTTPTransport"](
            httpx.MockTransport(sync_handler), kind="llm", provider="gemini", role="primary"
        )
        with httpx.Client(transport=sync_transport) as client:
            client.post("https://example.test/v1/chat/completions", json={"messages": []})

        async def run_async():
            async_transport = llm_ns["_ObservedAsyncHTTPTransport"](
                httpx.MockTransport(async_handler), kind="llm", provider="gemini", role="primary"
            )
            async with httpx.AsyncClient(transport=async_transport) as client:
                await client.post("https://example.test/v1/chat/completions", json={"messages": []})

        asyncio.run(run_async())

        self.assertEqual(sync_hits[0], 1)
        self.assertEqual(async_hits[0], 1)
        self.assertEqual(
            _metric_val(llm_metrics.PROVIDER_REQUESTS, kind="llm", provider="gemini", role="primary", outcome="http_2xx"),
            before_2xx + 1.0,
        )
        self.assertEqual(
            _metric_val(llm_metrics.PROVIDER_REQUESTS, kind="llm", provider="gemini", role="primary", outcome="http_5xx"),
            before_5xx + 1.0,
        )

    def test_multi_hop_fallback_counts_single_logical_outcome(self):
        before_fb_ok = _metric_val(
            llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="llm", outcome="fallback_success"
        )
        before_hop = _metric_val(
            llm_metrics.LLM_FAILOVERS, kind="llm", from_provider="primary", to_provider="fallback-1", reason="http_503"
        )

        p1 = _FakeChatModel("m1", lambda _p: (_ for _ in ()).throw(_FakeHTTPError(503)))
        fb1 = _FakeChatModel("m2", lambda _p: (_ for _ in ()).throw(_FakeHTTPError(429)))
        fb2 = _FakeChatModel("m3", lambda _p: types.SimpleNamespace(content="ok"))
        wrapper = llm_ns["FailoverChatModel"]([("primary", p1), ("fallback-1", fb1), ("fallback-2", fb2)])

        res = wrapper.invoke("hi")
        self.assertEqual(res.content, "ok")
        self.assertEqual(
            _metric_val(llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="llm", outcome="fallback_success"),
            before_fb_ok + 1.0,
        )
        self.assertEqual(
            _metric_val(
                llm_metrics.LLM_FAILOVERS, kind="llm", from_provider="primary", to_provider="fallback-1", reason="http_503"
            ),
            before_hop + 1.0,
        )

    def test_all_providers_open_counts_zero_upstream_attempts(self):
        before_open = _metric_val(
            llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="llm", outcome="all_providers_open"
        )
        cb = get_circuit_breaker("llm", "primary")
        cb.failure_threshold = 1
        cb.reset_seconds = 60.0
        cb.record_failure()

        p = _FakeChatModel("m1", lambda _p: types.SimpleNamespace(content="should-not-run"))
        wrapper = llm_ns["FailoverChatModel"]([("primary", p)])
        with self.assertRaises(AllProvidersOpenError):
            wrapper.invoke("blocked")
        self.assertEqual(p.calls, 0)
        self.assertEqual(
            _metric_val(llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="llm", outcome="all_providers_open"),
            before_open + 1.0,
        )

    def test_embedding_http_200_with_bad_dims_keeps_http_2xx_and_records_compat_rejection(self):
        hits = [0]

        def bad_dim_post(url, *, headers, json, timeout):
            hits[0] += 1
            return httpx.Response(
                200,
                json={"model": "models/gemini-embedding-001", "data": [{"index": 0, "embedding": [0.1]}]},
            )

        before_2xx = _metric_val(
            llm_metrics.PROVIDER_REQUESTS, kind="embedding", provider="gemini", role="primary", outcome="http_2xx"
        )
        before_dim_rej = _metric_val(
            llm_metrics.EMBEDDING_COMPATIBILITY_REJECTIONS, reason="dimension_mismatch"
        )
        before_non_ret = _metric_val(
            llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="embedding", outcome="non_retryable_failure"
        )

        client = pg_emb.EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=4,
            api_endpoint="https://primary.example/v1",
            api_token="tok-p",
            max_retries=0,
            http_post=bad_dim_post,
        )
        wrapper = pg_emb.FailoverEmbeddingClient([("primary", client)])
        with self.assertRaises(pg_emb.EmbeddingServiceError):
            wrapper.embed_texts(["a"])  # HTTP 200 with wrong vector dimensions

        self.assertEqual(hits[0], 1)
        self.assertEqual(
            _metric_val(
                llm_metrics.PROVIDER_REQUESTS, kind="embedding", provider="gemini", role="primary", outcome="http_2xx"
            ),
            before_2xx + 1.0,
        )
        self.assertEqual(
            _metric_val(llm_metrics.EMBEDDING_COMPATIBILITY_REJECTIONS, reason="dimension_mismatch"),
            before_dim_rej + 1.0,
        )
        self.assertEqual(
            _metric_val(llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="embedding", outcome="non_retryable_failure"),
            before_non_ret + 1.0,
        )

    def test_embedding_batch_counts_one_http_request_not_text_count(self):
        hits = [0]

        def batch_ok(url, *, headers, json, timeout):
            hits[0] += 1
            return httpx.Response(
                200,
                json={
                    "model": "models/gemini-embedding-001",
                    "data": [
                        {"index": i, "embedding": [0.1, 0.2, 0.3, 0.4]}
                        for i in range(len(json["input"]))
                    ],
                },
            )

        before_2xx = _metric_val(
            llm_metrics.PROVIDER_REQUESTS, kind="embedding", provider="gemini", role="primary", outcome="http_2xx"
        )
        before_ok = _metric_val(
            llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="embedding", outcome="primary_success"
        )

        client = pg_emb.EmbeddingProviderClient(
            provider_type="gemini",
            model_id="models/gemini-embedding-001",
            dimensions=4,
            api_endpoint="https://primary.example/v1",
            api_token="tok-p",
            max_retries=0,
            http_post=batch_ok,
        )
        wrapper = pg_emb.FailoverEmbeddingClient([("primary", client)])
        vectors = wrapper.embed_texts(["t1", "t2", "t3", "t4"])
        self.assertEqual(len(vectors), 4)
        self.assertEqual(hits[0], 1)
        self.assertEqual(
            _metric_val(
                llm_metrics.PROVIDER_REQUESTS, kind="embedding", provider="gemini", role="primary", outcome="http_2xx"
            ),
            before_2xx + 1.0,
        )
        self.assertEqual(
            _metric_val(llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="embedding", outcome="primary_success"),
            before_ok + 1.0,
        )

    def test_async_cancellation_counts_cancelled_and_releases_probe(self):
        before_cancel = _metric_val(llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="llm", outcome="cancelled")
        before_released = _metric_val(
            llm_metrics.CIRCUIT_BREAKER_PROBES, kind="llm", provider="primary", event="released"
        )
        cb = get_circuit_breaker("llm", "primary")
        cb.failure_threshold = 1
        cb.reset_seconds = 0.0
        cb.record_failure()

        entered = asyncio.Event()

        async def hang(_p):
            entered.set()
            await asyncio.sleep(10)

        wrapper = llm_ns["FailoverChatModel"]([("primary", _FakeChatModel("m1", hang))])

        async def run():
            task = asyncio.create_task(wrapper.ainvoke("hang"))
            await entered.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        asyncio.run(run())
        self.assertEqual(
            _metric_val(llm_metrics.LOGICAL_FAILOVER_OUTCOMES, kind="llm", outcome="cancelled"),
            before_cancel + 1.0,
        )
        self.assertEqual(
            _metric_val(llm_metrics.CIRCUIT_BREAKER_PROBES, kind="llm", provider="primary", event="released"),
            before_released + 1.0,
        )


if __name__ == "__main__":
    unittest.main()