
import asyncio
import json
import logging
import os
import re
import time
from threading import Lock
from typing import Any

import httpx
from dotenv import load_dotenv
from langchain_openai import ChatOpenAI
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.outputs import LLMResult

from app.llm.auth import LLMAuth
from app.llm.resilience import (
    AllProvidersOpenError,
    build_all_providers_open_error,
    classify_error_reason,
    get_circuit_breaker,
    is_retryable_provider_error,
)
from app.security.egress_policy import apply_egress_policy
from app.monitoring.llm_metrics import (
    LLM_REQUESTS,
    LLM_INPUT_TOKENS,
    LLM_OUTPUT_TOKENS,
    LLM_TOKEN_USAGE_UNAVAILABLE,
    LLM_REQUEST_DURATION,
    LLM_FAILOVERS,
    LLM_CIRCUIT_BREAKER_TRIPS,
    classify_http_status_outcome,
    install_resilience_observers,
    record_failover_hop,
    record_logical_outcome,
    record_provider_request,
)

install_resilience_observers()

logger = logging.getLogger(__name__)

load_dotenv()

BASE_URL = "https://llmfoundry.straive.com/gemini/v1beta/openai"
MODEL = "models/gemini-2.5-flash"

#BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
#MODEL_NAME = "models/gemini-embedding-001"


_http_clients: dict[tuple[str, str, str, float, str, str], httpx.Client | httpx.AsyncClient] = {}


def _classify_transport_exception(exc: BaseException) -> str:
    if isinstance(exc, (httpx.TimeoutException, TimeoutError)):
        return "timeout"
    if isinstance(exc, (httpx.ConnectError, httpx.RemoteProtocolError, ConnectionError)):
        return "connection_error"
    return "transport_error"


class _ObservedHTTPTransport(httpx.BaseTransport):
    """Sync HTTPX transport wrapper recording exact upstream HTTP attempts and latency."""

    def __init__(self, inner: httpx.BaseTransport, *, kind: str, provider: str, role: str) -> None:
        self._inner = inner
        self._kind = kind
        self._provider = provider
        self._role = role

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        start = time.monotonic()
        outcome = "transport_error"
        try:
            response = self._inner.handle_request(request)
            outcome = classify_http_status_outcome(response.status_code)
            return response
        except Exception as exc:
            outcome = _classify_transport_exception(exc)
            raise
        finally:
            record_provider_request(
                kind=self._kind,
                provider=self._provider,
                role=self._role,
                outcome=outcome,
                duration_seconds=time.monotonic() - start,
            )

    def close(self) -> None:
        self._inner.close()


class _ObservedAsyncHTTPTransport(httpx.AsyncBaseTransport):
    """Async HTTPX transport wrapper recording exact upstream HTTP attempts and latency."""

    def __init__(self, inner: httpx.AsyncBaseTransport, *, kind: str, provider: str, role: str) -> None:
        self._inner = inner
        self._kind = kind
        self._provider = provider
        self._role = role

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        start = time.monotonic()
        outcome = "transport_error"
        try:
            response = await self._inner.handle_async_request(request)
            outcome = classify_http_status_outcome(response.status_code)
            return response
        except Exception as exc:
            outcome = _classify_transport_exception(exc)
            raise
        finally:
            record_provider_request(
                kind=self._kind,
                provider=self._provider,
                role=self._role,
                outcome=outcome,
                duration_seconds=time.monotonic() - start,
            )

    async def aclose(self) -> None:
        await self._inner.aclose()
_http_clients_lock = Lock()


class LLMMetricsCallback(BaseCallbackHandler):
    """Collect Prometheus metrics for a specific LLM model."""

    def __init__(self, model_name: str):
        super().__init__()
        self.model_name = model_name
        self.request_start_times: dict[str, float] = {}
        self._lock = Lock()

    def on_chat_model_start(
        self,
        serialized: dict[str, Any],
        messages: list,
        *,
        run_id,
        **kwargs: Any,
    ) -> None:
        with self._lock:
            self.request_start_times[str(run_id)] = time.monotonic()

    def _finish_request(self, run_id) -> float | None:
        with self._lock:
            return self.request_start_times.pop(str(run_id), None)

    def on_llm_end(
        self,
        response: LLMResult,
        *,
        run_id,
        **kwargs: Any,
    ) -> None:
        start_time = self._finish_request(run_id)
        model_name = self.model_name

        LLM_REQUESTS.labels(model=model_name, status="success").inc()

        if start_time is not None:
            LLM_REQUEST_DURATION.labels(
                model=model_name,
            ).observe(time.monotonic() - start_time)

        usage = response.llm_output or {}
        token_usage = usage.get("token_usage", {})

        if not token_usage and response.generations:
            generation_info = (
                response.generations[0][0].generation_info or {}
            )
            token_usage = generation_info.get("token_usage", {})

        input_tokens = token_usage.get("prompt_tokens")
        output_tokens = token_usage.get("completion_tokens")

        if input_tokens is None or output_tokens is None:
            LLM_TOKEN_USAGE_UNAVAILABLE.labels(model=model_name).inc()
            return

        LLM_INPUT_TOKENS.labels(model=model_name).inc(input_tokens)
        LLM_OUTPUT_TOKENS.labels(model=model_name).inc(output_tokens)

    def on_llm_error(
        self,
        error: BaseException,
        *,
        run_id,
        **kwargs: Any,
    ) -> None:
        start_time = self._finish_request(run_id)
        model_name = self.model_name

        LLM_REQUESTS.labels(model=model_name, status="error").inc()

        if start_time is not None:
            LLM_REQUEST_DURATION.labels(
                model=model_name,
            ).observe(time.monotonic() - start_time)


def default_llm_timeout_seconds() -> float:
    raw = (os.getenv("AI_LLM_TIMEOUT_SECONDS") or "").strip()
    if not raw:
        return 30.0
    try:
        return max(1.0, float(raw))
    except ValueError:
        logger.warning("Invalid float for AI_LLM_TIMEOUT_SECONDS=%r; using default 30.0", raw)
        return 30.0


def default_llm_max_retries() -> int:
    raw = (os.getenv("AI_LLM_MAX_RETRIES") or "").strip()
    if not raw:
        return 0
    try:
        return max(0, int(raw))
    except ValueError:
        logger.warning("Invalid int for AI_LLM_MAX_RETRIES=%r; using default 0", raw)
        return 0


def _build_httpx_timeout(timeout_seconds: float) -> httpx.Timeout:
    t = max(1.0, float(timeout_seconds))
    return httpx.Timeout(
        connect=min(5.0, t),
        read=t,
        write=t,
        pool=min(5.0, t),
    )


def _get_http_client(
    header_name: str,
    header_value: str,
    asynchronous: bool = False,
    timeout_seconds: float | None = None,
    provider_label: str = "unknown",
    role: str = "primary",
) -> httpx.Client | httpx.AsyncClient:
    """Return a reusable HTTPX client with explicit timeout, retries=0, and wire-level metrics."""

    effective_timeout = (
        default_llm_timeout_seconds()
        if timeout_seconds is None
        else max(1.0, float(timeout_seconds))
    )
    key = (
        header_name,
        header_value,
        "async" if asynchronous else "sync",
        effective_timeout,
        provider_label,
        role,
    )

    with _http_clients_lock:
        client = _http_clients.get(key)

        if client is None:
            auth = LLMAuth(header_name, header_value)
            timeout = _build_httpx_timeout(effective_timeout)

            if asynchronous:
                transport = _ObservedAsyncHTTPTransport(
                    httpx.AsyncHTTPTransport(retries=0),
                    kind="llm",
                    provider=provider_label,
                    role=role,
                )
                client = httpx.AsyncClient(
                    auth=auth,
                    trust_env=True,
                    timeout=timeout,
                    transport=transport,
                )
            else:
                transport = _ObservedHTTPTransport(
                    httpx.HTTPTransport(retries=0),
                    kind="llm",
                    provider=provider_label,
                    role=role,
                )
                client = httpx.Client(
                    auth=auth,
                    trust_env=True,
                    timeout=timeout,
                    transport=transport,
                )

            _http_clients[key] = client

        return client


async def close_llm_http_clients() -> None:
    """Close all shared LLM HTTP clients during application shutdown."""

    with _http_clients_lock:
        clients = list(_http_clients.values())
        _http_clients.clear()

    for client in clients:
        if isinstance(client, httpx.AsyncClient):
            await client.aclose()
        else:
            client.close()


def _build_auth_headers(
    auth_header: str,
    api_token: str,
) -> dict[str, str]:
    """Build and validate the configured authentication header."""

    auth_header = (auth_header or "Authorization: Bearer").strip()

    if ":" in auth_header:
        header_name, scheme = auth_header.split(":", 1)
        header_name = header_name.strip()
        scheme = scheme.strip()
    else:
        header_name = auth_header
        scheme = ""

    if not re.fullmatch(
        r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",
        header_name,
    ):
        raise ValueError("Invalid authentication header name.")

    if any(char in scheme or char in api_token for char in "\r\n"):
        raise ValueError("Invalid authentication header value.")

    header_value = f"{scheme} {api_token}" if scheme else api_token

    return {header_name: header_value}


def _record_failover_metric(
    kind: str,
    from_provider: str,
    to_provider: str,
    reason: str,
) -> None:
    record_failover_hop(
        kind=kind,
        from_provider=from_provider,
        to_provider=to_provider,
        reason=reason,
    )


def _record_breaker_trip_metric(kind: str, provider: str) -> None:
    # Trip increments are emitted by the ordered resilience observer callback
    # on authoritative transitions into OPEN (no duplicate increments here).
    return None


def _provider_label(config: dict[str, Any]) -> str:
    provider = str(config.get("provider") or "unknown").strip().lower()
    model = str(config.get("model") or "unknown").strip()
    return f"{provider}:{model}"


def _build_legacy_llmfoundry_config() -> dict[str, Any] | None:
    token = os.getenv("LLMFOUNDRY_TOKEN")
    project = os.getenv("PROJECT_NAME")
    if not token or not project:
        return None
    return {
        "provider": "llmfoundry",
        "model": MODEL,
        "api_token": f"{token}:{project}",
        "base_url": BASE_URL,
        "temperature": 0,
        "auth_header": "Authorization: Bearer",
        "_legacy": True,
    }


def _load_env_llm_fallbacks() -> list[dict[str, Any]]:
    raw = (os.getenv("LLM_FALLBACK_PROVIDERS_JSON") or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.warning("Invalid LLM_FALLBACK_PROVIDERS_JSON: %s", exc)
        return []
    if not isinstance(parsed, list):
        logger.warning("LLM_FALLBACK_PROVIDERS_JSON must be a JSON list.")
        return []

    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(parsed):
        if not isinstance(entry, dict):
            logger.warning("Skipping non-object fallback LLM entry at index %d.", idx)
            continue
        api_token = str(entry.get("api_token") or "").strip()
        token_env = str(entry.get("api_token_env") or "").strip()
        if not api_token and token_env:
            api_token = (os.getenv(token_env) or "").strip()
        if not api_token:
            logger.warning("Skipping fallback LLM entry %d: missing API token.", idx)
            continue
        model = str(entry.get("model") or "").strip()
        if not model:
            logger.warning("Skipping fallback LLM entry %d: missing model.", idx)
            continue
        provider = str(entry.get("provider") or "custom").strip().lower()
        base_url = str(entry.get("base_url") or "").strip() or None
        if provider == "custom" and not base_url:
            logger.warning("Skipping fallback LLM entry %d: custom provider requires base_url.", idx)
            continue
        out.append(
            {
                "provider": provider,
                "model": model,
                "api_token": api_token,
                "base_url": base_url,
                "temperature": float(entry.get("temperature", 0)),
                "auth_header": str(entry.get("auth_header") or "Authorization: Bearer"),
            }
        )
    return out


def _is_same_llm_target(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return (
        str(a.get("base_url") or "").rstrip("/").lower()
        == str(b.get("base_url") or "").rstrip("/").lower()
        and str(a.get("model") or "").strip()
        == str(b.get("model") or "").strip()
    )


def _build_chat_model_from_config(
    config: dict[str, Any],
    *,
    timeout: float | None = None,
    max_retries: int | None = None,
    role: str = "primary",
) -> ChatOpenAI:
    provider = config["provider"]
    model = config["model"]
    api_token = config["api_token"]
    base_url = config.get("base_url")
    temperature = config.get("temperature", 0)

    if not api_token:
        raise ValueError("The active Master LLM configuration has no API token.")

    if provider == "custom" and not base_url:
        raise ValueError("A base URL is required for the custom provider.")

    metrics_callback = LLMMetricsCallback(model_name=model)

    effective_timeout = (
        default_llm_timeout_seconds()
        if timeout is None
        else max(1.0, float(timeout))
    )
    effective_max_retries = (
        default_llm_max_retries()
        if max_retries is None
        else max(0, int(max_retries))
    )

    obs_provider = "legacy_llmfoundry" if config.get("_legacy") else str(config.get("provider") or "unknown")
    auth_header = config.get("auth_header", "Authorization: Bearer")
    auth_headers = _build_auth_headers(auth_header, api_token)
    header_name, header_value = next(iter(auth_headers.items()))

    if config.get("_legacy"):
        return ChatOpenAI(
            model=model,
            base_url=base_url,
            api_key=api_token,
            temperature=temperature,
            timeout=effective_timeout,
            max_retries=effective_max_retries,
            callbacks=[metrics_callback],
            http_client=_get_http_client(
                header_name,
                header_value,
                timeout_seconds=effective_timeout,
                provider_label=obs_provider,
                role=role,
            ),
            http_async_client=_get_http_client(
                header_name,
                header_value,
                asynchronous=True,
                timeout_seconds=effective_timeout,
                provider_label=obs_provider,
                role=role,
            ),
        )

    model_kwargs: dict[str, Any] = {
        "model": model,
        "api_key": api_token,
        "temperature": temperature,
        "timeout": effective_timeout,
        "max_retries": effective_max_retries,
        "callbacks": [metrics_callback],
        "http_client": _get_http_client(
            header_name,
            header_value,
            timeout_seconds=effective_timeout,
            provider_label=obs_provider,
            role=role,
        ),
        "http_async_client": _get_http_client(
            header_name,
            header_value,
            asynchronous=True,
            timeout_seconds=effective_timeout,
            provider_label=obs_provider,
            role=role,
        ),
    }

    if base_url:
        model_kwargs["base_url"] = base_url

    return ChatOpenAI(**model_kwargs)


class FailoverChatModel:
    """Chat-model wrapper providing ordered failover and token-owned circuit breaking."""

    def __init__(self, targets: list[tuple[str, Any]]):
        if not targets:
            raise ValueError("FailoverChatModel requires at least one target.")
        self._targets = targets
        primary_model = targets[0][1]
        self.model = getattr(primary_model, "model", targets[0][0])
        self.model_name = getattr(primary_model, "model_name", self.model)

    def _acquire_candidates(self) -> list[tuple[int, str, Any, Any, Any]]:
        candidates: list[tuple[int, str, Any, Any, Any]] = []
        entries: list[tuple[str, Any]] = []
        for idx, (label, model) in enumerate(self._targets):
            breaker = get_circuit_breaker("llm", label)
            entries.append((label, breaker))
            lease = breaker.acquire_request()
            if lease.allowed:
                candidates.append((idx, label, model, breaker, lease))
        if not candidates:
            raise build_all_providers_open_error("llm", entries)
        return candidates

    def _handle_retryable_failure(
        self,
        label: str,
        exc: BaseException,
        breaker: Any,
        lease: Any,
        candidates: list[tuple[int, str, Any, Any, Any]],
        pos: int,
    ) -> None:
        if breaker.record_failure(token=lease.token):
            logger.warning("LLM circuit breaker opened for provider '%s'.", label)
            _record_breaker_trip_metric("llm", label)
        if pos + 1 < len(candidates):
            next_label = candidates[pos + 1][1]
            reason = classify_error_reason(exc)
            logger.warning(
                "LLM provider '%s' failed (%s); failing over to '%s'.",
                label,
                reason,
                next_label,
            )
            _record_failover_metric("llm", label, next_label, reason)

    def invoke(self, input_data: Any, config: Any = None, **kwargs: Any) -> Any:
        logical_outcome: str | None = None
        candidates: list[tuple[int, str, Any, Any, Any]] = []
        last_exc: BaseException | None = None
        selected_pos: int | None = None
        try:
            candidates = self._acquire_candidates()
            for pos, (orig_idx, label, model, breaker, lease) in enumerate(candidates):
                selected_pos = pos
                try:
                    sanitized_input, _ = apply_egress_policy(input_data, kind="llm", provider=label)
                    result = (
                        model.invoke(sanitized_input, config=config, **kwargs)
                        if config is not None
                        else model.invoke(sanitized_input, **kwargs)
                    )
                except Exception as exc:
                    if not is_retryable_provider_error(exc):
                        breaker.release_probe(lease.token)
                        logical_outcome = "non_retryable_failure"
                        raise
                    last_exc = exc
                    self._handle_retryable_failure(label, exc, breaker, lease, candidates, pos)
                else:
                    breaker.record_success(token=lease.token)
                    logical_outcome = "primary_success" if orig_idx == 0 else "fallback_success"
                    return result
                finally:
                    breaker.release_probe(lease.token)
            logical_outcome = "all_failed"
            assert last_exc is not None
            raise last_exc
        except AllProvidersOpenError:
            logical_outcome = "all_providers_open"
            raise
        except asyncio.CancelledError:
            logical_outcome = "cancelled"
            raise
        except Exception:
            if logical_outcome is None:
                logical_outcome = "internal_error"
            raise
        finally:
            start_release = 0 if selected_pos is None else selected_pos + 1
            for _idx, _label, _model, breaker, lease in candidates[start_release:]:
                breaker.release_probe(lease.token)
            if logical_outcome is None:
                logical_outcome = "internal_error"
            record_logical_outcome(kind="llm", outcome=logical_outcome)

    async def ainvoke(self, input_data: Any, config: Any = None, **kwargs: Any) -> Any:
        logical_outcome: str | None = None
        candidates: list[tuple[int, str, Any, Any, Any]] = []
        last_exc: BaseException | None = None
        selected_pos: int | None = None
        try:
            candidates = self._acquire_candidates()
            for pos, (orig_idx, label, model, breaker, lease) in enumerate(candidates):
                selected_pos = pos
                try:
                    sanitized_input, _ = apply_egress_policy(input_data, kind="llm", provider=label)
                    result = await (
                        model.ainvoke(sanitized_input, config=config, **kwargs)
                        if config is not None
                        else model.ainvoke(sanitized_input, **kwargs)
                    )
                except Exception as exc:
                    if not is_retryable_provider_error(exc):
                        breaker.release_probe(lease.token)
                        logical_outcome = "non_retryable_failure"
                        raise
                    last_exc = exc
                    self._handle_retryable_failure(label, exc, breaker, lease, candidates, pos)
                else:
                    breaker.record_success(token=lease.token)
                    logical_outcome = "primary_success" if orig_idx == 0 else "fallback_success"
                    return result
                finally:
                    breaker.release_probe(lease.token)
            logical_outcome = "all_failed"
            assert last_exc is not None
            raise last_exc
        except AllProvidersOpenError:
            logical_outcome = "all_providers_open"
            raise
        except asyncio.CancelledError:
            logical_outcome = "cancelled"
            raise
        except Exception:
            if logical_outcome is None:
                logical_outcome = "internal_error"
            raise
        finally:
            start_release = 0 if selected_pos is None else selected_pos + 1
            for _idx, _label, _model, breaker, lease in candidates[start_release:]:
                breaker.release_probe(lease.token)
            if logical_outcome is None:
                logical_outcome = "internal_error"
            record_logical_outcome(kind="llm", outcome=logical_outcome)

    def bind_tools(self, tools: Any, **kwargs: Any) -> "FailoverChatModel":
        return FailoverChatModel(
            [(label, model.bind_tools(tools, **kwargs)) for label, model in self._targets]
        )

    def with_structured_output(self, schema: Any, **kwargs: Any) -> "FailoverChatModel":
        return FailoverChatModel(
            [(label, model.with_structured_output(schema, **kwargs)) for label, model in self._targets]
        )


class _EgressGuardedChatModel:
    """Thin proxy enforcing outbound egress policy on primary-only chat models."""

    def __init__(self, model: Any, provider_label: str) -> None:
        self._model = model
        self._provider_label = provider_label

    def invoke(self, input_data: Any, config: Any = None, **kwargs: Any) -> Any:
        sanitized_input, _ = apply_egress_policy(
            input_data, kind="llm", provider=self._provider_label
        )
        if config is not None:
            return self._model.invoke(sanitized_input, config=config, **kwargs)
        return self._model.invoke(sanitized_input, **kwargs)

    async def ainvoke(self, input_data: Any, config: Any = None, **kwargs: Any) -> Any:
        sanitized_input, _ = apply_egress_policy(
            input_data, kind="llm", provider=self._provider_label
        )
        if config is not None:
            return await self._model.ainvoke(sanitized_input, config=config, **kwargs)
        return await self._model.ainvoke(sanitized_input, **kwargs)

    def bind_tools(self, tools: Any, **kwargs: Any) -> "_EgressGuardedChatModel":
        return _EgressGuardedChatModel(
            self._model.bind_tools(tools, **kwargs), self._provider_label
        )

    def with_structured_output(self, schema: Any, **kwargs: Any) -> "_EgressGuardedChatModel":
        return _EgressGuardedChatModel(
            self._model.with_structured_output(schema, **kwargs), self._provider_label
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._model, name)


def get_chat_model() -> ChatOpenAI | FailoverChatModel:
    """Build the LangChain chat model from the active Master LLM config.

    When Option A fallback providers are configured (``LLM_FALLBACK_PROVIDERS_JSON``
    and/or legacy ``LLMFOUNDRY_TOKEN``+``PROJECT_NAME`` alongside a DB config),
    returns a ``FailoverChatModel`` with per-provider circuit breaking for HTTP
    429/5xx and timeout/connection errors.
    """

    from app.llm.config_service import get_active_llm_config

    config = get_active_llm_config()
    legacy_cfg = _build_legacy_llmfoundry_config()

    if config:
        primary_cfg = config
    elif legacy_cfg:
        primary_cfg = legacy_cfg
    else:
        token = os.getenv("LLMFOUNDRY_TOKEN")
        if not token:
            raise ValueError(
                "No Master LLM configuration exists and "
                "LLMFOUNDRY_TOKEN is not configured."
            )
        raise ValueError("PROJECT_NAME is not configured.")

    fallback_cfgs: list[dict[str, Any]] = []
    for candidate in _load_env_llm_fallbacks():
        if not _is_same_llm_target(primary_cfg, candidate) and all(
            not _is_same_llm_target(existing, candidate) for existing in fallback_cfgs
        ):
            fallback_cfgs.append(candidate)

    if config and legacy_cfg and not _is_same_llm_target(primary_cfg, legacy_cfg):
        if all(not _is_same_llm_target(existing, legacy_cfg) for existing in fallback_cfgs):
            fallback_cfgs.append(legacy_cfg)

    timeout_seconds = default_llm_timeout_seconds()
    max_retries = default_llm_max_retries()
    primary_model = _build_chat_model_from_config(
        primary_cfg,
        timeout=timeout_seconds,
        max_retries=max_retries,
        role="primary",
    )

    if not fallback_cfgs:
        return _EgressGuardedChatModel(primary_model, _provider_label(primary_cfg))

    targets: list[tuple[str, Any]] = [(_provider_label(primary_cfg), primary_model)]
    for fb_cfg in fallback_cfgs:
        try:
            targets.append(
                (
                    _provider_label(fb_cfg),
                    _build_chat_model_from_config(
                        fb_cfg,
                        timeout=timeout_seconds,
                        max_retries=max_retries,
                        role="fallback",
                    ),
                )
            )
        except Exception as exc:
            logger.warning(
                "Skipping invalid fallback LLM provider '%s': %s",
                _provider_label(fb_cfg),
                exc,
            )

    if len(targets) == 1:
        return _EgressGuardedChatModel(primary_model, _provider_label(primary_cfg))
    return FailoverChatModel(targets)


def get_llm_response(message: str) -> str:
    """Generate a text response using the active Master LLM."""

    llm = get_chat_model()
    response = llm.invoke(message)
    return response.content
