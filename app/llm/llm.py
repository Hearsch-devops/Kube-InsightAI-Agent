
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
from app.monitoring.llm_metrics import (
    LLM_REQUESTS,
    LLM_INPUT_TOKENS,
    LLM_OUTPUT_TOKENS,
    LLM_TOKEN_USAGE_UNAVAILABLE,
    LLM_REQUEST_DURATION,
)

load_dotenv()

#BASE_URL = "https://llmfoundry.straive.com/gemini/v1beta/openai"
#MODEL = "models/gemini-2.5-flash"

BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
MODEL = "models/gemini-2.5-flash"


_http_clients: dict[tuple[str, str], httpx.Client | httpx.AsyncClient] = {}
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


def _get_http_client(
    header_name: str,
    header_value: str,
    asynchronous: bool = False,
) -> httpx.Client | httpx.AsyncClient:
    """Return a reusable HTTPX client for the configured authentication."""

    key = (header_name, header_value, "async" if asynchronous else "sync")

    with _http_clients_lock:
        client = _http_clients.get(key)

        if client is None:
            auth = LLMAuth(header_name, header_value)

            if asynchronous:
                client = httpx.AsyncClient(
                    auth=auth,
                    trust_env=True,
                )
            else:
                client = httpx.Client(
                    auth=auth,
                    trust_env=True,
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


def get_chat_model() -> ChatOpenAI:
    """Build the LangChain chat model from the active Master LLM config."""

    from app.llm.config_service import get_active_llm_config

    config = get_active_llm_config()

    if config:
        provider = config["provider"]
        model = config["model"]
        api_token = config["api_token"]
        base_url = config["base_url"]
        temperature = config["temperature"]

        if not api_token:
            raise ValueError(
                "The active Master LLM configuration has no API token."
            )

        if provider == "custom" and not base_url:
            raise ValueError(
                "A base URL is required for the custom provider."
            )

        auth_header = config.get(
            "auth_header",
            "Authorization: Bearer",
        )

        auth_headers = _build_auth_headers(auth_header, api_token)
        header_name, header_value = next(iter(auth_headers.items()))

        metrics_callback = LLMMetricsCallback(model_name=model)

        model_kwargs = {
            "model": model,
            "api_key": api_token,
            "temperature": temperature,
            "callbacks": [metrics_callback],
            "http_client": _get_http_client(
                header_name,
                header_value,
            ),
            "http_async_client": _get_http_client(
                header_name,
                header_value,
                asynchronous=True,
            ),
        }

        if base_url:
            model_kwargs["base_url"] = base_url

        return ChatOpenAI(**model_kwargs)

    # Backward-compatible Gemini/LLMFoundry fallback.
    token = os.getenv("LLMFOUNDRY_TOKEN")
    project = os.getenv("PROJECT_NAME")

    if not token:
        raise ValueError(
            "No Master LLM configuration exists and "
            "LLMFOUNDRY_TOKEN is not configured."
        )

    if not project:
        raise ValueError("PROJECT_NAME is not configured.")

    metrics_callback = LLMMetricsCallback(model_name=MODEL)

    return ChatOpenAI(
        model=MODEL,
        base_url=BASE_URL,
        api_key=f"{token}:{project}",
        temperature=0,
        callbacks=[metrics_callback],
    )


def get_llm_response(message: str) -> str:
    """Generate a text response using the active Master LLM."""

    llm = get_chat_model()
    response = llm.invoke(message)
    return response.content
