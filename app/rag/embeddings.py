"""Production Gemini embeddings client integrated with centralized LLM config."""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx
from langchain_core.embeddings import Embeddings

from app.llm.config_service import (
    EMBEDDING_COMPATIBLE_PROVIDERS,
    LLMConfigError,
    get_active_embedding_config,
)

logger = logging.getLogger(__name__)

DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent"
DEFAULT_EMBEDDING_MODEL = "models/gemini-embedding-001"

#DEFAULT_BASE_URL = "https://llmfoundry.straive.com/gemini/v1beta/openai"
#DEFAULT_EMBEDDING_MODEL = "models/gemini-embedding-001"
BASE_URL = DEFAULT_BASE_URL
EMBEDDING_MODEL = DEFAULT_EMBEDDING_MODEL

MAX_RETRIES = 4
REQUEST_TIMEOUT = 180


def _resolve_embedding_settings(
    *,
    api_token: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    auth_header: str | None = None,
    provider: str | None = None,
) -> dict[str, Any]:
    """Resolve and validate embedding configuration dynamically via config_service."""
    cfg = get_active_embedding_config() or {}
    resolved_provider = (provider or cfg.get("provider") or "gemini").strip().lower()
    if resolved_provider not in EMBEDDING_COMPATIBLE_PROVIDERS:
        raise LLMConfigError(
            f"Embedding provider '{resolved_provider}' is not compatible "
            "with OpenAI-compatible embeddings."
        )

    resolved_token = api_token or cfg.get("api_token") or ""
    resolved_base_url = (base_url or cfg.get("base_url") or DEFAULT_BASE_URL).rstrip("/")
    resolved_model = model or cfg.get("model") or DEFAULT_EMBEDDING_MODEL
    resolved_auth_header = auth_header or cfg.get("auth_header") or "Authorization: Bearer"
    return {
        "provider": resolved_provider,
        "api_token": resolved_token,
        "base_url": resolved_base_url,
        "model": resolved_model,
        "auth_header": resolved_auth_header,
    }


def _build_auth_headers(api_token: str, auth_header: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    header_spec = (auth_header or "Authorization: Bearer").strip()
    if ":" in header_spec:
        name, scheme = header_spec.split(":", 1)
        name = name.strip()
        scheme = scheme.strip()
        headers[name] = f"{scheme} {api_token}".strip() if scheme else api_token
    else:
        headers[header_spec] = api_token
    return headers


class GeminiEmbeddings(Embeddings):
    """OpenAI-compatible Gemini embeddings client with lazy config resolution."""

    def __init__(
        self,
        *,
        api_token: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        auth_header: str | None = None,
        provider: str | None = None,
        max_retries: int = MAX_RETRIES,
        request_timeout: int = REQUEST_TIMEOUT,
    ) -> None:
        self._api_token = api_token
        self._base_url = base_url
        self._model = model
        self._auth_header = auth_header
        self._provider = provider
        self.max_retries = max_retries
        self.request_timeout = request_timeout

    def get_resolved_config(self) -> dict[str, Any]:
        """Return resolved and provider-validated embedding configuration."""
        return _resolve_embedding_settings(
            api_token=self._api_token,
            base_url=self._base_url,
            model=self._model,
            auth_header=self._auth_header,
            provider=self._provider,
        )

    @property
    def model_name(self) -> str:
        settings = self.get_resolved_config()
        return str(settings["model"])

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        settings = self.get_resolved_config()
        token = settings["api_token"]
        if not token:
            raise ValueError(
                "Embedding API token is not configured in LLM config or environment."
            )

        headers = _build_auth_headers(token, settings["auth_header"])
        endpoint = f"{settings['base_url']}/embeddings"
        model = settings["model"]

        for attempt in range(1, self.max_retries + 1):
            try:
                with httpx.Client(timeout=self.request_timeout) as client:
                    response = client.post(
                        endpoint,
                        headers=headers,
                        json={
                            "model": model,
                            "input": texts,
                        },
                    )

                response.raise_for_status()
                data = response.json()

                embeddings = [item["embedding"] for item in data["data"]]

                if len(embeddings) != len(texts):
                    raise ValueError(
                        f"Expected {len(texts)} embeddings, "
                        f"received {len(embeddings)}"
                    )

                return embeddings

            except (
                httpx.TimeoutException,
                httpx.NetworkError,
                httpx.HTTPStatusError,
            ) as exc:
                if attempt == self.max_retries:
                    raise RuntimeError(
                        f"Embedding request failed after {self.max_retries} attempts"
                    ) from exc

                wait_seconds = 2 ** attempt
                logger.warning(
                    "Embedding request failed (attempt %d/%d): %s; retrying in %ds",
                    attempt,
                    self.max_retries,
                    type(exc).__name__,
                    wait_seconds,
                )
                time.sleep(wait_seconds)

        raise RuntimeError("Embedding request failed unexpectedly.")

    def embed_query(self, text: str) -> list[float]:
        return self.embed_documents([text])[0]
