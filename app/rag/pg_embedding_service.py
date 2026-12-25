"""Dedicated PostgreSQL-backed embedding provider & client service (Layer 2).

Uses ``llm_provider_configs`` exclusively (scoped to ``purpose='embedding'``).
Existing ``llm_config`` remains authoritative for chat configuration and is
NEVER read, modified, or migrated here.

Concrete Embedding Model & Dimension Decision:
  - Recommended default: Google Gemini ``models/gemini-embedding-001`` with
    ``outputDimensionality=768`` (cosine distance).
  - Why 768 instead of default 3,072?
      1. Standard ``pgvector`` ``vector`` HNSW indexes are capped at 2,000
         dimensions; 768 fits comfortably inside standard ``vector(768)`` HNSW.
      2. 4x lower storage/RAM and faster ANN queries than 3,072-dim vectors.
      3. Preserves API compatibility with the existing OpenAI-compatible Gemini
         endpoint already referenced in ``app/rag/embeddings.py``.
      4. If a deployment explicitly locks ``3072``, use the ``halfvec(3072)``
         HNSW index template documented in the provisioning runbook (requires
         ``pgvector >= 0.7`` on PostgreSQL 17).
"""

from __future__ import annotations

import json
import logging
import math
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from app.rag.security import sanitize_error_message

logger = logging.getLogger(__name__)

RECOMMENDED_EMBEDDING_PROVIDER = "gemini"
RECOMMENDED_EMBEDDING_MODEL = "models/gemini-embedding-001"
RECOMMENDED_EMBEDDING_DIMENSIONS = 768
RECOMMENDED_DISTANCE_METRIC = "cosine"
SUPPORTED_PROVIDER_TYPES = frozenset({"gemini", "openai", "openai_compatible"})

DEFAULT_MAX_RETRIES = 3
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_BACKOFF_SECONDS = 0.5
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


class EmbeddingServiceError(RuntimeError):
    """Safe, credential-free error raised for embedding provider or config failures."""


@dataclass(frozen=True)
class EmbeddingModelDecision:
    provider_type: str = RECOMMENDED_EMBEDDING_PROVIDER
    model_id: str = RECOMMENDED_EMBEDDING_MODEL
    dimensions: int = RECOMMENDED_EMBEDDING_DIMENSIONS
    distance_metric: str = RECOMMENDED_DISTANCE_METRIC
    index_strategy: str = "hnsw_vector_cosine_ops"


def _build_auth_headers(api_token: str, auth_header: str) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    spec = (auth_header or "Authorization: Bearer").strip()
    if ":" in spec:
        name, scheme = spec.split(":", 1)
        name, scheme = name.strip(), scheme.strip()
        headers[name] = f"{scheme} {api_token}".strip() if scheme else api_token
    else:
        headers[spec] = api_token
    return headers


def validate_embedding_vector(
    vector: Any,
    *,
    expected_dimensions: int,
    label: str = "embedding",
) -> list[float]:
    """Validate shape, numeric finiteness, and exact dimensionality of one vector."""
    if not isinstance(vector, (list, tuple)):
        raise EmbeddingServiceError(f"Invalid {label}: expected list of floats.")
    if len(vector) != expected_dimensions:
        raise EmbeddingServiceError(
            f"Embedding dimension mismatch for {label}: expected {expected_dimensions}, "
            f"got {len(vector)}."
        )
    out: list[float] = []
    for val in vector:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise EmbeddingServiceError(f"Invalid non-numeric component in {label}.")
        fval = float(val)
        if not math.isfinite(fval):
            raise EmbeddingServiceError(f"Non-finite value (NaN/Inf) in {label}.")
        out.append(fval)
    return out


def validate_embedding_response_payload(
    payload: dict[str, Any],
    *,
    expected_count: int,
    expected_dimensions: int,
    expected_model: str | None = None,
) -> list[list[float]]:
    """Validate OpenAI-compatible ``/embeddings`` response shape, model, and dims."""
    if not isinstance(payload, dict):
        raise EmbeddingServiceError("Malformed embedding response payload.")

    resp_model = payload.get("model")
    if expected_model and resp_model and str(resp_model) != expected_model:
        # Allow suffix match (e.g. 'gemini-embedding-001' vs 'models/gemini-embedding-001')
        if str(resp_model).split("/")[-1] != expected_model.split("/")[-1]:
            raise EmbeddingServiceError(
                f"Embedding model mismatch: expected '{expected_model}', got '{resp_model}'."
            )

    items = payload.get("data")
    if not isinstance(items, list) or len(items) != expected_count:
        got = len(items) if isinstance(items, list) else type(items).__name__
        raise EmbeddingServiceError(
            f"Embedding batch size mismatch: expected {expected_count}, got {got}."
        )

    # Sort by index when provided so order always matches input texts.
    ordered = sorted(
        enumerate(items),
        key=lambda pair: pair[1].get("index", pair[0]) if isinstance(pair[1], dict) else pair[0],
    )
    vectors: list[list[float]] = []
    for idx, item in ordered:
        if not isinstance(item, dict) or "embedding" not in item:
            raise EmbeddingServiceError(f"Missing 'embedding' field at index {idx}.")
        vectors.append(
            validate_embedding_vector(
                item["embedding"],
                expected_dimensions=expected_dimensions,
                label=f"batch[{idx}]",
            )
        )
    return vectors


def select_default_embedding_config_dict(configs: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Deterministically select the single enabled default embedding configuration.

    Raises ``EmbeddingServiceError`` if multiple rows are marked default.
    """
    candidates = [
        c
        for c in configs
        if c.get("purpose", "embedding") == "embedding"
        and bool(c.get("enabled"))
        and bool(c.get("is_default"))
    ]
    if len(candidates) > 1:
        raise EmbeddingServiceError(
            "Multiple enabled default embedding configurations detected; refusing arbitrary selection."
        )
    return candidates[0] if candidates else None


class EmbeddingProviderClient:
    """HTTP client for OpenAI-compatible ``/embeddings`` endpoints with retries & validation."""

    def __init__(
        self,
        *,
        provider_type: str,
        model_id: str,
        dimensions: int,
        api_endpoint: str,
        api_token: str,
        auth_header: str = "Authorization: Bearer",
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
        http_post: Callable[..., Any] | None = None,
    ) -> None:
        ptype = (provider_type or "").strip().lower()
        if ptype not in SUPPORTED_PROVIDER_TYPES:
            raise EmbeddingServiceError(f"Unsupported embedding provider type '{ptype}'.")
        if not model_id or not model_id.strip():
            raise EmbeddingServiceError("Embedding model_id is required.")
        if dimensions <= 0:
            raise EmbeddingServiceError("Embedding dimensions must be positive.")
        if not api_endpoint or not api_endpoint.strip():
            raise EmbeddingServiceError("Embedding api_endpoint is required.")
        if not api_token:
            raise EmbeddingServiceError("Embedding API credential is not configured.")

        self.provider_type = ptype
        self.model_id = model_id.strip()
        self.dimensions = int(dimensions)
        self.api_endpoint = api_endpoint.rstrip("/")
        self._api_token = api_token
        self.auth_header = auth_header
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(0, int(max_retries))
        self.backoff_seconds = max(0.0, float(backoff_seconds))
        self._http_post = http_post

    def _post_json(self, url: str, headers: dict[str, str], body: dict[str, Any]) -> Any:
        if self._http_post is not None:
            return self._http_post(url, headers=headers, json=body, timeout=self.timeout_seconds)
        import httpx  # lazy import so offline tests need zero httpx overhead

        return httpx.post(url, headers=headers, json=body, timeout=self.timeout_seconds)

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []

        url = (
            self.api_endpoint
            if self.api_endpoint.endswith("/embeddings")
            else f"{self.api_endpoint}/embeddings"
        )
        headers = _build_auth_headers(self._api_token, self.auth_header)
        body: dict[str, Any] = {
            "model": self.model_id,
            "input": texts,
            "dimensions": self.dimensions,
        }

        last_err: str = "unknown error"
        for attempt in range(self.max_retries + 1):
            try:
                resp = self._post_json(url, headers, body)
                status_code = getattr(resp, "status_code", 200)
                if status_code in RETRYABLE_STATUS_CODES:
                    last_err = f"HTTP {status_code} from embedding provider"
                    if attempt < self.max_retries:
                        time.sleep(self.backoff_seconds * (2 ** attempt))
                        continue
                    raise EmbeddingServiceError(last_err)
                if status_code >= 400:
                    raise EmbeddingServiceError(
                        f"Embedding provider rejected request (HTTP {status_code})."
                    )
                payload = resp.json()
                return validate_embedding_response_payload(
                    payload,
                    expected_count=len(texts),
                    expected_dimensions=self.dimensions,
                    expected_model=self.model_id,
                )
            except EmbeddingServiceError:
                raise
            except Exception as exc:
                last_err = sanitize_error_message(exc)
                if attempt < self.max_retries:
                    time.sleep(self.backoff_seconds * (2 ** attempt))
                    continue
                raise EmbeddingServiceError(
                    f"Embedding provider request failed after {self.max_retries + 1} attempts: {last_err}"
                ) from None

        raise EmbeddingServiceError(f"Embedding provider request failed: {last_err}")

    def embed_query(self, query: str) -> list[float]:
        if not query or not query.strip():
            raise EmbeddingServiceError("Query text cannot be empty.")
        return self.embed_texts([query.strip()])[0]


def get_default_embedding_config_row(db: Any) -> Any:
    """Query PostgreSQL for the single enabled default embedding provider row."""
    from sqlalchemy import select
    from app.rag_models import LLMProviderConfig

    rows = (
        db.execute(
            select(LLMProviderConfig).where(
                LLMProviderConfig.purpose == "embedding",
                LLMProviderConfig.enabled.is_(True),
                LLMProviderConfig.is_default.is_(True),
            )
        )
        .scalars()
        .all()
    )
    if len(rows) > 1:
        raise EmbeddingServiceError(
            "Multiple default embedding provider configs exist; database constraint violation."
        )
    if not rows:
        raise EmbeddingServiceError("No enabled default embedding provider is configured.")
    return rows[0]


def save_embedding_provider_config(
    db: Any,
    *,
    provider_name: str,
    provider_type: str,
    embedding_model_id: str,
    embedding_dimensions: int,
    api_endpoint: str,
    api_token: str | None = None,
    auth_header: str = "Authorization: Bearer",
    enabled: bool = True,
    is_default: bool = False,
    config_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create or update an embedding-only config reusing ``app.llm.crypto``."""
    from sqlalchemy import select, update
    from app.llm.crypto import encrypt_api_token
    from app.rag_models import LLMProviderConfig
    from app.rag.security import redact_dict_secrets

    name = (provider_name or "").strip()
    ptype = (provider_type or "").strip().lower()
    model_id = (embedding_model_id or "").strip()
    endpoint = (api_endpoint or "").strip()
    if not name or not model_id or not endpoint:
        raise EmbeddingServiceError(
            "provider_name, embedding_model_id, and api_endpoint are required."
        )
    if ptype not in SUPPORTED_PROVIDER_TYPES:
        raise EmbeddingServiceError(f"Unsupported embedding provider type '{ptype}'.")
    if int(embedding_dimensions) <= 0:
        raise EmbeddingServiceError("embedding_dimensions must be positive.")

    existing = db.execute(
        select(LLMProviderConfig).where(
            LLMProviderConfig.provider_name == name,
            LLMProviderConfig.purpose == "embedding",
        )
    ).scalar_one_or_none()

    if api_token and api_token.strip():
        encrypted_key = encrypt_api_token(api_token.strip())
    elif existing is not None:
        encrypted_key = existing.encrypted_api_key
    else:
        raise EmbeddingServiceError("API token is required for new embedding provider config.")

    safe_meta = redact_dict_secrets(config_metadata or {})
    if is_default:
        db.execute(
            update(LLMProviderConfig)
            .where(LLMProviderConfig.purpose == "embedding")
            .values(is_default=False)
        )

    if existing is not None:
        existing.provider_type = ptype
        existing.embedding_model_id = model_id
        existing.embedding_dimensions = int(embedding_dimensions)
        existing.api_endpoint = endpoint
        existing.auth_header = auth_header or "Authorization: Bearer"
        existing.encrypted_api_key = encrypted_key
        existing.enabled = bool(enabled)
        existing.is_default = bool(is_default)
        existing.config_metadata = safe_meta
        row = existing
    else:
        row = LLMProviderConfig(
            id=uuid.uuid4(),
            provider_name=name,
            provider_type=ptype,
            purpose="embedding",
            model_id=None,
            embedding_model_id=model_id,
            embedding_dimensions=int(embedding_dimensions),
            api_endpoint=endpoint,
            auth_header=auth_header or "Authorization: Bearer",
            encrypted_api_key=encrypted_key,
            enabled=bool(enabled),
            is_default=bool(is_default),
            config_metadata=safe_meta,
        )
        db.add(row)

    db.commit()
    db.refresh(row)
    return row.to_safe_dict()


def _canonical_model_name(model_id: str) -> str:
    return (model_id or "").strip().split("/")[-1].lower()


def _record_embedding_failover(from_provider: str, to_provider: str, reason: str) -> None:
    try:
        from app.monitoring.llm_metrics import LLM_FAILOVERS

        LLM_FAILOVERS.labels(
            kind="embedding",
            from_provider=from_provider,
            to_provider=to_provider,
            reason=reason,
        ).inc()
    except Exception:
        pass


def _record_embedding_breaker_trip(provider: str) -> None:
    try:
        from app.monitoring.llm_metrics import LLM_CIRCUIT_BREAKER_TRIPS

        LLM_CIRCUIT_BREAKER_TRIPS.labels(kind="embedding", provider=provider).inc()
    except Exception:
        pass


def load_compatible_embedding_fallbacks(
    *,
    primary_model_id: str,
    primary_dimensions: int,
    primary_endpoint: str,
    raw_json: str | None = None,
) -> list[EmbeddingProviderClient]:
    """Load Option A embedding fallback clients that match the primary model and dims.

    Entries with a different canonical ``model_id`` or ``dimensions`` are refused
    to prevent mixing incompatible vector spaces in ``pgvector``.
    """
    raw = (os.getenv("EMBEDDING_FALLBACK_PROVIDERS_JSON") if raw_json is None else raw_json) or ""
    raw = raw.strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.warning("Invalid EMBEDDING_FALLBACK_PROVIDERS_JSON: %s", exc)
        return []
    if not isinstance(parsed, list):
        logger.warning("EMBEDDING_FALLBACK_PROVIDERS_JSON must be a JSON list.")
        return []

    primary_canon = _canonical_model_name(primary_model_id)
    primary_ep = (primary_endpoint or "").rstrip("/").lower()
    seen_endpoints = {primary_ep}
    clients: list[EmbeddingProviderClient] = []

    for idx, entry in enumerate(parsed):
        if not isinstance(entry, dict):
            logger.warning("Skipping non-object embedding fallback entry at index %d.", idx)
            continue
        fb_model = str(entry.get("model_id") or "").strip()
        fb_dims_raw = entry.get("dimensions")
        try:
            fb_dims = int(fb_dims_raw)
        except (TypeError, ValueError):
            logger.warning("Skipping embedding fallback entry %d: invalid dimensions.", idx)
            continue

        if _canonical_model_name(fb_model) != primary_canon or fb_dims != int(primary_dimensions):
            logger.warning(
                "Refusing incompatible embedding fallback entry %d: "
                "expected model=%s dims=%d, got model=%s dims=%d.",
                idx,
                primary_model_id,
                primary_dimensions,
                fb_model,
                fb_dims,
            )
            continue

        endpoint = str(entry.get("api_endpoint") or "").strip()
        ep_norm = endpoint.rstrip("/").lower()
        if not endpoint or ep_norm in seen_endpoints:
            continue

        api_token = str(entry.get("api_token") or "").strip()
        token_env = str(entry.get("api_token_env") or "").strip()
        if not api_token and token_env:
            api_token = (os.getenv(token_env) or "").strip()
        if not api_token:
            logger.warning("Skipping embedding fallback entry %d: missing API token.", idx)
            continue

        try:
            client = EmbeddingProviderClient(
                provider_type=str(entry.get("provider_type") or RECOMMENDED_EMBEDDING_PROVIDER),
                model_id=fb_model,
                dimensions=fb_dims,
                api_endpoint=endpoint,
                api_token=api_token,
                auth_header=str(entry.get("auth_header") or "Authorization: Bearer"),
            )
        except EmbeddingServiceError as exc:
            logger.warning("Skipping invalid embedding fallback entry %d: %s", idx, exc)
            continue

        seen_endpoints.add(ep_norm)
        clients.append(client)

    return clients


class FailoverEmbeddingClient:
    """Ordered embedding client wrapper with circuit breaking and strict vector compatibility."""

    def __init__(self, targets: list[tuple[str, EmbeddingProviderClient]]) -> None:
        if not targets:
            raise EmbeddingServiceError("FailoverEmbeddingClient requires at least one client.")
        primary = targets[0][1]
        for label, client in targets[1:]:
            if _canonical_model_name(client.model_id) != _canonical_model_name(primary.model_id):
                raise EmbeddingServiceError(
                    f"Incompatible fallback embedding model '{client.model_id}' for '{label}'."
                )
            if int(client.dimensions) != int(primary.dimensions):
                raise EmbeddingServiceError(
                    f"Incompatible fallback embedding dimensions {client.dimensions} for '{label}'."
                )

        self._targets = targets
        self.provider_type = primary.provider_type
        self.model_id = primary.model_id
        self.dimensions = primary.dimensions

    def _candidate_indices(self) -> list[int]:
        from app.llm.resilience import get_circuit_breaker

        allowed = [
            idx
            for idx, (label, _client) in enumerate(self._targets)
            if get_circuit_breaker("embedding", label).allow_request()
        ]
        return allowed if allowed else list(range(len(self._targets)))

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []

        from app.llm.resilience import (
            classify_error_reason,
            get_circuit_breaker,
            is_retryable_provider_error,
        )

        candidates = self._candidate_indices()
        last_exc: BaseException | None = None
        for pos, idx in enumerate(candidates):
            label, client = self._targets[idx]
            try:
                vectors = client.embed_texts(texts)
                get_circuit_breaker("embedding", label).record_success()
                return vectors
            except Exception as exc:
                if not is_retryable_provider_error(exc):
                    raise
                last_exc = exc
                breaker = get_circuit_breaker("embedding", label)
                if breaker.record_failure():
                    logger.warning("Embedding circuit breaker opened for provider '%s'.", label)
                    _record_embedding_breaker_trip(label)
                if pos + 1 < len(candidates):
                    next_label = self._targets[candidates[pos + 1]][0]
                    reason = classify_error_reason(exc)
                    logger.warning(
                        "Embedding provider '%s' failed (%s); failing over to '%s'.",
                        label,
                        reason,
                        next_label,
                    )
                    _record_embedding_failover(label, next_label, reason)
        assert last_exc is not None
        raise last_exc

    def embed_query(self, query: str) -> list[float]:
        if not query or not query.strip():
            raise EmbeddingServiceError("Query text cannot be empty.")
        return self.embed_texts([query.strip()])[0]


def build_client_from_db(db: Any) -> EmbeddingProviderClient | FailoverEmbeddingClient:
    """Construct a runtime embedding client from the default DB row.

    When compatible Option A fallbacks are configured via
    ``EMBEDDING_FALLBACK_PROVIDERS_JSON`` (matching model and dimensions),
    wraps primary + fallbacks in ``FailoverEmbeddingClient``.
    """
    from app.llm.crypto import decrypt_api_token

    row = get_default_embedding_config_row(db)
    if not row.embedding_model_id or not row.embedding_dimensions:
        raise EmbeddingServiceError(
            "Default embedding provider config is missing model_id or dimensions."
        )
    token = decrypt_api_token(row.encrypted_api_key)
    primary = EmbeddingProviderClient(
        provider_type=row.provider_type,
        model_id=row.embedding_model_id,
        dimensions=int(row.embedding_dimensions),
        api_endpoint=row.api_endpoint,
        api_token=token,
        auth_header=row.auth_header,
    )
    fallbacks = load_compatible_embedding_fallbacks(
        primary_model_id=row.embedding_model_id,
        primary_dimensions=int(row.embedding_dimensions),
        primary_endpoint=row.api_endpoint,
    )
    if not fallbacks:
        return primary

    targets: list[tuple[str, EmbeddingProviderClient]] = [
        (f"{row.provider_name or row.provider_type}:primary", primary)
    ]
    for idx, fb in enumerate(fallbacks, start=1):
        targets.append((f"{fb.provider_type}:fallback-{idx}", fb))
    return FailoverEmbeddingClient(targets)


def update_embedding_provider_config(
    db: Any,
    *,
    config_id: uuid.UUID,
    provider_name: str,
    provider_type: str,
    embedding_model_id: str,
    embedding_dimensions: int,
    api_endpoint: str,
    api_token: str | None = None,
    auth_header: str = "Authorization: Bearer",
    enabled: bool = True,
    is_default: bool = False,
    config_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Update an existing embedding provider row by ID, preserving the stored key when blank."""
    from sqlalchemy import update
    from app.llm.crypto import encrypt_api_token
    from app.rag_models import LLMProviderConfig

    target = db.get(LLMProviderConfig, config_id)
    if target is None or target.purpose != "embedding":
        raise LookupError("Embedding provider config not found.")

    if is_default:
        db.execute(
            update(LLMProviderConfig)
            .where(LLMProviderConfig.purpose == "embedding", LLMProviderConfig.id != config_id)
            .values(is_default=False)
        )
    target.provider_name = provider_name.strip()
    target.provider_type = provider_type
    target.embedding_model_id = embedding_model_id.strip()
    target.embedding_dimensions = int(embedding_dimensions)
    target.api_endpoint = api_endpoint.strip()
    target.auth_header = (auth_header or "Authorization: Bearer").strip()
    target.enabled = bool(enabled)
    target.is_default = bool(is_default)
    target.config_metadata = dict(config_metadata or {})
    if api_token and api_token.strip():
        target.encrypted_api_key = encrypt_api_token(api_token.strip())
    db.commit()
    db.refresh(target)
    return target.to_safe_dict()
