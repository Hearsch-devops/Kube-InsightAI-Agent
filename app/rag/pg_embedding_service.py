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


def _emit_compat_rejection(reason: str) -> None:
    try:
        from app.monitoring.llm_metrics import record_embedding_compatibility_rejection

        record_embedding_compatibility_rejection(reason)
    except Exception:
        pass


def _emit_provider_request(
    *,
    provider: str,
    role: str,
    outcome: str,
    duration_seconds: float,
) -> None:
    try:
        from app.monitoring.llm_metrics import record_provider_request

        record_provider_request(
            kind="embedding",
            provider=provider,
            role=role,
            outcome=outcome,
            duration_seconds=duration_seconds,
        )
    except Exception:
        pass


def _emit_logical_outcome(outcome: str) -> None:
    try:
        from app.monitoring.llm_metrics import record_logical_outcome

        record_logical_outcome(kind="embedding", outcome=outcome)
    except Exception:
        pass


def _ensure_resilience_observers() -> None:
    try:
        from app.monitoring.llm_metrics import install_resilience_observers

        install_resilience_observers()
    except Exception:
        pass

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

    def __init__(self, message: str, *, retryable: bool | None = None) -> None:
        super().__init__(message)
        self.retryable = retryable


@dataclass(frozen=True)
class EmbeddingSpaceIdentity:
    """Pinned embedding-space identity required before mixing fallback vectors.

    Matching model name strings and dimensions alone do NOT prove identical
    vector spaces. All five fields must be present and match field-for-field.
    """

    provider_model: str
    checkpoint_version: str
    tokenizer_preprocessing: str
    dimensions: int
    normalization: str

    def validate(self, *, label: str = "embedding space identity") -> None:
        for field_name in (
            "provider_model",
            "checkpoint_version",
            "tokenizer_preprocessing",
            "normalization",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise EmbeddingServiceError(
                    f"Missing or invalid '{field_name}' in {label}.",
                    retryable=False,
                )
        if isinstance(self.dimensions, bool) or not isinstance(self.dimensions, int) or self.dimensions <= 0:
            raise EmbeddingServiceError(
                f"Invalid 'dimensions' in {label}.",
                retryable=False,
            )

    def matches(self, other: "EmbeddingSpaceIdentity") -> bool:
        return (
            _canonical_model_name(self.provider_model) == _canonical_model_name(other.provider_model)
            and self.checkpoint_version.strip() == other.checkpoint_version.strip()
            and self.tokenizer_preprocessing.strip() == other.tokenizer_preprocessing.strip()
            and int(self.dimensions) == int(other.dimensions)
            and self.normalization.strip().lower() == other.normalization.strip().lower()
        )


def parse_embedding_space_identity(
    raw: Any,
    *,
    label: str = "embedding_space_identity",
) -> EmbeddingSpaceIdentity:
    """Parse and strictly validate a pinned ``EmbeddingSpaceIdentity`` mapping."""
    if not isinstance(raw, dict):
        raise EmbeddingServiceError(
            f"Missing or invalid {label}: must be a JSON object with pinned provenance.",
            retryable=False,
        )
    dims_raw = raw.get("dimensions")
    if isinstance(dims_raw, bool):
        raise EmbeddingServiceError(
            f"Invalid 'dimensions' in {label}.",
            retryable=False,
        )
    try:
        dims = int(dims_raw)
    except (TypeError, ValueError) as exc:
        raise EmbeddingServiceError(
            f"Invalid 'dimensions' in {label}.",
            retryable=False,
        ) from exc

    identity = EmbeddingSpaceIdentity(
        provider_model=str(raw.get("provider_model") or "").strip(),
        checkpoint_version=str(raw.get("checkpoint_version") or "").strip(),
        tokenizer_preprocessing=str(raw.get("tokenizer_preprocessing") or "").strip(),
        dimensions=dims,
        normalization=str(raw.get("normalization") or "").strip(),
    )
    identity.validate(label=label)
    return identity


def load_primary_embedding_space_identity(
    *,
    raw_json: str | None = None,
) -> EmbeddingSpaceIdentity | None:
    """Load operator-pinned primary embedding-space identity from environment.

    Returns ``None`` only when unset. Raises ``EmbeddingServiceError(retryable=False)``
    if set to invalid JSON or missing any required provenance field.
    """
    raw = (
        os.getenv("EMBEDDING_PRIMARY_SPACE_IDENTITY_JSON")
        if raw_json is None
        else raw_json
    ) or ""
    raw = raw.strip()
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        _emit_compat_rejection("invalid_config")
        raise EmbeddingServiceError(
            "Invalid EMBEDDING_PRIMARY_SPACE_IDENTITY_JSON configuration.",
            retryable=False,
        ) from exc
    return parse_embedding_space_identity(
        parsed,
        label="EMBEDDING_PRIMARY_SPACE_IDENTITY_JSON",
    )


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
        _emit_compat_rejection("invalid_schema")
        raise EmbeddingServiceError(f"Invalid {label}: expected list of floats.", retryable=False)
    if len(vector) != expected_dimensions:
        _emit_compat_rejection("dimension_mismatch")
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
        _emit_compat_rejection("invalid_schema")
        raise EmbeddingServiceError("Malformed embedding response payload.", retryable=False)

    resp_model = payload.get("model")
    if expected_model:
        if resp_model is None or not str(resp_model).strip():
            _emit_compat_rejection("missing_response_model")
            raise EmbeddingServiceError(
                "Embedding response is missing required 'model' field.",
                retryable=False,
            )
        resp_model_str = str(resp_model).strip()
        if resp_model_str != expected_model:
            # Allow suffix match (e.g. 'gemini-embedding-001' vs 'models/gemini-embedding-001')
            if resp_model_str.split("/")[-1] != expected_model.split("/")[-1]:
                _emit_compat_rejection("model_mismatch")
                raise EmbeddingServiceError(
                    f"Embedding model mismatch: expected '{expected_model}', got '{resp_model_str}'.",
                    retryable=False,
                )

    items = payload.get("data")
    if not isinstance(items, list) or len(items) != expected_count:
        got = len(items) if isinstance(items, list) else type(items).__name__
        _emit_compat_rejection("invalid_schema")
        raise EmbeddingServiceError(
            f"Embedding batch size mismatch: expected {expected_count}, got {got}.",
            retryable=False,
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
        space_identity: EmbeddingSpaceIdentity | None = None,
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
        if space_identity is not None:
            space_identity.validate(label="EmbeddingProviderClient.space_identity")
        self._http_post = http_post
        self.space_identity = space_identity
        self._obs_role = "primary"

    def _post_json(self, url: str, headers: dict[str, str], body: dict[str, Any]) -> Any:
        if self._http_post is not None:
            start = time.monotonic()
            outcome = "transport_error"
            try:
                resp = self._http_post(url, headers=headers, json=body, timeout=self.timeout_seconds)
                code = int(getattr(resp, "status_code", 200))
                if 200 <= code <= 299:
                    outcome = "http_2xx"
                elif code == 429:
                    outcome = "http_429"
                elif 500 <= code <= 599:
                    outcome = "http_5xx"
                else:
                    outcome = "http_4xx_other"
                return resp
            except Exception as exc:
                name = type(exc).__name__
                if "Timeout" in name or isinstance(exc, TimeoutError):
                    outcome = "timeout"
                elif "Connect" in name or "Protocol" in name or isinstance(exc, ConnectionError):
                    outcome = "connection_error"
                else:
                    outcome = "transport_error"
                raise
            finally:
                _emit_provider_request(
                    provider=self.provider_type,
                    role=getattr(self, "_obs_role", "primary"),
                    outcome=outcome,
                    duration_seconds=time.monotonic() - start,
                )

        import httpx  # lazy import so offline tests need zero httpx overhead

        provider_label = self.provider_type
        role_label = getattr(self, "_obs_role", "primary")

        class _ObservedEmbeddingTransport(httpx.BaseTransport):
            def __init__(self, inner: httpx.BaseTransport) -> None:
                self._inner = inner

            def handle_request(self, request: httpx.Request) -> httpx.Response:
                start = time.monotonic()
                outcome = "transport_error"
                try:
                    response = self._inner.handle_request(request)
                    code = response.status_code
                    if 200 <= code <= 299:
                        outcome = "http_2xx"
                    elif code == 429:
                        outcome = "http_429"
                    elif 500 <= code <= 599:
                        outcome = "http_5xx"
                    else:
                        outcome = "http_4xx_other"
                    return response
                except Exception as exc:
                    if isinstance(exc, (httpx.TimeoutException, TimeoutError)):
                        outcome = "timeout"
                    elif isinstance(exc, (httpx.ConnectError, httpx.RemoteProtocolError, ConnectionError)):
                        outcome = "connection_error"
                    else:
                        outcome = "transport_error"
                    raise
                finally:
                    _emit_provider_request(
                        provider=provider_label,
                        role=role_label,
                        outcome=outcome,
                        duration_seconds=time.monotonic() - start,
                    )

            def close(self) -> None:
                self._inner.close()

        timeout = httpx.Timeout(
            connect=min(5.0, float(self.timeout_seconds)),
            read=float(self.timeout_seconds),
            write=float(self.timeout_seconds),
            pool=min(5.0, float(self.timeout_seconds)),
        )
        transport = _ObservedEmbeddingTransport(httpx.HTTPTransport(retries=0))
        with httpx.Client(timeout=timeout, transport=transport, trust_env=True) as client:
            return client.post(url, headers=headers, json=body)

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []

        url = (
            self.api_endpoint
            if self.api_endpoint.endswith("/embeddings")
            else f"{self.api_endpoint}/embeddings"
        )
        headers = _build_auth_headers(self._api_token, self.auth_header)
        from app.security.egress_policy import sanitize_texts_for_egress

        sanitized_texts, _ = sanitize_texts_for_egress(texts, provider=self.provider_type)
        body: dict[str, Any] = {
            "model": self.model_id,
            "input": sanitized_texts,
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
                    raise EmbeddingServiceError(last_err, retryable=True)
                if status_code >= 400:
                    raise EmbeddingServiceError(
                        f"Embedding provider rejected request (HTTP {status_code}).",
                        retryable=False,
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
                    f"Embedding provider request failed after {self.max_retries + 1} attempts: {last_err}",
                    retryable=None,
                ) from exc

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
        from app.monitoring.llm_metrics import record_failover_hop

        record_failover_hop(
            kind="embedding",
            from_provider=from_provider,
            to_provider=to_provider,
            reason=reason,
        )
    except Exception:
        pass


def _record_embedding_breaker_trip(provider: str) -> None:
    # Trip increments are emitted by the ordered resilience observer callback
    # on authoritative transitions into OPEN (no duplicate increments here).
    return None


def load_compatible_embedding_fallbacks(
    *,
    primary_model_id: str,
    primary_dimensions: int,
    primary_endpoint: str,
    primary_space_identity: EmbeddingSpaceIdentity | None = None,
    raw_json: str | None = None,
    max_retries: int = 0,
) -> list[EmbeddingProviderClient]:
    """Load Option A embedding fallback clients that match primary model, dims, and space identity.

    Fail-closed contract:
      - If ``EMBEDDING_FALLBACK_PROVIDERS_JSON`` is invalid JSON or not a list, raises.
      - If any fallback is configured and ``primary_space_identity`` is missing/unverified, raises.
      - If any fallback entry is invalid, missing credentials, missing/unverified
        ``embedding_space_identity``, or incompatible with the primary, raises rather
        than silently skipping and proceeding as though the fallback set were valid.
    """
    raw = (os.getenv("EMBEDDING_FALLBACK_PROVIDERS_JSON") if raw_json is None else raw_json) or ""
    raw = raw.strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise EmbeddingServiceError(
            "Invalid EMBEDDING_FALLBACK_PROVIDERS_JSON configuration.",
            retryable=False,
        ) from exc
    if not isinstance(parsed, list):
        _emit_compat_rejection("invalid_config")
        raise EmbeddingServiceError(
            "EMBEDDING_FALLBACK_PROVIDERS_JSON must be a JSON list.",
            retryable=False,
        )
    if not parsed:
        return []

    if primary_space_identity is None:
        _emit_compat_rejection("missing_primary_identity")
        raise EmbeddingServiceError(
            "Embedding fallbacks are configured, but primary EmbeddingSpaceIdentity "
            "is missing or unverified; refusing fallback configuration (fail closed).",
            retryable=False,
        )
    primary_space_identity.validate(label="primary EmbeddingSpaceIdentity")

    primary_canon = _canonical_model_name(primary_model_id)
    if _canonical_model_name(primary_space_identity.provider_model) != primary_canon:
        raise EmbeddingServiceError(
            "Primary EmbeddingSpaceIdentity provider_model does not match primary model_id.",
            retryable=False,
        )
    if int(primary_space_identity.dimensions) != int(primary_dimensions):
        raise EmbeddingServiceError(
            "Primary EmbeddingSpaceIdentity dimensions do not match primary dimensions.",
            retryable=False,
        )

    primary_ep = (primary_endpoint or "").rstrip("/").lower()
    seen_endpoints = {primary_ep}
    clients: list[EmbeddingProviderClient] = []

    for idx, entry in enumerate(parsed):
        if not isinstance(entry, dict):
            raise EmbeddingServiceError(
                f"Embedding fallback entry {idx} must be a JSON object.",
                retryable=False,
            )
        fb_model = str(entry.get("model_id") or "").strip()
        fb_dims_raw = entry.get("dimensions")
        if isinstance(fb_dims_raw, bool):
            raise EmbeddingServiceError(
                f"Embedding fallback entry {idx} has invalid dimensions.",
                retryable=False,
            )
        try:
            fb_dims = int(fb_dims_raw)
        except (TypeError, ValueError) as exc:
            raise EmbeddingServiceError(
                f"Embedding fallback entry {idx} has invalid dimensions.",
                retryable=False,
            ) from exc

        if _canonical_model_name(fb_model) != primary_canon or fb_dims != int(primary_dimensions):
            _emit_compat_rejection("dimension_mismatch" if fb_dims != int(primary_dimensions) else "model_mismatch")
            raise EmbeddingServiceError(
                f"Refusing incompatible embedding fallback entry {idx}: "
                f"expected model={primary_model_id} dims={primary_dimensions}, "
                f"got model={fb_model} dims={fb_dims}.",
                retryable=False,
            )

        fb_identity = parse_embedding_space_identity(
            entry.get("embedding_space_identity"),
            label=f"embedding fallback entry {idx} embedding_space_identity",
        )
        if not primary_space_identity.matches(fb_identity):
            _emit_compat_rejection("space_identity_mismatch")
            raise EmbeddingServiceError(
                f"Refusing embedding fallback entry {idx}: embedding_space_identity "
                "does not match primary pinned provenance.",
                retryable=False,
            )

        endpoint = str(entry.get("api_endpoint") or "").strip()
        ep_norm = endpoint.rstrip("/").lower()
        if not endpoint:
            raise EmbeddingServiceError(
                f"Embedding fallback entry {idx} is missing api_endpoint.",
                retryable=False,
            )
        if ep_norm in seen_endpoints:
            raise EmbeddingServiceError(
                f"Embedding fallback entry {idx} duplicates an existing endpoint.",
                retryable=False,
            )

        api_token = str(entry.get("api_token") or "").strip()
        token_env = str(entry.get("api_token_env") or "").strip()
        if not api_token and token_env:
            api_token = (os.getenv(token_env) or "").strip()
        if not api_token:
            raise EmbeddingServiceError(
                f"Embedding fallback entry {idx} is missing API token configuration.",
                retryable=False,
            )

        client = EmbeddingProviderClient(
            provider_type=str(entry.get("provider_type") or RECOMMENDED_EMBEDDING_PROVIDER),
            model_id=fb_model,
            dimensions=fb_dims,
            api_endpoint=endpoint,
            api_token=api_token,
            auth_header=str(entry.get("auth_header") or "Authorization: Bearer"),
            max_retries=max_retries,
            space_identity=fb_identity,
        )
        seen_endpoints.add(ep_norm)
        clients.append(client)

    return clients


class FailoverEmbeddingClient:
    """Ordered embedding client wrapper with circuit breaking, probe ownership, and strict vector compatibility."""

    def __init__(self, targets: list[tuple[str, EmbeddingProviderClient]]) -> None:
        if not targets:
            raise EmbeddingServiceError("FailoverEmbeddingClient requires at least one client.", retryable=False)
        primary = targets[0][1]
        if len(targets) > 1:
            if primary.space_identity is None:
                raise EmbeddingServiceError(
                    "FailoverEmbeddingClient requires a pinned primary space_identity "
                    "when fallbacks are configured.",
                    retryable=False,
                )
            primary.space_identity.validate(label="primary space_identity")

        for label, client in targets[1:]:
            if _canonical_model_name(client.model_id) != _canonical_model_name(primary.model_id):
                raise EmbeddingServiceError(
                    f"Incompatible fallback embedding model '{client.model_id}' for '{label}'.",
                    retryable=False,
                )
            if int(client.dimensions) != int(primary.dimensions):
                raise EmbeddingServiceError(
                    f"Incompatible fallback embedding dimensions {client.dimensions} for '{label}'.",
                    retryable=False,
                )
            if client.space_identity is None:
                _emit_compat_rejection("missing_fallback_identity")
                raise EmbeddingServiceError(
                    f"Missing pinned space_identity for fallback embedding provider '{label}'.",
                    retryable=False,
                )
            client.space_identity.validate(label=f"fallback '{label}' space_identity")
            if not primary.space_identity.matches(client.space_identity):
                _emit_compat_rejection("space_identity_mismatch")
                raise EmbeddingServiceError(
                    f"Incompatible fallback embedding space_identity for '{label}'.",
                    retryable=False,
                )
            if client.max_retries > 0:
                logger.warning(
                    "Embedding fallback '%s' configured with max_retries=%d inside failover wrapper.",
                    label,
                    client.max_retries,
                )

        if len(targets) > 1 and primary.max_retries > 0:
            logger.warning(
                "Embedding primary '%s' configured with max_retries=%d inside failover wrapper.",
                targets[0][0],
                primary.max_retries,
            )

        _ensure_resilience_observers()
        primary._obs_role = "primary"
        for _lbl, _fb_client in targets[1:]:
            _fb_client._obs_role = "fallback"
        self._targets = targets
        self.provider_type = primary.provider_type
        self.model_id = primary.model_id
        self.dimensions = primary.dimensions
        self.space_identity = primary.space_identity

    def _acquire_candidates(self) -> list[tuple[int, str, EmbeddingProviderClient, Any, Any]]:
        from app.llm.resilience import build_all_providers_open_error, get_circuit_breaker

        candidates: list[tuple[int, str, EmbeddingProviderClient, Any, Any]] = []
        entries: list[tuple[str, Any]] = []
        for idx, (label, client) in enumerate(self._targets):
            breaker = get_circuit_breaker("embedding", label)
            entries.append((label, breaker))
            lease = breaker.acquire_request()
            if lease.allowed:
                candidates.append((idx, label, client, breaker, lease))
        if not candidates:
            raise build_all_providers_open_error("embedding", entries)
        return candidates

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []

        from app.llm.resilience import (
            classify_error_reason,
            is_retryable_provider_error,
        )

        from app.llm.resilience import AllProvidersOpenError
        import asyncio

        logical_outcome: str | None = None
        candidates: list[tuple[int, str, EmbeddingProviderClient, Any, Any]] = []
        last_exc: BaseException | None = None
        selected_pos: int | None = None
        try:
            candidates = self._acquire_candidates()
            for pos, (orig_idx, label, client, breaker, lease) in enumerate(candidates):
                selected_pos = pos
                try:
                    vectors = client.embed_texts(texts)
                except Exception as exc:
                    if not is_retryable_provider_error(exc):
                        breaker.release_probe(lease.token)
                        logical_outcome = "non_retryable_failure"
                        raise
                    last_exc = exc
                    if breaker.record_failure(token=lease.token):
                        logger.warning("Embedding circuit breaker opened for provider '%s'.", label)
                        _record_embedding_breaker_trip(label)
                    if pos + 1 < len(candidates):
                        next_label = candidates[pos + 1][1]
                        reason = classify_error_reason(exc)
                        logger.warning(
                            "Embedding provider '%s' failed (%s); failing over to '%s'.",
                            label,
                            reason,
                            next_label,
                        )
                        _record_embedding_failover(label, next_label, reason)
                else:
                    breaker.record_success(token=lease.token)
                    logical_outcome = "primary_success" if orig_idx == 0 else "fallback_success"
                    return vectors
                finally:
                    # Safe no-op if record_success/record_failure already transitioned state.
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
            # Release any acquired HALF_OPEN probe leases for candidates never invoked
            # (e.g., cancelled or exited early via non-retryable error).
            start_release = 0 if selected_pos is None else selected_pos + 1
            for _idx, _label, _client, breaker, lease in candidates[start_release:]:
                breaker.release_probe(lease.token)
            if logical_outcome is None:
                logical_outcome = "internal_error"
            _emit_logical_outcome(logical_outcome)

    def embed_query(self, query: str) -> list[float]:
        if not query or not query.strip():
            raise EmbeddingServiceError("Query text cannot be empty.", retryable=False)
        return self.embed_texts([query.strip()])[0]


def build_client_from_db(db: Any) -> EmbeddingProviderClient | FailoverEmbeddingClient:
    """Construct a runtime embedding client from the default DB row.

    When fallbacks are configured via ``EMBEDDING_FALLBACK_PROVIDERS_JSON``,
    requires a verified primary ``EmbeddingSpaceIdentity`` (fail closed), sets
    per-target ``max_retries=0`` so failover is the sole retry budget, and
    wraps primary + fallbacks in ``FailoverEmbeddingClient``.
    """
    from app.llm.crypto import decrypt_api_token

    row = get_default_embedding_config_row(db)
    if not row.embedding_model_id or not row.embedding_dimensions:
        raise EmbeddingServiceError(
            "Default embedding provider config is missing model_id or dimensions.",
            retryable=False,
        )
    token = decrypt_api_token(row.encrypted_api_key)
    raw_fallbacks = (os.getenv("EMBEDDING_FALLBACK_PROVIDERS_JSON") or "").strip()
    primary_space_identity = load_primary_embedding_space_identity()

    if not raw_fallbacks:
        return EmbeddingProviderClient(
            provider_type=row.provider_type,
            model_id=row.embedding_model_id,
            dimensions=int(row.embedding_dimensions),
            api_endpoint=row.api_endpoint,
            api_token=token,
            auth_header=row.auth_header,
            space_identity=primary_space_identity,
        )

    fallbacks = load_compatible_embedding_fallbacks(
        primary_model_id=row.embedding_model_id,
        primary_dimensions=int(row.embedding_dimensions),
        primary_endpoint=row.api_endpoint,
        primary_space_identity=primary_space_identity,
        raw_json=raw_fallbacks,
        max_retries=0,
    )
    if not fallbacks:
        return EmbeddingProviderClient(
            provider_type=row.provider_type,
            model_id=row.embedding_model_id,
            dimensions=int(row.embedding_dimensions),
            api_endpoint=row.api_endpoint,
            api_token=token,
            auth_header=row.auth_header,
            space_identity=primary_space_identity,
        )

    primary = EmbeddingProviderClient(
        provider_type=row.provider_type,
        model_id=row.embedding_model_id,
        dimensions=int(row.embedding_dimensions),
        api_endpoint=row.api_endpoint,
        api_token=token,
        auth_header=row.auth_header,
        max_retries=0,
        space_identity=primary_space_identity,
    )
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
