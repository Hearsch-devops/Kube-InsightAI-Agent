"""Prometheus metrics for LLM and embedding provider resilience (Stage B).

Preserves all 5 existing LLM metrics and 2 existing failover metrics with their
exact names, types, label names, and label order. Adds 6 bounded-cardinality
metrics for wire-level HTTP attempts, logical failover outcomes, atomic numeric
circuit-breaker state, probe lifecycle events, and embedding compatibility
rejections.
"""

from __future__ import annotations

import logging
import os
import re
from threading import Lock
from typing import Any, Callable

from prometheus_client import Counter, Gauge, Histogram

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Existing 5 untouched LLM metric families (exact schemas preserved)
# ---------------------------------------------------------------------------
LLM_REQUESTS = Counter(
    "kube_insightai_llm_requests_total",
    "Total LLM requests",
    ["model", "status"],
)

LLM_INPUT_TOKENS = Counter(
    "kube_insightai_llm_input_tokens_total",
    "Total input tokens reported by LLM responses",
    ["model"],
)

LLM_OUTPUT_TOKENS = Counter(
    "kube_insightai_llm_output_tokens_total",
    "Total output tokens reported by LLM responses",
    ["model"],
)

LLM_TOKEN_USAGE_UNAVAILABLE = Counter(
    "kube_insightai_llm_token_usage_unavailable_total",
    "LLM responses without token usage metadata",
    ["model"],
)

LLM_REQUEST_DURATION = Histogram(
    "kube_insightai_llm_request_duration_seconds",
    "LLM request duration in seconds",
    ["model"],
)

# Initialize existing LLM series so they appear on /metrics before the first request.
MODEL = "models/gemini-2.5-flash"

LLM_REQUESTS.labels(model=MODEL, status="success")
LLM_REQUESTS.labels(model=MODEL, status="error")

LLM_INPUT_TOKENS.labels(model=MODEL)
LLM_OUTPUT_TOKENS.labels(model=MODEL)
LLM_TOKEN_USAGE_UNAVAILABLE.labels(model=MODEL)
LLM_REQUEST_DURATION.labels(model=MODEL)

# ---------------------------------------------------------------------------
# Existing 2 failover metric families (exact names & label order preserved)
# ---------------------------------------------------------------------------
LLM_FAILOVERS = Counter(
    "kube_insightai_llm_failovers_total",
    "Total LLM or embedding provider failovers",
    ["kind", "from_provider", "to_provider", "reason"],
)

LLM_CIRCUIT_BREAKER_TRIPS = Counter(
    "kube_insightai_llm_circuit_breaker_trips_total",
    "Total circuit breaker transitions to open",
    ["kind", "provider"],
)

# ---------------------------------------------------------------------------
# Stage B: 6 new bounded-cardinality metric families
# ---------------------------------------------------------------------------
PROVIDER_REQUEST_DURATION_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 60.0)

PROVIDER_REQUESTS = Counter(
    "kube_insightai_provider_requests_total",
    "Actual upstream HTTP requests to LLM or embedding providers",
    ["kind", "provider", "role", "outcome"],
)

PROVIDER_REQUEST_DURATION = Histogram(
    "kube_insightai_provider_request_duration_seconds",
    "Actual upstream HTTP request duration in seconds",
    ["kind", "provider", "role"],
    buckets=PROVIDER_REQUEST_DURATION_BUCKETS,
)

LOGICAL_FAILOVER_OUTCOMES = Counter(
    "kube_insightai_logical_failover_outcomes_total",
    "Exactly-once outcome per logical LLM or embedding failover operation",
    ["kind", "outcome"],
)

CIRCUIT_BREAKER_STATE = Gauge(
    "kube_insightai_circuit_breaker_state",
    "Authoritative circuit breaker state (0=closed, 1=half_open, 2=open)",
    ["kind", "provider"],
)

CIRCUIT_BREAKER_PROBES = Counter(
    "kube_insightai_circuit_breaker_probes_total",
    "Half-open circuit breaker probe lifecycle events",
    ["kind", "provider", "event"],
)

EMBEDDING_COMPATIBILITY_REJECTIONS = Counter(
    "kube_insightai_embedding_compatibility_rejections_total",
    "Embedding fallback or response rejections due to compatibility checks",
    ["reason"],
)

# ---------------------------------------------------------------------------
# Closed enums & finite provider allowlist (16 canonical + 1 'unknown' = 17 max)
# ---------------------------------------------------------------------------
MAX_CANONICAL_PROVIDERS = 16
UNKNOWN_PROVIDER = "unknown"

BUILTIN_CANONICAL_PROVIDERS: tuple[str, ...] = (
    "primary",
    "legacy_llmfoundry",
    "gemini",
    "openai",
    "openai_compatible",
    "fallback-1",
    "fallback-2",
    "fallback-3",
    "fallback-4",
    "fallback-5",
    "fallback-6",
    "fallback-7",
)

_PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")

VALID_KINDS = frozenset({"llm", "embedding"})
VALID_ROLES = frozenset({"primary", "fallback"})
VALID_TRANSPORT_OUTCOMES = frozenset(
    {
        "http_2xx",
        "http_429",
        "http_5xx",
        "http_4xx_other",
        "timeout",
        "connection_error",
        "transport_error",
    }
)
VALID_LOGICAL_OUTCOMES = (
    "primary_success",
    "fallback_success",
    "all_failed",
    "non_retryable_failure",
    "all_providers_open",
    "cancelled",
    "internal_error",
)
VALID_PROBE_EVENTS = frozenset({"admitted", "denied", "recovered", "reopened", "released"})
VALID_COMPATIBILITY_REASONS = (
    "missing_primary_identity",
    "missing_fallback_identity",
    "invalid_identity",
    "space_identity_mismatch",
    "missing_response_model",
    "model_mismatch",
    "dimension_mismatch",
    "invalid_schema",
    "invalid_config",
)
STATE_TO_VALUE = {"closed": 0, "half_open": 1, "open": 2}


def build_allowed_providers(raw_env: str | None = None) -> frozenset[str]:
    """Validate and return the finite canonical provider allowlist (<= 16 entries).

    - When ``AI_METRICS_ALLOWED_PROVIDERS`` is absent or empty, returns the 12
      built-in defaults without failing startup.
    - When explicitly provided, rejects empty tokens, malformed IDs, duplicates
      (including collisions with built-ins), or combined total > 16 with ``ValueError``.
    """
    raw = (os.getenv("AI_METRICS_ALLOWED_PROVIDERS") if raw_env is None else raw_env) or ""
    raw = raw.strip()
    combined: list[str] = list(BUILTIN_CANONICAL_PROVIDERS)
    seen: set[str] = set(combined)

    if raw:
        parts = raw.split(",")
        for part in parts:
            token = part.strip().lower()
            if not token:
                raise ValueError("AI_METRICS_ALLOWED_PROVIDERS contains an empty entry.")
            if not _PROVIDER_ID_RE.fullmatch(token):
                raise ValueError(
                    f"Invalid provider identifier '{token}' in AI_METRICS_ALLOWED_PROVIDERS."
                )
            if token in seen:
                raise ValueError(
                    f"Duplicate provider identifier '{token}' in AI_METRICS_ALLOWED_PROVIDERS."
                )
            seen.add(token)
            combined.append(token)

    if len(combined) > MAX_CANONICAL_PROVIDERS:
        raise ValueError(
            f"Combined provider allowlist has {len(combined)} entries; "
            f"maximum is {MAX_CANONICAL_PROVIDERS}."
        )
    return frozenset(combined)


_ALLOWED_PROVIDERS: frozenset[str] = build_allowed_providers()


def normalize_provider_label(
    raw: str | None,
    *,
    allowed: frozenset[str] | None = None,
) -> str:
    """Map an input provider label to the finite allowlist or ``'unknown'``."""
    allowlist = _ALLOWED_PROVIDERS if allowed is None else allowed
    candidate = (raw or "").strip().lower()
    if candidate in allowlist:
        return candidate
    return UNKNOWN_PROVIDER


def _safe_metric_call(metric_name: str, fn: Callable[[], None]) -> None:
    """Isolate BOTH metric and logging failures so provider calls are never impacted."""
    try:
        fn()
    except Exception as exc:
        try:
            logger.debug("Metric update failed for %s (%s).", metric_name, type(exc).__name__)
        except Exception:
            pass


# Bounded zero-series initialization (fixed enums only; NO fake provider names).
for _kind in ("llm", "embedding"):
    for _outcome in VALID_LOGICAL_OUTCOMES:
        LOGICAL_FAILOVER_OUTCOMES.labels(kind=_kind, outcome=_outcome)
for _reason in VALID_COMPATIBILITY_REASONS:
    EMBEDDING_COMPATIBILITY_REJECTIONS.labels(reason=_reason)


# Generation-safe ordering guard for out-of-order breaker observer callbacks.
_seq_lock = Lock()
_last_transition_cursor: dict[tuple[str, str], tuple[int, int]] = {}


def classify_http_status_outcome(status_code: int) -> str:
    """Map an HTTP status code to a finite transport outcome label."""
    if 200 <= status_code <= 299:
        return "http_2xx"
    if status_code == 429:
        return "http_429"
    if 500 <= status_code <= 599:
        return "http_5xx"
    return "http_4xx_other"


def record_provider_request(
    *,
    kind: str,
    provider: str,
    role: str,
    outcome: str,
    duration_seconds: float,
    requests_counter: Any = None,
    duration_histogram: Any = None,
) -> None:
    """Record one actual upstream HTTP request and its transport latency."""
    safe_kind = kind if kind in VALID_KINDS else "llm"
    safe_provider = normalize_provider_label(provider)
    safe_role = role if role in VALID_ROLES else "fallback"
    safe_outcome = outcome if outcome in VALID_TRANSPORT_OUTCOMES else "transport_error"
    req_metric = PROVIDER_REQUESTS if requests_counter is None else requests_counter
    dur_metric = PROVIDER_REQUEST_DURATION if duration_histogram is None else duration_histogram

    def _emit() -> None:
        req_metric.labels(
            kind=safe_kind,
            provider=safe_provider,
            role=safe_role,
            outcome=safe_outcome,
        ).inc()
        dur_metric.labels(
            kind=safe_kind,
            provider=safe_provider,
            role=safe_role,
        ).observe(max(0.0, float(duration_seconds)))

    _safe_metric_call("kube_insightai_provider_requests_total", _emit)


def record_logical_outcome(
    *,
    kind: str,
    outcome: str,
    counter: Any = None,
) -> None:
    """Record exactly one mutually exclusive logical outcome for an operation."""
    safe_kind = kind if kind in VALID_KINDS else "llm"
    safe_outcome = outcome if outcome in VALID_LOGICAL_OUTCOMES else "internal_error"
    metric = LOGICAL_FAILOVER_OUTCOMES if counter is None else counter
    _safe_metric_call(
        "kube_insightai_logical_failover_outcomes_total",
        lambda: metric.labels(kind=safe_kind, outcome=safe_outcome).inc(),
    )


def record_failover_hop(
    *,
    kind: str,
    from_provider: str,
    to_provider: str,
    reason: str,
    counter: Any = None,
) -> None:
    """Record one per-hop retryable failover transition (existing metric schema preserved)."""
    safe_kind = kind if kind in VALID_KINDS else "llm"
    safe_from = normalize_provider_label(from_provider)
    safe_to = normalize_provider_label(to_provider)
    metric = LLM_FAILOVERS if counter is None else counter
    _safe_metric_call(
        "kube_insightai_llm_failovers_total",
        lambda: metric.labels(
            kind=safe_kind,
            from_provider=safe_from,
            to_provider=safe_to,
            reason=reason,
        ).inc(),
    )


def record_breaker_trip(
    *,
    kind: str,
    provider: str,
    counter: Any = None,
) -> None:
    """Record one breaker transition into OPEN."""
    safe_kind = kind if kind in VALID_KINDS else "llm"
    safe_provider = normalize_provider_label(provider)
    metric = LLM_CIRCUIT_BREAKER_TRIPS if counter is None else counter
    _safe_metric_call(
        "kube_insightai_llm_circuit_breaker_trips_total",
        lambda: metric.labels(kind=safe_kind, provider=safe_provider).inc(),
    )


def record_breaker_transition(
    *,
    kind: str,
    provider: str,
    state: str,
    generation: int,
    seq: int,
    is_trip_to_open: bool = False,
    state_gauge: Any = None,
    trips_counter: Any = None,
    cursor_map: dict[tuple[str, str], tuple[int, int]] | None = None,
) -> bool:
    """Apply an ordered, generation-safe breaker state transition.

    Returns ``True`` if the event was applied, or ``False`` if dropped as stale.
    """
    safe_kind = kind if kind in VALID_KINDS else "llm"
    safe_provider = normalize_provider_label(provider)
    state_val = STATE_TO_VALUE.get(state)
    if state_val is None:
        return False

    key = (safe_kind, safe_provider)
    cursor = (int(generation), int(seq))
    target_map = _last_transition_cursor if cursor_map is None else cursor_map

    with _seq_lock:
        if cursor <= target_map.get(key, (-1, -1)):
            return False
        target_map[key] = cursor

    gauge = CIRCUIT_BREAKER_STATE if state_gauge is None else state_gauge
    _safe_metric_call(
        "kube_insightai_circuit_breaker_state",
        lambda: gauge.labels(kind=safe_kind, provider=safe_provider).set(state_val),
    )
    if is_trip_to_open:
        record_breaker_trip(kind=safe_kind, provider=safe_provider, counter=trips_counter)
    return True


def record_breaker_probe_event(
    *,
    kind: str,
    provider: str,
    event: str,
    counter: Any = None,
) -> None:
    """Record a half-open probe lifecycle event (separate from state gauge updates)."""
    if event not in VALID_PROBE_EVENTS:
        return
    safe_kind = kind if kind in VALID_KINDS else "llm"
    safe_provider = normalize_provider_label(provider)
    metric = CIRCUIT_BREAKER_PROBES if counter is None else counter
    _safe_metric_call(
        "kube_insightai_circuit_breaker_probes_total",
        lambda: metric.labels(kind=safe_kind, provider=safe_provider, event=event).inc(),
    )


def record_embedding_compatibility_rejection(
    reason: str,
    *,
    counter: Any = None,
) -> None:
    """Record an above-transport embedding schema, model, dim, or space-identity rejection."""
    safe_reason = reason if reason in VALID_COMPATIBILITY_REASONS else "invalid_config"
    metric = EMBEDDING_COMPATIBILITY_REJECTIONS if counter is None else counter
    _safe_metric_call(
        "kube_insightai_embedding_compatibility_rejections_total",
        lambda: metric.labels(reason=safe_reason).inc(),
    )


def install_resilience_observers() -> None:
    """Wire stdlib-only ``app.llm.resilience`` observers to Prometheus helpers."""
    from app.llm.resilience import set_breaker_observer, set_probe_observer

    def _on_transition(event: Any) -> None:
        record_breaker_transition(
            kind=event.kind,
            provider=event.provider,
            state=event.state,
            generation=event.generation,
            seq=event.seq,
            is_trip_to_open=event.is_trip_to_open,
        )

    def _on_probe(event: Any) -> None:
        record_breaker_probe_event(
            kind=event.kind,
            provider=event.provider,
            event=event.event,
        )

    set_breaker_observer(_on_transition)
    set_probe_observer(_on_probe)
