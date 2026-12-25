"""Provider resilience helpers: circuit breaker and retryable-error classification.

Zero external runtime dependencies (stdlib only) so unit tests run cleanly
without optional SDKs or database drivers.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from threading import Lock
from typing import Callable

logger = logging.getLogger(__name__)

RETRYABLE_HTTP_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

_RETRYABLE_EXCEPTION_NAMES = frozenset(
    {
        "RateLimitError",
        "APITimeoutError",
        "APIConnectionError",
        "InternalServerError",
        "ServiceUnavailableError",
        "TimeoutException",
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
        "ConnectError",
        "RemoteProtocolError",
    }
)


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        logger.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default


def _env_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except ValueError:
        logger.warning("Invalid float for %s=%r; using default %.1f", name, raw, default)
        return default


def default_failure_threshold() -> int:
    return _env_int("AI_CB_FAILURE_THRESHOLD", 3, minimum=1)


def default_reset_seconds() -> float:
    return _env_float("AI_CB_RESET_SECONDS", 30.0, minimum=0.0)


def extract_http_status_code(exc: BaseException) -> int | None:
    """Best-effort HTTP status extraction without importing SDK-specific types."""
    status = getattr(exc, "status_code", None)
    if isinstance(status, int):
        return status
    response = getattr(exc, "response", None)
    if response is not None:
        resp_status = getattr(response, "status_code", None)
        if isinstance(resp_status, int):
            return resp_status
    # Handle EmbeddingServiceError strings like "HTTP 429 from embedding provider"
    msg = str(exc)
    for code in RETRYABLE_HTTP_STATUS_CODES:
        if f"HTTP {code}" in msg:
            return code
    return None


def classify_error_reason(exc: BaseException) -> str:
    """Return a low-cardinality Prometheus label for a failover reason."""
    status = extract_http_status_code(exc)
    if status == 429:
        return "http_429"
    if status is not None and 500 <= status <= 599:
        return f"http_{status}"
    name = type(exc).__name__
    if "Timeout" in name or isinstance(exc, TimeoutError):
        return "timeout"
    if "Connect" in name or "Protocol" in name or isinstance(exc, ConnectionError):
        return "connection_error"
    return "retryable_error"


def is_retryable_provider_error(exc: BaseException) -> bool:
    """Return True for transient upstream errors eligible for failover (429/5xx/timeouts)."""
    status = extract_http_status_code(exc)
    if status is not None:
        return status in RETRYABLE_HTTP_STATUS_CODES
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return True
    if type(exc).__name__ in _RETRYABLE_EXCEPTION_NAMES:
        return True
    return False


@dataclass
class ProviderCircuitBreaker:
    """Thread-safe closed/open/half-open circuit breaker for one provider target."""

    name: str
    failure_threshold: int = field(default_factory=default_failure_threshold)
    reset_seconds: float = field(default_factory=default_reset_seconds)
    clock: Callable[[], float] = time.monotonic

    def __post_init__(self) -> None:
        self.failure_threshold = max(1, int(self.failure_threshold))
        self.reset_seconds = max(0.0, float(self.reset_seconds))
        self._lock = Lock()
        self._state: str = "closed"
        self._consecutive_failures: int = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        with self._lock:
            self._maybe_transition_to_half_open_locked()
            return self._state

    def _maybe_transition_to_half_open_locked(self) -> None:
        if self._state == "open" and self._opened_at is not None:
            if self.clock() - self._opened_at >= self.reset_seconds:
                self._state = "half_open"

    def allow_request(self) -> bool:
        with self._lock:
            self._maybe_transition_to_half_open_locked()
            return self._state in ("closed", "half_open")

    def record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None
            self._state = "closed"

    def record_failure(self) -> bool:
        """Record a retryable upstream failure.

        Returns True when this failure transitioned the breaker to ``open``.
        """
        with self._lock:
            self._maybe_transition_to_half_open_locked()
            if self._state == "half_open":
                self._state = "open"
                self._opened_at = self.clock()
                self._consecutive_failures = self.failure_threshold
                return True
            self._consecutive_failures += 1
            if self._consecutive_failures >= self.failure_threshold and self._state != "open":
                self._state = "open"
                self._opened_at = self.clock()
                return True
            return False


class CircuitBreakerRegistry:
    """Process-local registry mapping ``(kind, provider_key)`` to a circuit breaker."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._breakers: dict[tuple[str, str], ProviderCircuitBreaker] = {}

    def get(
        self,
        kind: str,
        provider_key: str,
        *,
        failure_threshold: int | None = None,
        reset_seconds: float | None = None,
    ) -> ProviderCircuitBreaker:
        key = (kind, provider_key)
        with self._lock:
            breaker = self._breakers.get(key)
            if breaker is None:
                breaker = ProviderCircuitBreaker(
                    name=f"{kind}:{provider_key}",
                    failure_threshold=(
                        default_failure_threshold()
                        if failure_threshold is None
                        else failure_threshold
                    ),
                    reset_seconds=(
                        default_reset_seconds()
                        if reset_seconds is None
                        else reset_seconds
                    ),
                )
                self._breakers[key] = breaker
            return breaker

    def reset_all(self) -> None:
        with self._lock:
            self._breakers.clear()


_registry = CircuitBreakerRegistry()


def get_circuit_breaker(kind: str, provider_key: str) -> ProviderCircuitBreaker:
    return _registry.get(kind, provider_key)


def reset_circuit_breakers() -> None:
    _registry.reset_all()
