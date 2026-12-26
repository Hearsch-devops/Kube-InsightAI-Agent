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
from typing import Any, Callable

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


def _iter_exception_chain(exc: BaseException) -> list[BaseException]:
    """Walk ``exc`` and its ``__cause__``/``__context__`` chain without cycles."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen and len(chain) < 16:
        seen.add(id(cur))
        chain.append(cur)
        cur = cur.__cause__ if cur.__cause__ is not None else cur.__context__
    return chain


def extract_http_status_code(exc: BaseException) -> int | None:
    """Best-effort HTTP status extraction without importing SDK-specific types."""
    for item in _iter_exception_chain(exc):
        status = getattr(item, "status_code", None)
        if isinstance(status, int):
            return status
        response = getattr(item, "response", None)
        if response is not None:
            resp_status = getattr(response, "status_code", None)
            if isinstance(resp_status, int):
                return resp_status
        # Handle EmbeddingServiceError strings like "HTTP 429 from embedding provider"
        msg = str(item)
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
    for item in _iter_exception_chain(exc):
        name = type(item).__name__
        if "Timeout" in name or isinstance(item, TimeoutError):
            return "timeout"
        if "Connect" in name or "Protocol" in name or isinstance(item, ConnectionError):
            return "connection_error"
    return "retryable_error"


def is_retryable_provider_error(exc: BaseException) -> bool:
    """Return True for transient upstream errors eligible for failover (429/5xx/timeouts)."""
    explicit = getattr(exc, "retryable", None)
    if isinstance(explicit, bool):
        return explicit
    status = extract_http_status_code(exc)
    if status is not None:
        return status in RETRYABLE_HTTP_STATUS_CODES
    for item in _iter_exception_chain(exc):
        if isinstance(item, (TimeoutError, ConnectionError)):
            return True
        if type(item).__name__ in _RETRYABLE_EXCEPTION_NAMES:
            return True
    return False


@dataclass(frozen=True)
class ProbeLease:
    """Authoritative admission lease returned by ``ProviderCircuitBreaker.acquire_request``."""

    allowed: bool
    is_half_open_probe: bool = False
    token: int | None = None


@dataclass(frozen=True)
class BreakerTransitionEvent:
    """Immutable ordered state-transition event emitted OUTSIDE breaker locks."""

    kind: str
    provider: str
    state: str
    generation: int
    seq: int
    is_trip_to_open: bool = False


@dataclass(frozen=True)
class BreakerProbeEvent:
    """Immutable half-open probe lifecycle event emitted OUTSIDE breaker locks."""

    kind: str
    provider: str
    event: str  # "admitted" | "denied" | "recovered" | "reopened" | "released"


_observer_lock = Lock()
_breaker_observer: Callable[[BreakerTransitionEvent], None] | None = None
_probe_observer: Callable[[BreakerProbeEvent], None] | None = None


def set_breaker_observer(callback: Callable[[BreakerTransitionEvent], None] | None) -> None:
    """Register or clear the process-local state-transition observer."""
    global _breaker_observer
    with _observer_lock:
        _breaker_observer = callback


def set_probe_observer(callback: Callable[[BreakerProbeEvent], None] | None) -> None:
    """Register or clear the process-local half-open probe observer."""
    global _probe_observer
    with _observer_lock:
        _probe_observer = callback


def _emit_transition(event: BreakerTransitionEvent) -> None:
    with _observer_lock:
        cb = _breaker_observer
    if cb is None:
        return
    try:
        cb(event)
    except Exception:
        pass


def _emit_probe(event: BreakerProbeEvent) -> None:
    with _observer_lock:
        cb = _probe_observer
    if cb is None:
        return
    try:
        cb(event)
    except Exception:
        pass


class AllProvidersOpenError(RuntimeError):
    """Raised when every configured provider is unavailable (OPEN or actively probing)."""

    def __init__(
        self,
        *,
        kind: str,
        open_providers: list[str],
        probing_providers: list[str],
        retry_after_seconds: float | None,
    ) -> None:
        self.kind = kind
        self.open_providers = list(open_providers)
        self.probing_providers = list(probing_providers)
        self.retry_after_seconds = retry_after_seconds

        parts: list[str] = [f"All {kind} providers are currently unavailable"]
        if probing_providers:
            parts.append(f"probing={','.join(probing_providers)}")
        if open_providers:
            parts.append(f"open={','.join(open_providers)}")
        if retry_after_seconds is not None:
            parts.append(f"retry_after_seconds={retry_after_seconds:.1f}")
        else:
            parts.append("recovery_probe_in_flight=true")
        super().__init__("; ".join(parts) + ".")


def build_all_providers_open_error(
    kind: str,
    entries: list[tuple[str, "ProviderCircuitBreaker"]],
) -> AllProvidersOpenError:
    """Construct ``AllProvidersOpenError`` accurately distinguishing OPEN vs HALF_OPEN probing."""
    open_providers: list[str] = []
    probing_providers: list[str] = []
    cooldowns: list[float] = []

    for label, breaker in entries:
        snap = breaker.snapshot()
        if snap["state"] == "half_open" and snap["probe_in_flight"]:
            probing_providers.append(label)
        elif snap["state"] == "open":
            open_providers.append(label)
            if snap["retry_after_seconds"] is not None:
                cooldowns.append(snap["retry_after_seconds"])

    # Do not report a fabricated cooldown when a recovery probe is actively running.
    if probing_providers:
        retry_after: float | None = None
    elif cooldowns:
        retry_after = min(cooldowns)
    else:
        retry_after = 0.0

    return AllProvidersOpenError(
        kind=kind,
        open_providers=open_providers,
        probing_providers=probing_providers,
        retry_after_seconds=retry_after,
    )


@dataclass
class ProviderCircuitBreaker:
    """Thread-safe closed/open/half-open circuit breaker with token-owned HALF_OPEN probes."""

    name: str
    failure_threshold: int = field(default_factory=default_failure_threshold)
    reset_seconds: float = field(default_factory=default_reset_seconds)
    clock: Callable[[], float] = time.monotonic
    kind: str = "llm"
    provider_key: str = ""
    generation: int = 0

    def __post_init__(self) -> None:
        self.failure_threshold = max(1, int(self.failure_threshold))
        self.reset_seconds = max(0.0, float(self.reset_seconds))
        if not self.provider_key:
            if ":" in self.name:
                parsed_kind, parsed_provider = self.name.split(":", 1)
                self.kind = parsed_kind or self.kind
                self.provider_key = parsed_provider
            else:
                self.provider_key = self.name
        self._lock = Lock()
        self._state: str = "closed"
        self._consecutive_failures: int = 0
        self._opened_at: float | None = None
        self._half_open_probe_token: int | None = None
        self._probe_seq: int = 0
        self._transition_seq: int = 0

    def _make_transition_event_locked(self, *, is_trip_to_open: bool = False) -> BreakerTransitionEvent:
        self._transition_seq += 1
        return BreakerTransitionEvent(
            kind=self.kind,
            provider=self.provider_key,
            state=self._state,
            generation=self.generation,
            seq=self._transition_seq,
            is_trip_to_open=is_trip_to_open,
        )

    def _initial_event(self) -> BreakerTransitionEvent:
        with self._lock:
            return BreakerTransitionEvent(
                kind=self.kind,
                provider=self.provider_key,
                state=self._state,
                generation=self.generation,
                seq=self._transition_seq,
                is_trip_to_open=False,
            )

    @property
    def state(self) -> str:
        transition: BreakerTransitionEvent | None = None
        with self._lock:
            transition = self._maybe_transition_to_half_open_locked()
            current = self._state
        if transition is not None:
            _emit_transition(transition)
        return current

    def _maybe_transition_to_half_open_locked(self) -> BreakerTransitionEvent | None:
        if self._state == "open" and self._opened_at is not None:
            if self.clock() - self._opened_at >= self.reset_seconds:
                self._state = "half_open"
                self._half_open_probe_token = None
                return self._make_transition_event_locked(is_trip_to_open=False)
        return None

    def snapshot(self) -> dict[str, Any]:
        """Return a consistent locked snapshot of current breaker state."""
        transition: BreakerTransitionEvent | None = None
        with self._lock:
            transition = self._maybe_transition_to_half_open_locked()
            retry_after: float | None = None
            if self._state == "open" and self._opened_at is not None:
                elapsed = self.clock() - self._opened_at
                retry_after = max(0.0, self.reset_seconds - elapsed)
            snap = {
                "state": self._state,
                "opened_at": self._opened_at,
                "reset_seconds": self.reset_seconds,
                "probe_in_flight": self._half_open_probe_token is not None,
                "retry_after_seconds": retry_after,
                "generation": self.generation,
                "transition_seq": self._transition_seq,
            }
        if transition is not None:
            _emit_transition(transition)
        return snap

    def acquire_request(self) -> ProbeLease:
        """Attempt to acquire admission.

        In ``closed`` state, always admits with ``token=None``.
        In ``half_open`` state, admits strictly ONE caller with a unique
        monotonic ``token``; concurrent callers receive ``allowed=False``.
        In ``open`` state, denies admission.
        """
        transition: BreakerTransitionEvent | None = None
        probe_event: str | None = None
        with self._lock:
            transition = self._maybe_transition_to_half_open_locked()
            if self._state == "closed":
                lease = ProbeLease(allowed=True, is_half_open_probe=False, token=None)
            elif self._state == "half_open":
                if self._half_open_probe_token is None:
                    self._probe_seq += 1
                    token = self._probe_seq
                    self._half_open_probe_token = token
                    probe_event = "admitted"
                    lease = ProbeLease(allowed=True, is_half_open_probe=True, token=token)
                else:
                    probe_event = "denied"
                    lease = ProbeLease(allowed=False, is_half_open_probe=False, token=None)
            else:
                lease = ProbeLease(allowed=False, is_half_open_probe=False, token=None)
        if transition is not None:
            _emit_transition(transition)
        if probe_event is not None:
            _emit_probe(BreakerProbeEvent(kind=self.kind, provider=self.provider_key, event=probe_event))
        return lease

    def allow_request(self) -> bool:
        """Backwards-compatible boolean admission helper."""
        return self.acquire_request().allowed

    def record_success(self, token: int | None = None) -> bool:
        """Record a successful upstream call.

        In ``half_open`` state, only the caller holding the active probe
        ``token`` may transition the breaker back to ``closed``.
        """
        transitions: list[BreakerTransitionEvent] = []
        probe_event: str | None = None
        with self._lock:
            maybe = self._maybe_transition_to_half_open_locked()
            if maybe is not None:
                transitions.append(maybe)
            if self._state == "half_open":
                if token is None or token != self._half_open_probe_token:
                    result = False
                else:
                    self._half_open_probe_token = None
                    self._consecutive_failures = 0
                    self._opened_at = None
                    self._state = "closed"
                    transitions.append(self._make_transition_event_locked(is_trip_to_open=False))
                    probe_event = "recovered"
                    result = True
            elif self._state == "closed":
                self._consecutive_failures = 0
                result = True
            else:
                # Already OPEN: stale success must not silently reset an OPEN circuit.
                result = False
        for ev in transitions:
            _emit_transition(ev)
        if probe_event is not None:
            _emit_probe(BreakerProbeEvent(kind=self.kind, provider=self.provider_key, event=probe_event))
        return result

    def record_failure(self, token: int | None = None) -> bool:
        """Record a retryable upstream failure.

        Returns True strictly when this failure transitioned the breaker to ``open``.
        In ``half_open`` state, only the active probe ``token`` may re-open it.
        In ``open`` state, does not increment ``_consecutive_failures``.
        """
        transitions: list[BreakerTransitionEvent] = []
        probe_event: str | None = None
        with self._lock:
            maybe = self._maybe_transition_to_half_open_locked()
            if maybe is not None:
                transitions.append(maybe)
            if self._state == "half_open":
                if token is None or token != self._half_open_probe_token:
                    result = False
                else:
                    self._half_open_probe_token = None
                    self._state = "open"
                    self._opened_at = self.clock()
                    self._consecutive_failures = self.failure_threshold
                    transitions.append(self._make_transition_event_locked(is_trip_to_open=True))
                    probe_event = "reopened"
                    result = True
            elif self._state == "open":
                result = False
            else:
                self._consecutive_failures += 1
                if self._consecutive_failures >= self.failure_threshold:
                    self._state = "open"
                    self._opened_at = self.clock()
                    self._half_open_probe_token = None
                    transitions.append(self._make_transition_event_locked(is_trip_to_open=True))
                    result = True
                else:
                    result = False
        for ev in transitions:
            _emit_transition(ev)
        if probe_event is not None:
            _emit_probe(BreakerProbeEvent(kind=self.kind, provider=self.provider_key, event=probe_event))
        return result

    def release_probe(self, token: int | None) -> bool:
        """Release an active HALF_OPEN probe lease owned by ``token``.

        Safe to call from ``finally`` blocks: does nothing if the state already
        transitioned (via ``record_success`` / ``record_failure``) or if ``token``
        does not match the active owner token.
        """
        if token is None:
            return False
        released = False
        with self._lock:
            if self._state == "half_open" and self._half_open_probe_token == token:
                self._half_open_probe_token = None
                released = True
        if released:
            _emit_probe(BreakerProbeEvent(kind=self.kind, provider=self.provider_key, event="released"))
        return released


class CircuitBreakerRegistry:
    """Process-local registry mapping ``(kind, provider_key)`` to a circuit breaker."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._breakers: dict[tuple[str, str], ProviderCircuitBreaker] = {}
        self._next_generation: int = 0

    def get(
        self,
        kind: str,
        provider_key: str,
        *,
        failure_threshold: int | None = None,
        reset_seconds: float | None = None,
    ) -> ProviderCircuitBreaker:
        key = (kind, provider_key)
        created_event: BreakerTransitionEvent | None = None
        with self._lock:
            breaker = self._breakers.get(key)
            if breaker is None:
                self._next_generation += 1
                gen = self._next_generation
                breaker = ProviderCircuitBreaker(
                    name=f"{kind}:{provider_key}",
                    kind=kind,
                    provider_key=provider_key,
                    generation=gen,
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
                created_event = breaker._initial_event()
        if created_event is not None:
            _emit_transition(created_event)
        return breaker

    def reset_all(self) -> None:
        with self._lock:
            self._breakers.clear()


_registry = CircuitBreakerRegistry()


def get_circuit_breaker(kind: str, provider_key: str) -> ProviderCircuitBreaker:
    return _registry.get(kind, provider_key)


def reset_circuit_breakers() -> None:
    _registry.reset_all()
