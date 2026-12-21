"""Bounded-staleness, fail-closed certificate revocation cache.

Consistency guarantees:
- First lookup for any (issuer_cert_sha256, serial_canonical_hex) ALWAYS queries
  the authoritative PostgreSQL database.
- Positive (non-revoked) entries expire after at most ``max_staleness_seconds``.
  Revocation is NOT claimed to be immediate while a cached positive entry is live.
- Explicit ``invalidate()`` removes entries immediately on revocation commit.
- Negative (revoked) entries are retained up to ``max_staleness_seconds``.
- If the authoritative database lookup raises an exception, this helper FAILS CLOSED
  and never serves a stale positive entry.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class RevocationCheckResult:
    is_revoked: bool
    source: str  # "authoritative_db" | "cache"
    checked_at_monotonic: float


@dataclass(frozen=True)
class _CacheEntry:
    is_revoked: bool
    expires_at_monotonic: float


class RevocationCache:
    """Thread-safe bounded-TTL cache for certificate revocation lookups."""

    def __init__(
        self,
        *,
        max_staleness_seconds: float = 30.0,
        max_entries: int = 10_000,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_staleness_seconds <= 0:
            raise ValueError("max_staleness_seconds must be strictly positive.")
        if max_entries <= 0:
            raise ValueError("max_entries must be strictly positive.")
        self._max_staleness = float(max_staleness_seconds)
        self._max_entries = int(max_entries)
        self._monotonic = monotonic_fn
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str], _CacheEntry] = {}

    @property
    def max_staleness_seconds(self) -> float:
        return self._max_staleness

    def is_revoked(
        self,
        *,
        issuer_cert_sha256: str,
        serial_canonical_hex: str,
        db_lookup: Callable[[str, str], bool],
    ) -> RevocationCheckResult:
        """Return revocation status, consulting authoritative DB on miss/expiry.

        Propagates database exceptions (fail-closed) without falling back to stale cache.
        """
        key = (issuer_cert_sha256, serial_canonical_hex)
        now = self._monotonic()

        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                if now < entry.expires_at_monotonic:
                    return RevocationCheckResult(
                        is_revoked=entry.is_revoked,
                        source="cache",
                        checked_at_monotonic=now,
                    )
                # Expired entry must not be reused.
                self._entries.pop(key, None)

        # Authoritative database lookup; exceptions propagate (fail closed).
        revoked = bool(db_lookup(issuer_cert_sha256, serial_canonical_hex))
        expires_at = self._monotonic() + self._max_staleness

        with self._lock:
            if len(self._entries) >= self._max_entries:
                self._evict_expired_or_oldest(now)
            self._entries[key] = _CacheEntry(
                is_revoked=revoked,
                expires_at_monotonic=expires_at,
            )

        return RevocationCheckResult(
            is_revoked=revoked,
            source="authoritative_db",
            checked_at_monotonic=now,
        )

    def invalidate(
        self,
        *,
        issuer_cert_sha256: str,
        serial_canonical_hex: str,
    ) -> None:
        with self._lock:
            self._entries.pop((issuer_cert_sha256, serial_canonical_hex), None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def _evict_expired_or_oldest(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if now >= v.expires_at_monotonic]
        for k in expired:
            self._entries.pop(k, None)
        if len(self._entries) >= self._max_entries:
            oldest_key = min(self._entries, key=lambda k: self._entries[k].expires_at_monotonic)
            self._entries.pop(oldest_key, None)
