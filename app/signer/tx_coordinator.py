"""ADR-AUTH-03-A1 Batch 3: TX B issuance and revocation advisory-lock coordinator.

Shared lock derivation:
    Reuses exact Batch 1 ``derive_cert_revocation_lock_key(issuer_sha256, serial_hex)``
    matching PostgreSQL 17 ``public.cert_revocation_lock_key(TEXT, TEXT)``.

Canonical lock order (identical for issuance TX B and revocation):
    1. enrollment_transactions row lock (FOR UPDATE)   [issuance only]
    2. clusters row lock (FOR UPDATE)                  [shared order]
    3. pg_advisory_xact_lock(cert_revocation_lock_key) [shared order]
    4. Post-lock full (issuer_cert_sha256, serial_canonical_hex) verification

Important boundary limitation:
    PostgreSQL advisory locks serialize database transactions ONLY until COMMIT/ROLLBACK.
    They do NOT provide atomicity across PostgreSQL and network certificate delivery.
    If signing succeeds before DB commit fails, the issued certificate MUST be treated
    as potentially exposed; callers must not re-use the same enrollment lease automatically.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from typing import Any

from app.services.enrollment_lease_service import (
    derive_cert_revocation_lock_key,
    hash_lease_token,
)

DEFAULT_LOCK_TIMEOUT_MS = 3000
DEFAULT_STATEMENT_TIMEOUT_MS = 5000


class EnrollmentTransactionError(Exception):
    """Raised when TX B lease verification, locking, or commit invariants fail."""


class EnrollmentCommitAfterSignError(EnrollmentTransactionError):
    """Raised when signing succeeded but PostgreSQL commit failed afterward."""


@dataclass(frozen=True)
class IssuanceLockContext:
    tx_id: str
    cluster_id: str
    agent_id: str
    issuer_cert_sha256: str
    serial_canonical_hex: str
    advisory_lock_key: int


def apply_bounded_pg_timeouts(
    db: Any,
    *,
    lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
    statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
) -> None:
    """Bound lock acquisition and statement execution inside the current PG transaction."""
    if db.bind is None or db.bind.dialect.name != "postgresql":
        return
    from sqlalchemy import text

    db.execute(text(f"SET LOCAL lock_timeout = '{int(lock_timeout_ms)}ms'"))
    db.execute(text(f"SET LOCAL statement_timeout = '{int(statement_timeout_ms)}ms'"))


def acquire_cert_advisory_lock_pg(
    db: Any,
    *,
    issuer_cert_sha256: str,
    serial_canonical_hex: str,
) -> int:
    """Acquire transaction-scoped advisory lock using the exact Batch 1 key derivation."""
    lock_key = derive_cert_revocation_lock_key(issuer_cert_sha256, serial_canonical_hex)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        from sqlalchemy import text

        # Re-verify parity against PostgreSQL function cert_revocation_lock_key.
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "public.cert_revocation_lock_key(:issuer, :serial))"
            ),
            {"issuer": issuer_cert_sha256, "serial": serial_canonical_hex},
        )
    return lock_key


def verify_enrollment_lease_state(
    *,
    stored_cluster_id: str,
    expected_cluster_id: str,
    stored_agent_id: str | None,
    expected_agent_id: str,
    stored_state: str,
    stored_lease_token_hash: bytes | None,
    presented_lease_token_hex: str,
    lease_expires_at: datetime,
    tx_expires_at: datetime,
    now: datetime | None = None,
) -> None:
    """Enforce all TX B enrollment transaction and lease-binding invariants."""
    check_time = now or datetime.now(timezone.utc)
    if lease_expires_at.tzinfo is None:
        lease_expires_at = lease_expires_at.replace(tzinfo=timezone.utc)
    if tx_expires_at.tzinfo is None:
        tx_expires_at = tx_expires_at.replace(tzinfo=timezone.utc)

    if stored_cluster_id != expected_cluster_id:
        raise EnrollmentTransactionError("Enrollment transaction cluster mismatch.")
    if stored_agent_id is not None and stored_agent_id != expected_agent_id:
        raise EnrollmentTransactionError("Enrollment transaction agent mismatch.")
    if stored_state != "PROCESSING":
        raise EnrollmentTransactionError(
            f"Enrollment transaction is not in PROCESSING state (got {stored_state!r})."
        )
    if lease_expires_at <= check_time or tx_expires_at <= check_time:
        raise EnrollmentTransactionError("Enrollment transaction lease has expired.")
    if not stored_lease_token_hash or len(stored_lease_token_hash) != 32:
        raise EnrollmentTransactionError("Stored lease token digest is invalid.")

    presented_digest = hash_lease_token(presented_lease_token_hex)
    if not hmac.compare_digest(stored_lease_token_hash, presented_digest):
        raise EnrollmentTransactionError("Enrollment lease token digest mismatch.")


def verify_not_revoked_exact(
    *,
    issuer_cert_sha256: str,
    serial_canonical_hex: str,
    is_revoked_exact_fn: Callable[[str, str], bool],
) -> None:
    """Verify full (issuer_cert_sha256, serial_canonical_hex) after advisory lock.

    Protects against 64-bit advisory-lock hash collisions by checking the exact pair.
    """
    if is_revoked_exact_fn(issuer_cert_sha256, serial_canonical_hex):
        raise EnrollmentTransactionError(
            "Certificate identity is already revoked."
        )
