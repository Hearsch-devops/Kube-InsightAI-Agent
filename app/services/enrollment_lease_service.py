"""ADR-AUTH-03-A1 Batch 1: Cryptographic enrollment lease-token & advisory-lock helpers.

Pure Python helpers matching PostgreSQL 17 built-in functions in
database/security/01_pg_security_functions.sql with zero pgcrypto dependency.

Security invariants:
- Raw lease tokens (256-bit CSPRNG, 64 lowercase hex chars) live ONLY in worker memory.
- Only SHA-256 digests (32-byte BYTEA) are persisted in enrollment_transactions.lease_token_hash.
- Standard PostgreSQL BYTEA equality is NOT claimed to be constant-time.
- Database advisory locks serialize issuance and revocation inside PostgreSQL transactions;
  they do NOT guarantee network certificate delivery ordering after COMMIT.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import struct
from dataclasses import dataclass

LEASE_TOKEN_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ISSUER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SERIAL_CANONICAL_HEX_RE = re.compile(r"^(0|[1-9a-f][0-9a-f]{0,39})$")

# Actual repository cluster status constraint (app/database.py:114)
VALID_CLUSTER_STATUSES = frozenset(
    {"pending", "enrolling", "connecting", "connected", "disconnected", "revoked"}
)

DEFAULT_LEASE_TTL_SECONDS = 30


class LeaseTokenValidationError(ValueError):
    """Raised when a lease token or canonical certificate identifier is invalid."""


@dataclass(frozen=True)
class LeaseTokenMaterial:
    """In-memory lease token paired with its 32-byte SHA-256 digest for DB storage.

    __repr__ deliberately redacts the raw token to prevent accidental log exposure.
    """

    raw_token_hex: str
    token_hash_bytes: bytes

    def __repr__(self) -> str:
        return "LeaseTokenMaterial(raw_token_hex='<REDACTED>', token_hash_bytes=<32 bytes>)"


def generate_lease_token() -> LeaseTokenMaterial:
    """Generate a fresh 256-bit CSPRNG lease token and its 32-byte SHA-256 digest."""
    raw = secrets.token_bytes(32).hex()
    return LeaseTokenMaterial(
        raw_token_hex=raw,
        token_hash_bytes=hash_lease_token(raw),
    )


def hash_lease_token(raw_token_hex: str | None) -> bytes:
    """Validate exact 64 lowercase hex chars and return 32-byte SHA-256 digest.

    Matches PostgreSQL 17 public.hash_lease_token_v1(TEXT):
        pg_catalog.sha256(pg_catalog.decode(p_lease_token, 'hex'))
    """
    if not isinstance(raw_token_hex, str) or not LEASE_TOKEN_HEX_RE.fullmatch(raw_token_hex):
        raise LeaseTokenValidationError("Lease token must be exactly 64 lowercase hex characters.")
    return hashlib.sha256(bytes.fromhex(raw_token_hex)).digest()


def derive_cert_revocation_lock_key(
    issuer_cert_sha256: str | None,
    serial_canonical_hex: str | None,
) -> int:
    """Derive deterministic signed 64-bit PostgreSQL advisory-lock key.

    Matches PostgreSQL 17 public.cert_revocation_lock_key(TEXT, TEXT):
        ('x' || substr(encode(sha256(convert_to(issuer || ':' || serial, 'UTF8')), 'hex'), 1, 16))::bit(64)::bigint
    """
    if not isinstance(issuer_cert_sha256, str) or not ISSUER_SHA256_RE.fullmatch(issuer_cert_sha256):
        raise LeaseTokenValidationError("issuer_cert_sha256 must be 64 lowercase hex characters.")
    if not isinstance(serial_canonical_hex, str) or not SERIAL_CANONICAL_HEX_RE.fullmatch(serial_canonical_hex):
        raise LeaseTokenValidationError("serial_canonical_hex must be minimal lowercase hex.")

    digest = hashlib.sha256(f"{issuer_cert_sha256}:{serial_canonical_hex}".encode("utf-8")).digest()
    return struct.unpack(">q", digest[:8])[0]


def is_allowed_cluster_status_transition(
    role: str,
    old_status: str,
    new_status: str,
    *,
    via_mark_connecting: bool = False,
) -> bool:
    """Reference mirror of public.trg_enforce_cluster_status_transitions() matrix.

    Authoritative enforcement lives in PostgreSQL trigger trg_clusters_status_guard.
    """
    if old_status not in VALID_CLUSTER_STATUSES or new_status not in VALID_CLUSTER_STATUSES:
        return False
    if old_status == "revoked":
        return False

    if via_mark_connecting:
        return (
            role == "svc_ca_signer"
            and old_status in {"pending", "enrolling", "connecting"}
            and new_status == "connecting"
        )

    if role == "svc_enrollment_admin":
        return new_status == "revoked" or (old_status == "pending" and new_status == "enrolling")

    if role == "svc_central_agent":
        if new_status == "revoked":
            return False
        if old_status in {"pending", "enrolling"}:
            return new_status == old_status
        if old_status in {"connecting", "connected"}:
            return new_status in {"connected", "disconnected"}
        if old_status == "disconnected":
            return new_status in {"connected", "disconnected"}

    return False
