"""Unit tests for ADR-AUTH-03-A1 Batch 3: RevocationCache and TX B coordinator."""

from __future__ import annotations

import unittest
import uuid
from datetime import datetime, timedelta, timezone

from app.services.enrollment_lease_service import (
    derive_cert_revocation_lock_key,
    generate_lease_token,
)
from app.services.revocation_cache import RevocationCache
from app.signer.tx_coordinator import (
    EnrollmentTransactionError,
    verify_enrollment_lease_state,
    verify_not_revoked_exact,
)


class TestRevocationCache(unittest.TestCase):
    def test_first_lookup_hits_db_and_respects_max_staleness(self) -> None:
        clock = [100.0]
        calls = [0]

        def db_lookup(issuer: str, serial: str) -> bool:
            calls[0] += 1
            return False

        cache = RevocationCache(max_staleness_seconds=10.0, monotonic_fn=lambda: clock[0])
        issuer = "a" * 64
        serial = "12ab"

        r1 = cache.is_revoked(issuer_cert_sha256=issuer, serial_canonical_hex=serial, db_lookup=db_lookup)
        self.assertEqual(r1.source, "authoritative_db")
        self.assertFalse(r1.is_revoked)
        self.assertEqual(calls[0], 1)

        clock[0] = 105.0
        r2 = cache.is_revoked(issuer_cert_sha256=issuer, serial_canonical_hex=serial, db_lookup=db_lookup)
        self.assertEqual(r2.source, "cache")
        self.assertEqual(calls[0], 1)

        # Past max staleness must re-query DB
        clock[0] = 110.1
        r3 = cache.is_revoked(issuer_cert_sha256=issuer, serial_canonical_hex=serial, db_lookup=db_lookup)
        self.assertEqual(r3.source, "authoritative_db")
        self.assertEqual(calls[0], 2)

    def test_invalidate_forces_immediate_db_recheck(self) -> None:
        revoked_state = [False]

        def db_lookup(issuer: str, serial: str) -> bool:
            return revoked_state[0]

        cache = RevocationCache(max_staleness_seconds=60.0)
        issuer = "b" * 64
        serial = "ff"

        self.assertFalse(
            cache.is_revoked(issuer_cert_sha256=issuer, serial_canonical_hex=serial, db_lookup=db_lookup).is_revoked
        )
        revoked_state[0] = True
        cache.invalidate(issuer_cert_sha256=issuer, serial_canonical_hex=serial)
        res = cache.is_revoked(issuer_cert_sha256=issuer, serial_canonical_hex=serial, db_lookup=db_lookup)
        self.assertEqual(res.source, "authoritative_db")
        self.assertTrue(res.is_revoked)

    def test_db_failure_fails_closed_never_serves_stale_positive(self) -> None:
        clock = [1.0]
        cache = RevocationCache(max_staleness_seconds=5.0, monotonic_fn=lambda: clock[0])
        issuer = "c" * 64
        serial = "aa1"

        cache.is_revoked(issuer_cert_sha256=issuer, serial_canonical_hex=serial, db_lookup=lambda i, s: False)
        clock[0] = 10.0  # Expired

        def failing_db(issuer: str, serial: str) -> bool:
            raise RuntimeError("PostgreSQL unreachable")

        with self.assertRaises(RuntimeError):
            cache.is_revoked(issuer_cert_sha256=issuer, serial_canonical_hex=serial, db_lookup=failing_db)


class TestTxBLeaseAndLockCoordinator(unittest.TestCase):
    def test_valid_lease_accepted(self) -> None:
        now = datetime.now(timezone.utc)
        cid = str(uuid.uuid4())
        aid = str(uuid.uuid4())
        lease = generate_lease_token()
        verify_enrollment_lease_state(
            stored_cluster_id=cid,
            expected_cluster_id=cid,
            stored_agent_id=aid,
            expected_agent_id=aid,
            stored_state="PROCESSING",
            stored_lease_token_hash=lease.token_hash_bytes,
            presented_lease_token_hex=lease.raw_token_hex,
            lease_expires_at=now + timedelta(seconds=30),
            tx_expires_at=now + timedelta(minutes=2),
            now=now,
        )

    def test_wrong_cluster_agent_expired_superseded_and_bad_state_rejected(self) -> None:
        now = datetime.now(timezone.utc)
        cid = str(uuid.uuid4())
        aid = str(uuid.uuid4())
        lease = generate_lease_token()
        superseded = generate_lease_token()

        with self.assertRaisesRegex(EnrollmentTransactionError, "cluster mismatch"):
            verify_enrollment_lease_state(
                stored_cluster_id=str(uuid.uuid4()),
                expected_cluster_id=cid,
                stored_agent_id=aid,
                expected_agent_id=aid,
                stored_state="PROCESSING",
                stored_lease_token_hash=lease.token_hash_bytes,
                presented_lease_token_hex=lease.raw_token_hex,
                lease_expires_at=now + timedelta(seconds=30),
                tx_expires_at=now + timedelta(minutes=2),
                now=now,
            )

        with self.assertRaisesRegex(EnrollmentTransactionError, "agent mismatch"):
            verify_enrollment_lease_state(
                stored_cluster_id=cid,
                expected_cluster_id=cid,
                stored_agent_id=str(uuid.uuid4()),
                expected_agent_id=aid,
                stored_state="PROCESSING",
                stored_lease_token_hash=lease.token_hash_bytes,
                presented_lease_token_hex=lease.raw_token_hex,
                lease_expires_at=now + timedelta(seconds=30),
                tx_expires_at=now + timedelta(minutes=2),
                now=now,
            )

        with self.assertRaisesRegex(EnrollmentTransactionError, "expired"):
            verify_enrollment_lease_state(
                stored_cluster_id=cid,
                expected_cluster_id=cid,
                stored_agent_id=aid,
                expected_agent_id=aid,
                stored_state="PROCESSING",
                stored_lease_token_hash=lease.token_hash_bytes,
                presented_lease_token_hex=lease.raw_token_hex,
                lease_expires_at=now - timedelta(seconds=1),
                tx_expires_at=now + timedelta(minutes=2),
                now=now,
            )

        with self.assertRaisesRegex(EnrollmentTransactionError, "digest mismatch"):
            verify_enrollment_lease_state(
                stored_cluster_id=cid,
                expected_cluster_id=cid,
                stored_agent_id=aid,
                expected_agent_id=aid,
                stored_state="PROCESSING",
                stored_lease_token_hash=superseded.token_hash_bytes,
                presented_lease_token_hex=lease.raw_token_hex,
                lease_expires_at=now + timedelta(seconds=30),
                tx_expires_at=now + timedelta(minutes=2),
                now=now,
            )

        with self.assertRaisesRegex(EnrollmentTransactionError, "PROCESSING"):
            verify_enrollment_lease_state(
                stored_cluster_id=cid,
                expected_cluster_id=cid,
                stored_agent_id=aid,
                expected_agent_id=aid,
                stored_state="COMPLETED",
                stored_lease_token_hash=lease.token_hash_bytes,
                presented_lease_token_hex=lease.raw_token_hex,
                lease_expires_at=now + timedelta(seconds=30),
                tx_expires_at=now + timedelta(minutes=2),
                now=now,
            )

    def test_exact_identity_check_protects_against_advisory_lock_collision(self) -> None:
        revoked_pair = ("a" * 64, "1111")
        # Even if a colliding serial shared the same 64-bit lock key, exact check distinguishes them.
        verify_not_revoked_exact(
            issuer_cert_sha256="a" * 64,
            serial_canonical_hex="2222",
            is_revoked_exact_fn=lambda iss, ser: (iss, ser) == revoked_pair,
        )
        with self.assertRaisesRegex(EnrollmentTransactionError, "revoked"):
            verify_not_revoked_exact(
                issuer_cert_sha256="a" * 64,
                serial_canonical_hex="1111",
                is_revoked_exact_fn=lambda iss, ser: (iss, ser) == revoked_pair,
            )

    def test_shared_lock_derivation_deterministic(self) -> None:
        k1 = derive_cert_revocation_lock_key("f" * 64, "abcd")
        k2 = derive_cert_revocation_lock_key("f" * 64, "abcd")
        self.assertEqual(k1, k2)


if __name__ == "__main__":
    unittest.main()
