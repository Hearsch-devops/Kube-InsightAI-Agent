"""PostgreSQL 17 integration tests for ADR-AUTH-03-A1 Batch 1.

Strictly gated on PG17_TEST_DATABASE_URL (never falls back to SQLite).
Requires a disposable PostgreSQL 17 test database — NEVER point at production.
"""

from __future__ import annotations

import os
import unittest

PG17_URL = os.getenv("PG17_TEST_DATABASE_URL")


@unittest.skipUnless(PG17_URL, "Requires disposable PostgreSQL 17 instance (PG17_TEST_DATABASE_URL).")
class TestAuth03A1Batch1PostgreSQL17(unittest.TestCase):
    """Integration test contract for Phase 2 CI with PostgreSQL 17."""

    def test_pg17_hash_lease_token_parity(self) -> None:
        """Verify public.hash_lease_token_v1(raw) == hashlib.sha256(bytes.fromhex(raw)).digest()."""
        raise NotImplementedError("Run in PostgreSQL 17 CI after applying migration 20261221_0003.")

    def test_pg17_reject_null_empty_malformed_uppercase_tokens(self) -> None:
        """Verify invalid tokens fail with ERRCODE invalid_parameter_value."""
        raise NotImplementedError("Run in PostgreSQL 17 CI after applying migration 20261221_0003.")

    def test_pg17_expired_and_superseded_lease_takeover(self) -> None:
        """Verify Worker B takeover invalidates Worker A token atomically."""
        raise NotImplementedError("Run in PostgreSQL 17 CI after applying migration 20261221_0003.")

    def test_pg17_cluster_status_trigger_blocks_revocation_bypass(self) -> None:
        """Verify svc_central_agent cannot set revoked or leave revoked."""
        raise NotImplementedError("Run in PostgreSQL 17 CI after applying migration 20261221_0003.")

    def test_pg17_advisory_lock_both_concurrency_orderings_and_timeout(self) -> None:
        """Verify T-CONC-1 (revocation first), T-CONC-2 (issuance first), and 2s lock timeout."""
        raise NotImplementedError("Run in PostgreSQL 17 CI after applying migration 20261221_0003.")
