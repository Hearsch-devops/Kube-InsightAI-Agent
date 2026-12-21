"""PostgreSQL 17 concurrency integration tests for ADR-AUTH-03-A1 Batch 3 TX B.

Skipped automatically unless ``PG17_TEST_DATABASE_URL`` is set to a live
PostgreSQL 17 test database with Batch 1 migrations applied.
SQLite MUST NOT be substituted for PostgreSQL advisory-lock concurrency tests.
"""

from __future__ import annotations

import os
import unittest

PG17_URL = os.getenv("PG17_TEST_DATABASE_URL", "").strip()


@unittest.skipUnless(PG17_URL, "PG17_TEST_DATABASE_URL not set; PostgreSQL 17 required")
class TestBatch3PG17Concurrency(unittest.TestCase):
    def test_issuance_before_revocation_serialization(self) -> None:
        raise NotImplementedError("Execute against live PostgreSQL 17 instance.")

    def test_revocation_before_issuance_serialization(self) -> None:
        raise NotImplementedError("Execute against live PostgreSQL 17 instance.")

    def test_advisory_lock_timeout_enforced(self) -> None:
        raise NotImplementedError("Execute against live PostgreSQL 17 instance.")

    def test_hash_collision_full_identity_comparison(self) -> None:
        raise NotImplementedError("Execute against live PostgreSQL 17 instance.")


if __name__ == "__main__":
    unittest.main()
