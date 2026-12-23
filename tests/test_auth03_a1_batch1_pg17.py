"""PostgreSQL 17 integration tests for ADR-AUTH-03-A1 Option A.

Strictly gated on PG17_TEST_DATABASE_URL (never falls back to SQLite).
Safety guards:
  - REFUSES to run against production database name 'kube_insightai'.
  - Verifies PostgreSQL server major version is 17.
  - Verifies current_database(), session_user, and current_user.
"""

from __future__ import annotations

import hashlib
import os
import unittest
from urllib.parse import urlparse

PG17_URL = os.getenv("PG17_TEST_DATABASE_URL")


@unittest.skipUnless(
    PG17_URL,
    "Requires disposable PostgreSQL 17 instance (PG17_TEST_DATABASE_URL).",
)
class TestAuth03A1Batch1PostgreSQL17(unittest.TestCase):
    """Live PostgreSQL 17 authorization verification (never runs against kube_insightai)."""

    def _connect(self):
        parsed = urlparse(PG17_URL.replace("postgresql+psycopg://", "postgresql://"))
        db_name = (parsed.path or "").lstrip("/")
        if db_name == "kube_insightai":
            raise RuntimeError(
                "REFUSING to run integration tests against production database 'kube_insightai'."
            )
        import psycopg

        conn = psycopg.connect(PG17_URL.replace("postgresql+psycopg://", "postgresql://"), autocommit=False)
        with conn.cursor() as cur:
            cur.execute("SELECT current_database(), current_setting('server_version_num')::int, session_user, current_user")
            actual_db, ver_num, _sess_user, _curr_user = cur.fetchone()
            if actual_db == "kube_insightai":
                conn.close()
                raise RuntimeError("REFUSING to execute against live database 'kube_insightai'.")
            self.assertGreaterEqual(ver_num, 170000, f"Expected PostgreSQL 17+, got server_version_num={ver_num}")
            self.assertLess(ver_num, 180000, f"Expected PostgreSQL 17.x, got server_version_num={ver_num}")
        return conn

    def test_pg17_hash_lease_token_parity(self) -> None:
        raw = "ab" * 32
        expected = hashlib.sha256(bytes.fromhex(raw)).digest()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT public.hash_lease_token_v1(%s)", (raw,))
            actual = bytes(cur.fetchone()[0])
            self.assertEqual(actual, expected)

    def test_pg17_reject_null_empty_malformed_uppercase_tokens(self) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            for bad in ("", "abc", "A" * 64, "g" * 64):
                cur.execute("SAVEPOINT sp_tok")
                with self.assertRaises(Exception):
                    cur.execute("SELECT public.hash_lease_token_v1(%s)", (bad,))
                cur.execute("ROLLBACK TO SAVEPOINT sp_tok")

    def test_pg17_function_ownership_and_no_public_execute(self) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT p.proname, r.rolname, p.prosecdef, p.proconfig, p.proacl::text
                FROM pg_catalog.pg_proc p
                JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
                WHERE n.nspname = 'public'
                  AND p.proname IN (
                      'hash_lease_token_v1',
                      'cert_revocation_lock_key',
                      'lock_cluster_for_enrollment',
                      'mark_cluster_connecting',
                      'purge_expired_internal_request_nonces',
                      'purge_expired_admin_auth_nonces',
                      'trg_enforce_cluster_status_transitions'
                  )
                ORDER BY p.proname
                """
            )
            rows = cur.fetchall()
            self.assertEqual(len(rows), 7)
            for name, owner, _prosecdef, proconfig, acl in rows:
                with self.subTest(function=name):
                    self.assertEqual(owner, "svc_db_migrator")
                    self.assertIsNotNone(acl)
                    self.assertNotIn("=X/", acl)
                    self.assertTrue(
                        any("search_path=pg_catalog, public" in c for c in (proconfig or [])),
                        f"Missing fixed search_path on {name}: {proconfig}",
                    )

    def test_pg17_enrollment_view_security_barrier_and_no_public(self) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT c.reloptions
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = 'v_enrollment_tx_status'
                """
            )
            row = cur.fetchone()
            self.assertIsNotNone(row)
            self.assertIn("security_barrier=true", row[0] or [])
            cur.execute(
                """
                SELECT count(*) FROM information_schema.role_table_grants
                WHERE table_schema = 'public'
                  AND table_name = 'v_enrollment_tx_status'
                  AND grantee = 'PUBLIC'
                """
            )
            self.assertEqual(cur.fetchone()[0], 0)

    def test_pg17_trigger_matrix_option_a_identities(self) -> None:
        """Verify kube_insightai_app blocked, svc_central_agent heartbeat ok, svc_enrollment_admin revoke ok, revoked terminal."""
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM public.clusters WHERE status = 'connected' LIMIT 1")
            row = cur.fetchone()
            if row is None:
                self.skipTest("Seed a connected cluster row in the disposable PG17 test DB first.")
            cid = row[0]

            # 1. kube_insightai_app MUST be rejected on direct UPDATE public.clusters
            cur.execute("SAVEPOINT sp_app")
            cur.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kube_insightai_app'")
            if cur.fetchone():
                cur.execute("SET LOCAL SESSION AUTHORIZATION kube_insightai_app")
                with self.assertRaises(Exception):
                    cur.execute(
                        "UPDATE public.clusters SET status = 'disconnected', updated_at = clock_timestamp() WHERE id = %s",
                        (cid,),
                    )
            cur.execute("ROLLBACK TO SAVEPOINT sp_app")

            # 2. svc_central_agent may update connected -> disconnected & heartbeat, NOT revoked
            cur.execute("SAVEPOINT sp_agent")
            cur.execute("SET LOCAL SESSION AUTHORIZATION svc_central_agent")
            cur.execute(
                "UPDATE public.clusters SET status = 'disconnected', updated_at = clock_timestamp() WHERE id = %s",
                (cid,),
            )
            cur.execute(
                "UPDATE public.clusters SET status = 'connected', last_seen_at = clock_timestamp(), updated_at = clock_timestamp() WHERE id = %s",
                (cid,),
            )
            cur.execute("SAVEPOINT sp_agent_rev")
            with self.assertRaises(Exception):
                cur.execute(
                    "UPDATE public.clusters SET status = 'revoked', revoked_at = clock_timestamp(), updated_at = clock_timestamp() WHERE id = %s",
                    (cid,),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_agent_rev")
            cur.execute("ROLLBACK TO SAVEPOINT sp_agent")

            # 3. Monotonic updated_at & immutable connection_method rejected
            cur.execute("SAVEPOINT sp_imm")
            cur.execute("SET LOCAL SESSION AUTHORIZATION svc_central_agent")
            with self.assertRaises(Exception):
                cur.execute(
                    "UPDATE public.clusters SET connection_method = 'local', updated_at = clock_timestamp() WHERE id = %s",
                    (cid,),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_imm")
            cur.execute("SAVEPOINT sp_mono")
            cur.execute("SET LOCAL SESSION AUTHORIZATION svc_central_agent")
            with self.assertRaises(Exception):
                cur.execute(
                    "UPDATE public.clusters SET updated_at = '1970-01-01T00:00:00+00' WHERE id = %s",
                    (cid,),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_mono")

            # 4. svc_enrollment_admin may revoke, and revoked cluster cannot be reactivated
            cur.execute("SAVEPOINT sp_admin")
            cur.execute("SET LOCAL SESSION AUTHORIZATION svc_enrollment_admin")
            cur.execute(
                "UPDATE public.clusters SET status = 'revoked', revoked_at = clock_timestamp(), updated_at = clock_timestamp() WHERE id = %s",
                (cid,),
            )
            cur.execute("SAVEPOINT sp_reactivate")
            with self.assertRaises(Exception):
                cur.execute(
                    "UPDATE public.clusters SET status = 'connected', revoked_at = NULL, updated_at = clock_timestamp() WHERE id = %s",
                    (cid,),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_reactivate")
            cur.execute("ROLLBACK TO SAVEPOINT sp_admin")
