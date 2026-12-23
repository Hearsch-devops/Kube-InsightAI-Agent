"""Pure-Python unit tests for ADR-AUTH-03-A1 Batch 1 (no live DB required)."""

from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

from app.services.enrollment_lease_service import (
    LeaseTokenValidationError,
    derive_cert_revocation_lock_key,
    generate_lease_token,
    hash_lease_token,
    is_allowed_cluster_status_transition,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SQL_DIR = REPO_ROOT / "database" / "security"
MIGRATION_0003 = REPO_ROOT / "alembic" / "versions" / "20261221_0003_auth03_a1_pg_security.py"


class TestLeaseTokenHelpers(unittest.TestCase):
    def test_generate_and_hash_parity(self) -> None:
        mat = generate_lease_token()
        self.assertEqual(len(mat.raw_token_hex), 64)
        self.assertEqual(len(mat.token_hash_bytes), 32)
        self.assertEqual(
            mat.token_hash_bytes,
            hashlib.sha256(bytes.fromhex(mat.raw_token_hex)).digest(),
        )
        # __repr__ must never leak raw token
        self.assertNotIn(mat.raw_token_hex, repr(mat))

    def test_reject_invalid_tokens(self) -> None:
        bad_tokens = [
            None,
            "",
            "abc",
            "a" * 63,
            "a" * 65,
            "A" * 64,  # uppercase rejected
            "g" * 64,  # non-hex rejected
            " " + "a" * 64,
        ]
        for bad in bad_tokens:
            with self.subTest(bad=bad):
                with self.assertRaises(LeaseTokenValidationError):
                    hash_lease_token(bad)

    def test_lock_key_deterministic_and_signed_64bit(self) -> None:
        issuer_a = "1" * 64
        issuer_b = "2" * 64
        k1 = derive_cert_revocation_lock_key(issuer_a, "1a2b")
        k2 = derive_cert_revocation_lock_key(issuer_a, "1a2b")
        k3 = derive_cert_revocation_lock_key(issuer_b, "1a2b")
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertTrue(-(2**63) <= k1 <= 2**63 - 1)

    def test_lock_key_rejects_bad_identifiers(self) -> None:
        with self.assertRaises(LeaseTokenValidationError):
            derive_cert_revocation_lock_key("A" * 64, "1a")
        with self.assertRaises(LeaseTokenValidationError):
            derive_cert_revocation_lock_key("a" * 64, "01a")  # leading zero pad
        with self.assertRaises(LeaseTokenValidationError):
            derive_cert_revocation_lock_key("a" * 64, "0x1a")


class TestClusterStatusMatrix(unittest.TestCase):
    def test_revoked_is_terminal(self) -> None:
        for role in (
            "svc_central_agent",
            "svc_ca_signer",
            "svc_enrollment_admin",
            "svc_executor",
            "kube_insightai_app",
        ):
            for target in ("pending", "enrolling", "connecting", "connected", "disconnected", "revoked"):
                self.assertFalse(is_allowed_cluster_status_transition(role, "revoked", target))

    def test_central_agent_cannot_revoke(self) -> None:
        self.assertFalse(is_allowed_cluster_status_transition("svc_central_agent", "connected", "revoked"))
        self.assertTrue(is_allowed_cluster_status_transition("svc_central_agent", "connected", "disconnected"))
        self.assertTrue(is_allowed_cluster_status_transition("svc_central_agent", "disconnected", "connected"))
        self.assertFalse(is_allowed_cluster_status_transition("svc_central_agent", "pending", "connected"))

    def test_kube_insightai_app_cannot_bypass_cluster_status_trigger(self) -> None:
        for old_s in ("pending", "enrolling", "connecting", "connected", "disconnected"):
            for new_s in ("pending", "enrolling", "connecting", "connected", "disconnected", "revoked"):
                self.assertFalse(
                    is_allowed_cluster_status_transition("kube_insightai_app", old_s, new_s)
                )
                self.assertFalse(
                    is_allowed_cluster_status_transition(
                        "kube_insightai_app", old_s, new_s, via_mark_connecting=True
                    )
                )

    def test_signer_only_via_mark_connecting(self) -> None:
        self.assertFalse(is_allowed_cluster_status_transition("svc_ca_signer", "pending", "connecting"))
        self.assertTrue(
            is_allowed_cluster_status_transition(
                "svc_ca_signer", "pending", "connecting", via_mark_connecting=True
            )
        )
        self.assertTrue(
            is_allowed_cluster_status_transition(
                "svc_ca_signer", "enrolling", "connecting", via_mark_connecting=True
            )
        )
        self.assertFalse(
            is_allowed_cluster_status_transition(
                "svc_ca_signer", "disconnected", "connecting", via_mark_connecting=True
            )
        )

    def test_executor_cannot_mutate_cluster_status(self) -> None:
        self.assertFalse(is_allowed_cluster_status_transition("svc_executor", "connected", "disconnected"))


class TestSqlArtifactsPresentAndSafe(unittest.TestCase):
    def test_all_security_sql_files_exist(self) -> None:
        for fname in (
            "01_pg_security_functions.sql",
            "02_cluster_status_trigger.sql",
            "03_role_privileges.sql",
            "04_inspection_queries_pg17.sql",
            "08_provision_auth03_roles_REVIEW_ONLY.sql",
        ):
            path = SQL_DIR / fname
            self.assertTrue(path.is_file(), f"Missing {path}")
            content = path.read_text(encoding="utf-8")
            self.assertGreater(len(content), 200)

    def test_no_pgcrypto_dependency(self) -> None:
        funcs = (SQL_DIR / "01_pg_security_functions.sql").read_text(encoding="utf-8")
        code = "\n".join(ln for ln in funcs.splitlines() if not ln.lstrip().startswith("--"))
        self.assertNotIn("pgcrypto", code.lower())
        self.assertIn("pg_catalog.sha256", funcs)

    def test_trigger_matches_actual_repo_states_and_excludes_app_role(self) -> None:
        trig = (SQL_DIR / "02_cluster_status_trigger.sql").read_text(encoding="utf-8")
        self.assertIn("enrolling", trig)
        self.assertNotIn("'degraded'", trig)
        self.assertNotIn("'offline'", trig)
        self.assertNotIn("kube_insightai_app", trig)

    def test_migration_0003_revokes_public_on_enrollment_view(self) -> None:
        src = MIGRATION_0003.read_text(encoding="utf-8")
        self.assertIn("WITH (security_barrier = true)", src)
        self.assertIn("REVOKE ALL ON public.v_enrollment_tx_status FROM PUBLIC;", src)

    def test_role_provisioning_sql_has_no_passwords_or_superuser(self) -> None:
        sql = (SQL_DIR / "08_provision_auth03_roles_REVIEW_ONLY.sql").read_text(encoding="utf-8")
        code = "\n".join(ln for ln in sql.splitlines() if not ln.lstrip().startswith("--")).upper()
        self.assertNotIn("PASSWORD", code)
        self.assertNotIn("ALL PRIVILEGES", code)
        self.assertIn("REVOKE UPDATE, DELETE, TRUNCATE ON PUBLIC.CLUSTERS FROM KUBE_INSIGHTAI_APP", code)

    def test_inspection_queries_are_read_only(self) -> None:
        insp = (SQL_DIR / "04_inspection_queries_pg17.sql").read_text(encoding="utf-8")
        for q_id in ("-- Q1:", "-- Q2:", "-- Q3:", "-- Q4:", "-- Q5:", "-- Q6:", "-- Q7:", "-- Q8:"):
            self.assertIn(q_id, insp)
        # Ensure zero mutating statements outside comments
        code_lines = [ln for ln in insp.splitlines() if not ln.lstrip().startswith("--")]
        code_upper = "\n".join(code_lines).upper()
        for verb in ("INSERT ", "UPDATE ", "DELETE ", "ALTER ", "DROP ", "CREATE ", "GRANT ", "REVOKE "):
            self.assertNotIn(verb, code_upper)


if __name__ == "__main__":
    unittest.main()
