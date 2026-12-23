"""Offline safety tests for the PostgreSQL Alembic migration pipeline fix."""

from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestMigrationPipelineSafety(unittest.TestCase):
    def test_dockerfile_copies_database_security_sql(self) -> None:
        df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY alembic.ini ./", df)
        self.assertIn("COPY alembic/ ./alembic/", df)
        self.assertIn("COPY database/security/ ./database/security/", df)

    def test_jenkinsfile_gates_migration_before_deploy_with_separate_credential(self) -> None:
        jf = (REPO_ROOT / "Jenkinsfile").read_text(encoding="utf-8")
        mig_idx = jf.index("stage('Database Migrations (PostgreSQL)')")
        dep_idx = jf.index("stage('Deploy to Kubernetes')")
        self.assertLess(mig_idx, dep_idx, "Migration stage must execute BEFORE Deploy to Kubernetes.")
        self.assertIn("defaultValue: false", jf)
        self.assertIn("credentialsId: 'DB_MIGRATION_URL'", jf)
        mig_section = jf[mig_idx:dep_idx]
        self.assertNotIn("DB_USERNAME_APP", mig_section)
        self.assertNotIn("DB_PASSWORD_APP", mig_section)
        self.assertNotIn("DB_USERNAME_EXECUTOR", mig_section)
        self.assertNotIn("DB_USERNAME_SIGNER", mig_section)
        self.assertIn("set +x", mig_section)
        self.assertIn("./scripts/run_db_migrations.sh", mig_section)

    def test_alembic_env_contains_pg_and_db_guards(self) -> None:
        env_py = (REPO_ROOT / "alembic" / "env.py").read_text(encoding="utf-8")
        self.assertIn("MIGRATION_REQUIRE_POSTGRES", env_py)
        self.assertIn("MIGRATION_EXPECTED_DB", env_py)
        self.assertIn("KUBE_INSIGHTAI_TESTING", env_py)
        self.assertIn("postgresql+psycopg://", env_py)
        self.assertIn("SET LOCAL ROLE", env_py)
        self.assertIn("current_database()", env_py)

    def test_runner_script_rejects_sqlite_and_testing_flag(self) -> None:
        script = REPO_ROOT / "scripts" / "run_db_migrations.sh"
        # Reject SQLite URL
        env_sqlite = {
            **os.environ,
            "DATABASE_URL": "sqlite:///tmp/test.db",
            "EXPECTED_DB_NAME": "kube_insightai",
            "TARGET_ALEMBIC_REVISION": "20261222_0004",
            "KUBE_INSIGHTAI_TESTING": "0",
        }
        r1 = subprocess.run(["bash", str(script)], env=env_sqlite, capture_output=True, text=True)
        self.assertNotEqual(r1.returncode, 0)
        self.assertIn("postgresql+psycopg://", r1.stderr)

        # Reject KUBE_INSIGHTAI_TESTING=1
        env_test = {
            **os.environ,
            "DATABASE_URL": "postgresql+psycopg://u:p@localhost:5432/kube_insightai",
            "EXPECTED_DB_NAME": "kube_insightai",
            "TARGET_ALEMBIC_REVISION": "20261222_0004",
            "KUBE_INSIGHTAI_TESTING": "1",
        }
        r2 = subprocess.run(["bash", str(script)], env=env_test, capture_output=True, text=True)
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn("KUBE_INSIGHTAI_TESTING=1", r2.stderr)

    def test_four_migration_linear_chain(self) -> None:
        versions_dir = REPO_ROOT / "alembic" / "versions"
        files = [
            versions_dir / "20261216_0001_multi_cluster_registry.py",
            versions_dir / "20261219_0002_incident_memory.py",
            versions_dir / "20261221_0003_auth03_a1_pg_security.py",
            versions_dir / "20261222_0004_ai_evolution_tables.py",
        ]
        revs = {}
        for p in files:
            txt = p.read_text(encoding="utf-8")
            m_rev = re.search(r'^revision\s*(?::\s*str)?\s*=\s*["\']([^"\']+)["\']', txt, re.M)
            m_down = re.search(
                r'^down_revision\s*(?::\s*[^=]+)?\s*=\s*(None|["\'][^"\']+["\'])', txt, re.M
            )
            self.assertIsNotNone(m_rev, f"Missing revision in {p}")
            self.assertIsNotNone(m_down, f"Missing down_revision in {p}")
            down = None if m_down.group(1) == "None" else m_down.group(1).strip("\"'")
            revs[m_rev.group(1)] = down

        self.assertEqual(
            revs,
            {
                "20261216_0001": None,
                "20261219_0002": "20261216_0001",
                "20261221_0003": "20261219_0002",
                "20261222_0004": "20261221_0003",
            },
        )


if __name__ == "__main__":
    unittest.main()
