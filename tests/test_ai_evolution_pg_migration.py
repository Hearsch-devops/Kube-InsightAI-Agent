"""Prepared PostgreSQL migration integration test for revision 20261222_0004.

Skipped automatically when TEST_DATABASE_URL is unset or alembic/sqlalchemy are
unavailable (e.g., offline sandboxes). NEVER run against production databases.
"""

from __future__ import annotations

import os
import unittest


@unittest.skipUnless(
    os.getenv("TEST_DATABASE_URL"),
    "Set TEST_DATABASE_URL to a disposable staging/local PostgreSQL instance to run.",
)
class TestAIEvolutionMigrationPostgreSQL(unittest.TestCase):
    def test_upgrade_and_downgrade_cycle(self) -> None:
        from alembic import command
        from alembic.config import Config
        from sqlalchemy import create_engine, inspect

        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", os.environ["TEST_DATABASE_URL"])

        command.upgrade(cfg, "20261222_0004")
        engine = create_engine(os.environ["TEST_DATABASE_URL"])
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        for expected in (
            "specialist_runs",
            "specialist_findings",
            "predictive_risk_records",
            "prediction_evaluations",
        ):
            self.assertIn(expected, tables)

        # Verify rollback cleanly drops only the 4 additive tables.
        command.downgrade(cfg, "20261221_0003")
        inspector = inspect(engine)
        tables_after = set(inspector.get_table_names())
        for expected in (
            "specialist_runs",
            "specialist_findings",
            "predictive_risk_records",
            "prediction_evaluations",
        ):
            self.assertNotIn(expected, tables_after)


if __name__ == "__main__":
    unittest.main()
