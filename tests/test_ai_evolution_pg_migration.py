"""Prepared PostgreSQL migration integration tests for revision 20261222_0004.

Skipped automatically when TEST_DATABASE_URL is unset or alembic/sqlalchemy are
unavailable (e.g., offline sandboxes). NEVER run against production databases.
"""

from __future__ import annotations

import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone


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

    def test_same_cluster_prediction_evaluation_integrity_and_cascades(self) -> None:
        from alembic import command
        from alembic.config import Config
        from sqlalchemy import create_engine, text
        from sqlalchemy.exc import IntegrityError

        cfg = Config("alembic.ini")
        cfg.set_main_option("sqlalchemy.url", os.environ["TEST_DATABASE_URL"])
        command.upgrade(cfg, "20261222_0004")

        engine = create_engine(os.environ["TEST_DATABASE_URL"])
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=1)
        cluster_a = str(uuid.uuid4())
        cluster_b = str(uuid.uuid4())
        pred_a = f"pred-{uuid.uuid4().hex[:12]}"
        pred_a2 = f"pred-{uuid.uuid4().hex[:12]}"
        eval_ok = f"eval-{uuid.uuid4().hex[:12]}"
        eval_bad = f"eval-{uuid.uuid4().hex[:12]}"
        eval_cluster_del = f"eval-{uuid.uuid4().hex[:12]}"
        user_id: int

        with engine.begin() as conn:
            user_id = conn.execute(
                text(
                    "INSERT INTO users (username, password_hash, role, is_active) "
                    "VALUES (:u, 'x', 'user', true) RETURNING id"
                ),
                {"u": f"mig0004_{uuid.uuid4().hex[:8]}"},
            ).scalar_one()

            for cid, name in ((cluster_a, f"mig0004-a-{uuid.uuid4().hex[:6]}"), (cluster_b, f"mig0004-b-{uuid.uuid4().hex[:6]}")):
                conn.execute(
                    text(
                        "INSERT INTO clusters (id, name, connection_method, status, created_by, created_at, updated_at) "
                        "VALUES (:id, :name, 'local', 'connected', :uid, :now, :now)"
                    ),
                    {"id": cid, "name": name, "uid": user_id, "now": now},
                )

            for pid in (pred_a, pred_a2):
                conn.execute(
                    text(
                        "INSERT INTO predictive_risk_records ("
                        "prediction_id, cluster_id, resource_identity, category, signal_type, status, "
                        "observation_window_seconds, prediction_horizon_seconds, predicted_condition, "
                        "risk_level, risk_score, confidence, supporting_measurements, baseline_info, "
                        "data_freshness, algorithm_version, lifecycle, created_at, expires_at"
                        ") VALUES ("
                        ":pid, :cid, 'default/Deployment/api', 'memory', 'trend', 'ok', "
                        "300, 900, 'OOMRisk', 'medium', 50.0, 0.7, '[]'::json, '{}'::json, "
                        "'fresh', 'v1', 'new', :now, :exp"
                        ")"
                    ),
                    {"pid": pid, "cid": cluster_a, "now": now, "exp": expires},
                )

            # 1. Same-cluster evaluation MUST succeed.
            conn.execute(
                text(
                    "INSERT INTO prediction_evaluations ("
                    "id, prediction_id, cluster_id, outcome_occurred, evaluation_status, evaluated_at"
                    ") VALUES (:id, :pid, :cid, true, 'true_positive', :now)"
                ),
                {"id": eval_ok, "pid": pred_a, "cid": cluster_a, "now": now},
            )

        # 2. Cross-cluster evaluation (pred_a in cluster_a, evaluation claiming cluster_b) MUST fail.
        with self.assertRaises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO prediction_evaluations ("
                        "id, prediction_id, cluster_id, outcome_occurred, evaluation_status, evaluated_at"
                        ") VALUES (:id, :pid, :cid, true, 'true_positive', :now)"
                    ),
                    {"id": eval_bad, "pid": pred_a, "cid": cluster_b, "now": now},
                )

        # 3. Deleting a prediction MUST cascade to its evaluation.
        with engine.begin() as conn:
            conn.execute(
                text("DELETE FROM predictive_risk_records WHERE prediction_id = :pid"),
                {"pid": pred_a},
            )
            remaining = conn.execute(
                text("SELECT COUNT(*) FROM prediction_evaluations WHERE id = :id"),
                {"id": eval_ok},
            ).scalar_one()
            self.assertEqual(remaining, 0)

        # 4. Existing cluster-level ON DELETE CASCADE remains unchanged.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO prediction_evaluations ("
                    "id, prediction_id, cluster_id, outcome_occurred, evaluation_status, evaluated_at"
                    ") VALUES (:id, :pid, :cid, false, 'false_positive', :now)"
                ),
                {"id": eval_cluster_del, "pid": pred_a2, "cid": cluster_a, "now": now},
            )
            conn.execute(text("DELETE FROM clusters WHERE id = :cid"), {"cid": cluster_a})
            left_preds = conn.execute(
                text("SELECT COUNT(*) FROM predictive_risk_records WHERE prediction_id = :pid"),
                {"pid": pred_a2},
            ).scalar_one()
            left_evals = conn.execute(
                text("SELECT COUNT(*) FROM prediction_evaluations WHERE id = :id"),
                {"id": eval_cluster_del},
            ).scalar_one()
            self.assertEqual(left_preds, 0)
            self.assertEqual(left_evals, 0)

            # Cleanup remaining test fixtures.
            conn.execute(text("DELETE FROM clusters WHERE id = :cid"), {"cid": cluster_b})
            conn.execute(text("DELETE FROM users WHERE id = :uid"), {"uid": user_id})

        command.downgrade(cfg, "20261221_0003")


if __name__ == "__main__":
    unittest.main()
