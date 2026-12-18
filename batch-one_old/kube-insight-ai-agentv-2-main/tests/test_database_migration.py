import os
import subprocess
import sys
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


def test_legacy_database_migration():
    test_database_url = os.getenv("TEST_DATABASE_URL")

    if not test_database_url:
        pytest.skip(
            "Set TEST_DATABASE_URL to a dedicated PostgreSQL test database."
        )

    if not test_database_url.startswith("postgresql+psycopg://"):
        pytest.fail(
            "TEST_DATABASE_URL must use PostgreSQL with the Psycopg 3 driver."
        )

    schema = f"migration_test_{uuid.uuid4().hex}"

    admin_engine = create_engine(
        test_database_url,
        pool_pre_ping=True,
    )

    try:
        # Create an isolated schema for this migration test.
        with admin_engine.begin() as connection:
            connection.execute(
                text(f'CREATE SCHEMA "{schema}"')
            )

        # Configure the application to use only the isolated schema.
        test_url = make_url(test_database_url).update_query_dict(
            {"options": f"-csearch_path={schema}"}
        )

        env = os.environ.copy()
        env["DATABASE_URL"] = test_url.render_as_string(
            hide_password=False
        )

        script = """
from sqlalchemy import inspect, text
from app.database import engine, init_db

init_db()

with engine.connect() as connection:
    columns = {
        column["name"]: column
        for column in inspect(engine).get_columns(
            "remediation_proposals"
        )
    }

    assert "resource_kind" in columns
    assert "resource_name" in columns
    assert "label_selector" in columns
    assert "execution_status" in columns
    assert columns["deployment"]["nullable"] is False

    row = connection.execute(
        text(
            "SELECT deployment, resource_kind, resource_name, "
            "reason, status, execution_enabled, requested_by, "
            "label_selector, execution_status "
            "FROM remediation_proposals WHERE id = 1"
        )
    ).one()

    assert row.deployment == "kube-insightaiv2-agent"
    assert row.resource_kind == "Deployment"
    assert row.resource_name == "kube-insightaiv2-agent"
    assert row.reason == "Legacy proposal"
    assert row.status == "proposed"
    assert row.execution_enabled is False
    assert row.requested_by is None
    assert row.label_selector is None
    assert row.execution_status == "not_started"

# Verify that running the migration again is safe.
init_db()

print("PostgreSQL legacy migration and idempotency passed")
"""

        # Create the legacy table and record in the isolated schema.
        schema_engine = create_engine(
            test_url,
            pool_pre_ping=True,
        )

        try:
            with schema_engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        CREATE TABLE remediation_proposals (
                            id INTEGER PRIMARY KEY,
                            action VARCHAR(100) NOT NULL,
                            namespace VARCHAR(63) NOT NULL,
                            deployment VARCHAR(253) NOT NULL,
                            reason TEXT NOT NULL,
                            status VARCHAR(30) NOT NULL DEFAULT 'proposed',
                            execution_enabled BOOLEAN NOT NULL DEFAULT FALSE,
                            requested_by VARCHAR(255),
                            created_at TIMESTAMP WITH TIME ZONE NOT NULL
                        )
                        """
                    )
                )

                connection.execute(
                    text(
                        """
                        INSERT INTO remediation_proposals (
                            id, action, namespace, deployment, reason,
                            status, execution_enabled, created_at
                        )
                        VALUES (
                            1, 'restart_deployment', 'kube-insightaiv2',
                            'kube-insightaiv2-agent', 'Legacy proposal',
                            'proposed', FALSE, '2026-10-19 00:00:00+00'
                        )
                        """
                    )
                )
        finally:
            schema_engine.dispose()

        result = subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            cwd=os.getcwd(),
        )

        assert result.returncode == 0, result.stdout + result.stderr
        assert (
            "PostgreSQL legacy migration and idempotency passed"
            in result.stdout
        )

    finally:
        # Remove only this test's isolated schema.
        with admin_engine.begin() as connection:
            connection.execute(
                text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            )

        admin_engine.dispose()
