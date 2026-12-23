from logging.config import fileConfig
import os
import re

from alembic import context
from sqlalchemy import engine_from_config, pool, text
from sqlalchemy.engine.url import make_url

from app.database import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

_SAFE_PG_ROLE_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def get_database_url() -> str:
    url = os.getenv("DATABASE_URL") or config.get_main_option("sqlalchemy.url")
    if not url:
        raise RuntimeError(
            "DATABASE_URL must be set to run Alembic migrations."
        )

    require_pg = os.getenv("MIGRATION_REQUIRE_POSTGRES") == "1"
    if require_pg:
        if os.getenv("KUBE_INSIGHTAI_TESTING") == "1":
            raise RuntimeError(
                "Refusing to run PostgreSQL migration while KUBE_INSIGHTAI_TESTING=1."
            )
        if not url.startswith("postgresql+psycopg://"):
            raise RuntimeError(
                "MIGRATION_REQUIRE_POSTGRES=1 requires a postgresql+psycopg:// DATABASE_URL."
            )
        parsed = make_url(url)
        expected_db = os.getenv("MIGRATION_EXPECTED_DB", "").strip()
        if expected_db and parsed.database != expected_db:
            raise RuntimeError(
                f"DATABASE_URL targets database '{parsed.database}', "
                f"expected '{expected_db}'. Aborting migration."
            )
        if not parsed.database:
            raise RuntimeError(
                "DATABASE_URL must specify an explicit target database name."
            )

    return url


def _validate_and_apply_pg_session_guards(connection) -> None:
    """Verify live PostgreSQL database identity and optionally SET LOCAL ROLE."""
    if connection.dialect.name != "postgresql":
        if os.getenv("MIGRATION_REQUIRE_POSTGRES") == "1":
            raise RuntimeError(
                f"Expected PostgreSQL dialect, got '{connection.dialect.name}'."
            )
        return

    expected_db = os.getenv("MIGRATION_EXPECTED_DB", "").strip()
    row = connection.execute(
        text(
            "SELECT current_database(), current_user, session_user, "
            "current_setting('server_version')"
        )
    ).one()
    actual_db, current_usr, session_usr, server_ver = row

    if expected_db and actual_db != expected_db:
        raise RuntimeError(
            f"Connected PostgreSQL database is '{actual_db}', expected '{expected_db}'. "
            "Aborting migration."
        )

    # Optionally switch effective role inside the transaction (e.g. svc_db_migrator)
    # when authenticating via a separate dedicated LOGIN migration role.
    set_role = os.getenv("MIGRATION_SET_ROLE", "").strip()
    if set_role:
        if not _SAFE_PG_ROLE_RE.match(set_role):
            raise RuntimeError(
                f"Invalid MIGRATION_SET_ROLE identifier: '{set_role}'."
            )
        connection.execute(text(f'SET LOCAL ROLE "{set_role}"'))
        effective_usr = connection.execute(text("SELECT current_user")).scalar_one()
        if effective_usr != set_role:
            raise RuntimeError(
                f"Failed to assume role '{set_role}' (current_user='{effective_usr}')."
            )
        current_usr = effective_usr

    # Emit non-secret identity metadata for CI audit logs.
    print(
        f"[alembic-guard] db={actual_db} session_user={session_usr} "
        f"current_user={current_usr} pg_version={server_ver}"
    )


def run_migrations_offline() -> None:
    url = get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = get_database_url()

    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            _validate_and_apply_pg_session_guards(connection)
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
