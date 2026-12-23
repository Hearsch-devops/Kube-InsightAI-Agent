#!/usr/bin/env bash
# Fail-closed PostgreSQL Alembic migration runner for Kube-InsightAI-Agentv2.0.
#
# Guarantees:
#   - Never prints credentials or full DATABASE_URL.
#   - Rejects SQLite, non-psycopg URLs, test mode (KUBE_INSIGHTAI_TESTING=1), and
#     mismatched database names before touching the database.
#   - Verifies single-head Alembic chain and confirms TARGET_ALEMBIC_REVISION exists.
#   - Verifies required PostgreSQL roles exist before attempting 20261221_0003.
#   - Logs pre- and post-migration revisions and fails immediately on mismatch.
#   - Never drops, truncates, resets, stamps, or modifies database roles/grants.
#
# Required environment variables:
#   DATABASE_URL              postgresql+psycopg://USER:PASS@HOST:PORT/DBNAME
#   EXPECTED_DB_NAME          Exact expected database name (e.g. kube_insightai)
#   TARGET_ALEMBIC_REVISION   Exact target revision ID (e.g. 20261222_0004)
#
# Optional environment variables:
#   MIGRATION_SET_ROLE        Role to assume via SET LOCAL ROLE (e.g. svc_db_migrator)
#   DRY_RUN                   Set to "1" to run all checks and emit SQL without mutating DB

set +x
set -euo pipefail

: "${DATABASE_URL:?ERROR: DATABASE_URL must be set.}"
: "${EXPECTED_DB_NAME:?ERROR: EXPECTED_DB_NAME must be set (e.g. kube_insightai).}"
: "${TARGET_ALEMBIC_REVISION:?ERROR: TARGET_ALEMBIC_REVISION must be set (e.g. 20261222_0004).}"

export MIGRATION_REQUIRE_POSTGRES="1"
export MIGRATION_EXPECTED_DB="${EXPECTED_DB_NAME}"
DRY_RUN="${DRY_RUN:-0}"

if [[ "${KUBE_INSIGHTAI_TESTING:-0}" == "1" ]]; then
    echo "ERROR: Refusing to run production migration while KUBE_INSIGHTAI_TESTING=1." >&2
    exit 1
fi

case "${DATABASE_URL}" in
    postgresql+psycopg://*) ;;
    *)
        echo "ERROR: DATABASE_URL must start with postgresql+psycopg:// (SQLite/other drivers rejected)." >&2
        exit 1
        ;;
esac

# Reject obvious test/disposable database names when targeting production.
if [[ "${EXPECTED_DB_NAME}" == "kube_insightai" ]]; then
    LOWER_DB="$(printf '%s' "${EXPECTED_DB_NAME}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${LOWER_DB}" == *test* || "${LOWER_DB}" == *sqlite* ]]; then
        echo "ERROR: Suspicious EXPECTED_DB_NAME '${EXPECTED_DB_NAME}'." >&2
        exit 1
    fi
fi

# 1. Static validation of migration chain & URL target (no credentials logged).
python3 - <<'PY'
import os
import sys
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.engine.url import make_url

url = make_url(os.environ["DATABASE_URL"])
expected_db = os.environ["EXPECTED_DB_NAME"].strip()
target_rev = os.environ["TARGET_ALEMBIC_REVISION"].strip()

if not url.database:
    sys.exit("ERROR: DATABASE_URL is missing an explicit database name.")
if url.database != expected_db:
    sys.exit(
        f"ERROR: DATABASE_URL targets '{url.database}', expected '{expected_db}'."
    )
if "test" in url.database.lower() and expected_db == "kube_insightai":
    sys.exit(f"ERROR: Refusing to migrate test database '{url.database}'.")

print(
    f"[migration-check] target_host={url.host} target_port={url.port or 5432} "
    f"target_db={url.database} expected_rev={target_rev}"
)

cfg = Config("alembic.ini")
script = ScriptDirectory.from_config(cfg)
heads = script.get_heads()
if len(heads) != 1:
    sys.exit(f"ERROR: Expected exactly 1 Alembic head, found {len(heads)}: {heads}")

known_revs = {rev.revision for rev in script.walk_revisions()}
if target_rev not in known_revs:
    sys.exit(
        f"ERROR: TARGET_ALEMBIC_REVISION '{target_rev}' not found in alembic/versions/."
    )
print(f"[migration-check] alembic_chain_ok head={heads[0]} count={len(known_revs)}")
PY

# 2. Live preflight: verify database identity, PostgreSQL version, and required roles.
python3 - <<'PY'
import os
import sys
from sqlalchemy import create_engine, text

url = os.environ["DATABASE_URL"]
expected_db = os.environ["EXPECTED_DB_NAME"].strip()
set_role = os.environ.get("MIGRATION_SET_ROLE", "").strip()

required_roles = ("svc_db_migrator", "svc_ca_signer", "svc_enrollment_admin")

engine = create_engine(url, pool_pre_ping=True)
try:
    with engine.connect() as conn:
        db_name, sess_user, curr_user, pg_ver = conn.execute(
            text(
                "SELECT current_database(), session_user, current_user, "
                "current_setting('server_version')"
            )
        ).one()
        if db_name != expected_db:
            sys.exit(
                f"ERROR: Connected to database '{db_name}', expected '{expected_db}'."
            )
        print(
            f"[migration-preflight] db={db_name} session_user={sess_user} "
            f"current_user={curr_user} pg_version={pg_ver}"
        )

        # Check prerequisite roles required by 20261221_0003 SQL scripts.
        existing = {
            row[0]
            for row in conn.execute(
                text(
                    "SELECT rolname FROM pg_roles WHERE rolname = ANY(:roles)"
                ),
                {"roles": list(required_roles)},
            ).all()
        }
        missing = [r for r in required_roles if r not in existing]
        if missing:
            sys.exit(
                "ERROR: Missing required PostgreSQL roles before migration 20261221_0003: "
                f"{missing}. Provision roles via DBA-approved SQL before running migrations."
            )
        print(f"[migration-preflight] required_roles_present={list(required_roles)}")

        # Confirm session user can assume MIGRATION_SET_ROLE if requested.
        if set_role:
            can_assume = conn.execute(
                text("SELECT pg_has_role(session_user, :r, 'MEMBER')"),
                {"r": set_role},
            ).scalar_one()
            if not can_assume:
                sys.exit(
                    f"ERROR: session_user '{sess_user}' is not a member of role '{set_role}'. "
                    "Cannot safely execute SET LOCAL ROLE."
                )
            print(f"[migration-preflight] role_membership_ok={set_role}")
finally:
    engine.dispose()
PY

# 3. Record pre-migration revision.
PRE_REV="$(alembic current | awk '{print $1}' | head -n 1 || true)"
echo "[migration] pre_revision=${PRE_REV:-<none>}"

if [[ "${DRY_RUN}" == "1" ]]; then
    echo "[migration] DRY_RUN=1 — emitting SQL preview without executing mutations."
    if [[ -n "${PRE_REV}" && "${PRE_REV}" != "${TARGET_ALEMBIC_REVISION}" ]]; then
        alembic upgrade "${PRE_REV}:${TARGET_ALEMBIC_REVISION}" --sql
    elif [[ -z "${PRE_REV}" ]]; then
        alembic upgrade "${TARGET_ALEMBIC_REVISION}" --sql
    else
        echo "[migration] Already at target revision ${TARGET_ALEMBIC_REVISION}."
    fi
    exit 0
fi

# 4. Execute explicit target migration (never implicit/silent skip).
echo "[migration] Running: alembic upgrade ${TARGET_ALEMBIC_REVISION}"
alembic upgrade "${TARGET_ALEMBIC_REVISION}"

# 5. Verify post-migration revision strictly matches target.
POST_REV="$(alembic current | awk '{print $1}' | head -n 1 || true)"
echo "[migration] post_revision=${POST_REV:-<none>}"

if [[ "${POST_REV}" != "${TARGET_ALEMBIC_REVISION}" ]]; then
    echo "ERROR: Post-migration revision '${POST_REV}' does not match expected '${TARGET_ALEMBIC_REVISION}'." >&2
    exit 1
fi

echo "[migration] SUCCESS: database '${EXPECTED_DB_NAME}' verified at revision '${POST_REV}'."
