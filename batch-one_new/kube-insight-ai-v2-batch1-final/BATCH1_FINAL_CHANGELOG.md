# Kube-InsightAI V2.0 — Batch 1 Final Changelog

Consolidated deliverable: `kube-insight-ai-v2-batch1-final/`

## Sources Merged
1. **Baseline:** Original full Batch 1 (`kube-insight-ai-v2-batch1.zip`, 153 files).
2. **Corrections:** `kube-insight-ai-v2-batch1-corrected.zip` (5 files).

## Reconciled Changes

### `app/database.py`
- Added `MULTI_CLUSTER_TABLE_NAMES` (`clusters`, `cluster_registration_tokens`, `cluster_agent_credentials`, `cluster_connections`).
- Added `_multi_cluster_schema_ready()` using SQLAlchemy `inspect(engine)`.
- Updated `init_db()` so **PostgreSQL** creates only legacy application tables via `Base.metadata.create_all(bind=engine, tables=legacy_tables)`. Alembic exclusively owns all multi-cluster schema changes and never runs automatically during startup.
- Gated `ensure_local_cluster(db)` on `_multi_cluster_schema_ready()` on PostgreSQL (logs a clear warning directing the operator to run `alembic upgrade head` if unmigrated).
- Preserved SQLite unit-test compatibility (`KUBE_INSIGHTAI_TESTING=1`).

### `app/services/cluster_registry.py`
- Kept all core Batch 1 functions complete and verified:
  - `ensure_local_cluster()`
  - `resolve_cluster_id()`
  - `_user_can_access_cluster()`
  - `create_cluster()`
  - `list_clusters()`
  - `get_cluster()`
  - `update_cluster_status()`
  - `revoke_cluster()`
  - `generate_registration_token()`
  - `hash_registration_token()`
- Added PostgreSQL `with_for_update()` row-level locking in both `generate_registration_token()` and `revoke_cluster()` to prevent concurrent token races and revocation races.
- Removed Batch 2-only `get_enrollment_status()` helper so this consolidated folder remains strictly **Batch 1 only**.

### `alembic/versions/20261216_0001_multi_cluster_registry.py`
- Verified complete `upgrade()` and reverse-ordered `downgrade()`.
- Creates `clusters`, `cluster_registration_tokens`, `cluster_agent_credentials`, and `cluster_connections` with UUID PKs/FKs, partial unique indexes (`uq_clusters_single_local`, `uq_cluster_agent_credentials_certificate_serial`), and check constraints.
- Adds nullable `cluster_id` FKs to `remediation_proposals`, `audit_events`, and `investigation_history`, seeds the singleton Local Cluster, and backfills existing rows.

### `tests/test_cluster_registry.py`
- Added `test_init_db_excludes_multi_cluster_tables_on_postgresql` alongside existing tests covering model constraints, Local Cluster concurrency/idempotency, `"local"` and UUID resolution, RBAC, duplicate names, token entropy/hash/expiry/revocation, history preservation, and Alembic upgrade/backfill/downgrade.

### `docs/multi-cluster/batch-1-database-registry.md`
- Added explicit operator-approved fresh installation, existing-database Alembic adoption (without blindly stamping `head`), upgrade, and downgrade procedures.

## Excluded Items (Strict Scope)
- Zero Batch 2–5 files (no registration API routes, CA service, enrollment service, remote agent, WebSocket router, or frontend multi-cluster UI).
- Zero `.env`, `.venv`, `__pycache__`, `.pyc`, database dumps, or secrets.
