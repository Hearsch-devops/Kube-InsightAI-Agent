# Batch 1 — Multi-Cluster Database Models, Alembic Migration & Cluster Registry

## Overview

Batch 1 establishes the database foundation and cluster registry service for **Kube-InsightAI V2.0**:

- **Models (`app/database.py`):**
  - `Cluster` (`clusters`) — UUID PK, unique `name`, `connection_method` (`local` | `agent`), `status`, partial unique index `uq_clusters_single_local`.
  - `ClusterRegistrationToken` (`cluster_registration_tokens`) — unique SHA-256 `token_hash` (never plaintext), `expires_at`, `consumed_at`, `revoked_at`.
  - `ClusterAgentCredential` (`cluster_agent_credentials`) — unique `agent_id`, partial unique `certificate_serial`, `certificate_fingerprint`, `expires_at`, `revoked_at`.
  - `ClusterConnection` (`cluster_connections`) — connection lifecycle and heartbeat history.
  - Nullable UUID `cluster_id` foreign keys added to `RemediationProposal`, `AuditEvent`, and `InvestigationHistory`.
- **Service (`app/services/cluster_registry.py`):** Complete registry service with 256-bit registration tokens (SHA-256 hashed, 900s default TTL), PostgreSQL row-level locking (`with_for_update()`), idempotent Local Cluster seeding, `"local"` resolution, and history-preserving revocation.
- **Migration (`alembic/versions/20261216_0001_multi_cluster_registry.py`):** Complete `upgrade()` and reverse-ordered `downgrade()` with Local Cluster seeding and backfill of legacy rows.

## Migration Ownership Architecture

- On **PostgreSQL**, **Alembic** exclusively owns the four multi-cluster tables (`clusters`, `cluster_registration_tokens`, `cluster_agent_credentials`, `cluster_connections`) and the `cluster_id` columns on legacy tables.
- `app/database.py:init_db()` creates only legacy application tables via `Base.metadata.create_all(bind=engine, tables=legacy_tables)`. It **never** creates multi-cluster tables before Alembic runs and **never** runs migrations automatically at startup.
- `ensure_local_cluster()` runs only after `_multi_cluster_schema_ready()` confirms all four multi-cluster tables exist.
- On **SQLite test databases** (`KUBE_INSIGHTAI_TESTING=1`), `init_db()` creates all tables and seeds the Local Cluster for fast isolated testing.

## Procedure 1 — Fresh PostgreSQL Installation

1. Configure `DATABASE_URL="postgresql+psycopg://<user>:<pass>@<host>:5432/<db>"`.
2. Start the application **or** run legacy table creation so `users`, `remediation_proposals`, `audit_events`, and `investigation_history` exist (`init_db()` logs a safe warning that multi-cluster migration is pending).
3. Run:
   ```bash
   alembic upgrade head
   ```
4. Verify the migration:
   ```bash
   alembic current
   ```
   Expected output: `20261216_0001 (head)`.

## Procedure 2 — Adopting Alembic on an Existing PostgreSQL Database

**Never blindly run `alembic stamp head`.** Follow this operator-approved sequence:

1. **Back up the database** (`pg_dump`) and verify the backup can be restored.
2. **Inspect the live schema** before running any migration:
   ```sql
   SELECT table_name FROM information_schema.tables
   WHERE table_schema = 'public' ORDER BY table_name;
   ```
   Confirm `users`, `remediation_proposals`, `audit_events`, and `investigation_history` exist, and confirm the four multi-cluster tables do **not** already exist.
3. **If the four multi-cluster tables do NOT exist (normal pre-Batch 1 DB):**
   ```bash
   alembic upgrade head
   ```
   This creates the four tables, adds nullable `cluster_id` columns, seeds the singleton Local Cluster, and backfills all existing rows in `remediation_proposals`, `audit_events`, and `investigation_history`.
4. **If the four multi-cluster tables were accidentally pre-created outside Alembic:**
   - Stop the application.
   - Verify column types, FKs, indexes, and check constraints match `alembic/versions/20261216_0001_multi_cluster_registry.py` exactly, and confirm `cluster_id` columns exist and are backfilled.
   - Only **after** operator verification of schema parity, record the revision:
     ```bash
     alembic stamp 20261216_0001
     ```
5. **Verify row counts and Local Cluster:**
   ```sql
   SELECT id, name, connection_method, status FROM clusters WHERE connection_method = 'local';
   SELECT COUNT(*) FROM remediation_proposals WHERE cluster_id IS NULL;
   SELECT COUNT(*) FROM audit_events WHERE cluster_id IS NULL;
   SELECT COUNT(*) FROM investigation_history WHERE cluster_id IS NULL;
   ```
   All three `NULL` counts should be `0`.

Destructive operation: alembic downgrade base permanently deletes all multi-cluster registry data, including clusters, registration tokens, agent credentials, and connection history. Back up the database and obtain explicit operator approval before proceeding.

## Procedure 3 — Safe Downgrade

```bash
alembic downgrade base
```

Drops `cluster_id` foreign keys, indexes, and columns from legacy tables (preserving all existing legacy rows), then drops `cluster_connections`, `cluster_agent_credentials`, `cluster_registration_tokens`, and `clusters` in reverse dependency order.

## Testing

```bash
pytest tests/test_cluster_registry.py -v
pytest tests/test_database_migration.py tests/test_remediation_persistence.py -v
```
