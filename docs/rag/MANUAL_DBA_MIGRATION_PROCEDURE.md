# Manual DBA Migration Procedure (`20261216_0001` → `20261223_0005`)

This procedure preserves the repository's **manual migration policy**:
- Application startup (`app/database.py`) remains **migration-free**.
- CI/CD (`Jenkinsfile`) remains **migration-free** unless explicitly authorized in a future architecture decision.
- All schema changes, role creation, and grants are executed manually by an authorized DBA after backup and preflight checks.

## Current Baseline (Verified Live State)
- **PostgreSQL image:** `pgvector/pgvector:pg17`
- **`pgvector` extension:** Installed (`0.8.7`)
- **Current Alembic revision:** `20261216_0001`
- **Pending revisions:** `20261219_0002` → `20261221_0003` → `20261222_0004` → `20261223_0005`

---

## Migration Audit Summary

| Revision | Tables Created | Sequence Needed | Risk / Preflight Note |
| :--- | :--- | :--- | :--- |
| `20261219_0002` | `incidents`, `incident_investigations`, `incident_remediations`, `resolution_verifications`, `incident_links`, `incident_knowledge_records` | No (UUID PKs) | Additive. Composite same-cluster FKs backed by `uq_incidents_id_cluster`. Partial unique indexes have both PG and SQLite predicates. |
| `20261221_0003` | `enrollment_transactions`, `admin_auth_nonces`, `internal_request_nonces`, `internal_revoked_certs` | No (UUID/string PKs) | **Critical preflight:** embeds `01_pg_security_functions.sql` and `02_cluster_status_trigger.sql`, which require `svc_db_migrator`, `svc_ca_signer`, and `svc_enrollment_admin` to exist **and** install `trg_clusters_status_guard` on `public.clusters`. Updated to include `REVOKE ALL ON public.v_enrollment_tx_status FROM PUBLIC;`. |
| `20261222_0004` | `specialist_runs`, `specialist_findings`, `predictive_risk_records`, `prediction_evaluations` | No (String PKs) | Additive. `ON DELETE CASCADE` to `clusters.id`. |
| `20261223_0005` | `llm_provider_configs`, `rag_documents`, `rag_chunks` | No (UUID PKs) | Additive. Read-only `pg_extension` check (no `CREATE EXTENSION` attempt). `vector` + `vector_dims(embedding)` compatible with `pgvector 0.8.7`. Leaves `llm_config` untouched. `downgrade()` retains `vector` extension. |

---

## Phase 1: Mandatory Preflight Checks (Read-Only)

Run these queries as a DBA before executing any migration:

```sql
-- 1. Confirm current Alembic revision and pgvector version
SELECT version_num FROM public.alembic_version;
SELECT extname, extversion FROM pg_catalog.pg_extension WHERE extname = 'vector';

-- 2. Confirm roles required by migration 20261221_0003 exist
SELECT rolname, rolcanlogin, rolsuper, rolinherit, rolbypassrls
FROM pg_catalog.pg_roles
WHERE rolname IN (
    'svc_db_migrator', 'svc_central_agent', 'svc_ca_signer',
    'svc_enrollment_admin', 'svc_executor', 'appadmin', 'kube_insightai_app'
)
ORDER BY rolname;

-- 3. Identify the active application connection role(s)
SELECT usename, application_name, count(*)
FROM pg_catalog.pg_stat_activity
WHERE datname = current_database()
GROUP BY usename, application_name
ORDER BY usename;
```

### Hard Stop Gate for `20261221_0003`
`database/security/02_cluster_status_trigger.sql` attaches `trg_clusters_status_guard` (`BEFORE UPDATE ON public.clusters`), which **only permits updates when `session_user` is `svc_central_agent`, `svc_enrollment_admin`, or `svc_ca_signer` (via `mark_cluster_connecting`)**.

- If the live agent currently connects as `appadmin` (or any role other than `svc_central_agent`), applying `20261221_0003` will cause **all `UPDATE public.clusters` queries** (including heartbeats) to fail with `insufficient_privilege`.
- **Required before `0003`:** Either cut the runtime connection pool over to `svc_central_agent`, OR pause at `20261219_0002` until role cutover is scheduled.

---

## Phase 2: Backup & Dry-Run SQL Review

1. Take a full logical backup:
   ```bash
   pg_dump -Fc -h <DB_HOST> -p 5432 -U <DBA_USER> -d kube_insightai \
     -f kube_insightai_pre_0002_to_0005_$(date +%Y%m%d_%H%M%S).dump
   ```
2. Generate offline SQL for DBA review (no DB writes):
   ```bash
   export DATABASE_URL="postgresql+psycopg://<USER>:<PASS>@<HOST>:5432/kube_insightai"
   alembic upgrade 20261216_0001:20261223_0005 --sql > /tmp/kiai_migrations_0002_0005.sql
   ```
3. Verify offline chain integrity:
   ```bash
   python3 scripts/check_migration_chain.py
   # Expect: [ci-migration-chain] ok count=5 head=20261223_0005
   ```

---

## Phase 3: Staged Manual Execution

Set safety guards before running online Alembic upgrades:

```bash
export MIGRATION_REQUIRE_POSTGRES=1
export MIGRATION_EXPECTED_DB=kube_insightai
# Optional if authenticating via a dedicated login role that assumes svc_db_migrator:
# export MIGRATION_SET_ROLE=svc_db_migrator
```

Execute one revision at a time (recommended):

```bash
# Stage 1: Batch 5 Incident Memory
alembic upgrade 20261219_0002

# Stage 2: ADR-AUTH-03-A1 Security Foundation
# (ONLY after Phase 1 confirms required roles and runtime session_user!)
alembic upgrade 20261221_0003

# Stage 3: AI Evolution Tables
alembic upgrade 20261222_0004

# Stage 4: pgvector RAG Tables
alembic upgrade 20261223_0005
```

---

## Phase 4: Review-Only Least-Privilege Role Grants

After `20261223_0005` succeeds, review and manually execute as DBA/owner:
1. `database/security/06_ai_evolution_role_grants_REVIEW_ONLY.sql` (for `0004` tables).
2. `database/security/07_rag_pgvector_role_grants_REVIEW_ONLY.sql` (for `0005` tables):
   - `public.llm_provider_configs`: `SELECT, INSERT, UPDATE`
   - `public.rag_documents`: `SELECT, INSERT, UPDATE, DELETE`
   - `public.rag_chunks`: `SELECT, INSERT, DELETE` (no unused `UPDATE`)
   - `PUBLIC`, `svc_ca_signer`, `svc_executor`: explicitly revoked.
   - Deferred HNSW index: run **only after** locking embedding model and dimensions (`vector(768)` or `halfvec(3072)`).

---

## Phase 5: Post-Migration Verification

Run the read-only verification script:

```bash
psql -h <DB_HOST> -U <READONLY_DBA> -d kube_insightai \
  -f scripts/verify_post_migration_schema.sql
```

Expected checks:
- `alembic_version`: `20261223_0005` (`PASS`)
- `pgvector_extension`: `0.8.7` (`PASS`)
- All 17 tables across `0002`–`0005`: `PASS`
- All 7 security functions, `trg_clusters_status_guard` (`O`), and `v_enrollment_tx_status` (`security_barrier=true`): `PASS`
- Zero `PUBLIC` grants on `llm_provider_configs`, `rag_documents`, and `rag_chunks`

Also verify via the UI:
- Navigate to **AI INTELLIGENCE → RAG Knowledge**.
- Confirm **RAG Provisioning Status** shows **Provisioned**, **Migration: Applied (`20261223_0005`)**, and controls are enabled for admins.

---

## Phase 6: Rollback Procedure

Downgrade strictly in reverse order if required:

```bash
alembic downgrade 20261222_0004   # Drops RAG tables only; retains vector extension
alembic downgrade 20261221_0003   # Drops AI Evolution tables
alembic downgrade 20261219_0002   # Drops 0003 tables, view, trigger, and functions
alembic downgrade 20261216_0001   # Drops Batch 5 Incident Memory tables
```

For destructive or data-loss rollback scenarios, restore the Phase 2 `pg_dump` backup into a clean database and verify before reconnecting the application.
