# Kube-InsightAI-Agentv2.0 — Production Migration Pipeline Review & Runbook

**Status:** Prepared for source review and controlled staging/PG17 testing. **Production database was NOT accessed or modified.** Production Alembic revision remains `20261216_0001` as reported.

## 1. Evidence-Based Root Cause Summary

| Finding | Exact Location | Impact | 
| ----- | ----- | ----- | 
| **No migration stage in CI/CD** | `Jenkinsfile` (lines 1–641) | Transitions directly from `Push Execution image` (line 219) to `Deploy to Kubernetes` (line 230). Zero `alembic` commands exist in the pipeline. | 
| **Tests run on SQLite only** | `Jenkinsfile:47-48` | Uses `DATABASE_URL="sqlite:////tmp/kube-insightai-ci-${BUILD_NUMBER}.db"` with `KUBE_INSIGHTAI_TESTING="1"`. PostgreSQL SQL in `20261221_0003` is never executed in CI. | 
| **App startup never migrates PostgreSQL** | `app/database.py:1083-1172` | `init_db()` runs `legacy_metadata.create_all(..., checkfirst=True)` and only logs a warning if Batch 1 `_multi_cluster_schema_ready()` is false. It never runs Alembic, allowing Build 478 to start against revision `20261216_0001`. | 
| **Missing SQL assets in Docker image** | `Dockerfile:21-22` vs `alembic/versions/20261221_0003_auth03_a1_pg_security.py:22,127-128` | `Dockerfile` copies `alembic.ini` and `alembic/` but omits `database/security/`. Running `alembic upgrade` inside `kube-insightaiv2-agent:478` would raise `FileNotFoundError` for `01_pg_security_functions.sql` and `02_cluster_status_trigger.sql`. | 
| **No `DATABASE_URL` identity guard** | `alembic.ini` (no `sqlalchemy.url`) & `alembic/env.py:17-23` | Prefers `os.getenv("DATABASE_URL")` without rejecting SQLite/test DBs or verifying `current_database() == 'kube_insightai'`. | 
| **Role ownership & `NOLOGIN` requirement** | `database/security/01_pg_security_functions.sql:21,51,85,176,201,226`, `02_cluster_status_trigger.sql:71,99`, `03_role_privileges.sql:7` | `20261221_0003` requires roles `svc_db_migrator`, `svc_ca_signer`, and `svc_enrollment_admin` to exist before running, and sets function ownership to `svc_db_migrator` (`NOLOGIN`). | 
| **Missing AI Evolution table grants** | `database/security/03_role_privileges.sql` | Does not cover the 4 new tables created by `20261222_0004` (`specialist_runs`, `specialist_findings`, `predictive_risk_records`, `prediction_evaluations`). | 

## 2. Before / After Pipeline Behavior

| Aspect | Before (Build 478) | After (Proposed) | 
| ----- | ----- | ----- | 
| Migration execution | Absent from `Jenkinsfile` | Explicit `Database Migrations (PostgreSQL)` stage **before** `Deploy to Kubernetes` | 
| Opt-in safety | N/A | Gated by `RUN_DB_MIGRATIONS` (default `false`) and `DRY_RUN_DB_MIGRATIONS` (default `true`) | 
| Failure handling | App deploys against stale schema | Failed migration aborts pipeline immediately before K8s deploy | 
| DB identity verification | None | Validates `postgresql+psycopg://`, rejects `KUBE_INSIGHTAI_TESTING=1`, matches `EXPECTED_DB_NAME` both in URL and live `SELECT current_database()` | 
| Chain integrity | Unchecked in CI | Offline single-head chain check inside `Test` stage | 
| Credentials | Runtime-only (`DB_USERNAME_APP`, `EXECUTOR`, `SIGNER`) | Separate `DB_MIGRATION_URL` Secret Text credential | 
| Container packaging | Missing `database/security/` | `Dockerfile` copies `database/security/` alongside `alembic/` | 

## 3. Exact Jenkins Credentials Matrix

| Credential ID | Type | Status | Purpose | Consumer | 
| ----- | ----- | ----- | ----- | ----- | 
| `DB_MIGRATION_URL` | Secret Text | **NEW (create ONLY after disposable PG17 validation & Step 6 approval)** | Dedicated `postgresql+psycopg://` connection string for `svc_db_migration_login` (NOT `svc_central_agent`, NOT `svc_db_migrator` directly) | `Jenkinsfile` → `Database Migrations (PostgreSQL)` → `scripts/run_db_migrations.sh` | 
| `DB_USERNAME_APP` / `DB_PASSWORD_APP` | Secret Text | Existing (unchanged) | Runtime central agent DB credentials | `kube-insightai-db-credentials` | 
| `DB_USERNAME_EXECUTOR` / `DB_PASSWORD_EXECUTOR` | Secret Text | Existing (unchanged) | Runtime executor DB credentials | `kube-insightai-executor-db-credentials` | 
| `DB_USERNAME_SIGNER` / `DB_PASSWORD_SIGNER` | Secret Text | Existing (unchanged) | Runtime CA signer DB credentials | `kube-insightai-signer-db-credentials` | 

## 4. PostgreSQL Roles & Grants Review

* Do **NOT** execute `database/security/03_role_privileges.sql` as-is (it revokes `PUBLIC` defaults broadly without covering `20261219_0002` incident tables or `20261222_0004` AI Evolution tables).

* Do **NOT** convert `svc_db_migrator` from `NOLOGIN` to `LOGIN` and do **NOT** grant `SUPERUSER` to `svc_central_agent`.

* Prerequisite roles required before `20261221_0003`: `svc_db_migrator` (`NOLOGIN`), `svc_ca_signer` (`LOGIN`), `svc_enrollment_admin` (`LOGIN`).

* Recommended migration login pattern (for DBA review): create `svc_db_migration_login` (`LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`) and `GRANT svc_db_migrator TO svc_db_migration_login;`, then pass `MIGRATION_SET_ROLE=svc_db_migrator`.

* See `database/security/06_ai_evolution_role_grants_REVIEW_ONLY.sql` for least-privilege grants on the 4 AI Evolution tables.

## 5. Mandatory Review Sequence (MUST Complete Before Any Production Credential or Change)

1. **Inspect the actual updated source files and this runbook** (`Jenkinsfile`, `Dockerfile`, `alembic/env.py`, `scripts/run_db_migrations.sh`, `database/security/06_ai_evolution_role_grants_REVIEW_ONLY.sql`, `tests/test_migration_pipeline_safety.py`).
2. **Verify Jenkins migration-stage behavior and fail-closed safeguards** (stage ordering strictly before `Deploy to Kubernetes`, `RUN_DB_MIGRATIONS` default `false`, `DRY_RUN_DB_MIGRATIONS` default `true`, separate `DB_MIGRATION_URL` credential, non-zero exit aborts deploy).
3. **Validate migration ownership, role switching, and all required grants** (confirm `svc_db_migrator` stays `NOLOGIN`, no `SUPERUSER` on runtime roles, review `06_ai_evolution_role_grants_REVIEW_ONLY.sql` plus any missing Batch 5/AUTH-03-A1 grants).
4. **Test all four migrations against a disposable PostgreSQL 17 instance** (`20261216_0001` → `20261219_0002` → `20261221_0003` → `20261222_0004`) **BEFORE creating or using any production migration credential**, explicitly proving:
   * `svc_db_migration_login` → `SET LOCAL ROLE svc_db_migrator` succeeds in isolation.
   * Ownership of functions/triggers/views created by `20261221_0003` lands on `svc_db_migrator`.
   * Post-migration `alembic current` matches `20261222_0004`.
   * Runtime grant checks pass for `svc_central_agent`, `svc_ca_signer`, `svc_enrollment_admin`, and `svc_executor`.
5. **Review the backup and production execution procedure** (verified `pg_dump` backup, rollback/restore plan, dry-run SQL preview inspection).
6. **Only then consider authorizing production changes** — including creating the production `DB_MIGRATION_URL` Jenkins credential.

## 6. Manual Production Execution Procedure (DO NOT Execute Until Step 6 Approval)

1. Take a verified `pg_dump` backup of `kube_insightai` (PostgreSQL 17.12).
2. As DBA, confirm existing roles with `SELECT rolname, rolcanlogin, rolsuper FROM pg_roles WHERE rolname IN ('svc_db_migrator','svc_ca_signer','svc_enrollment_admin','svc_db_migration_login');` and provision any missing role according to approved security SQL.
3. Create Jenkins Secret Text credential `DB_MIGRATION_URL` pointing to `svc_db_migration_login` on `kube_insightai`.
4. Trigger Jenkins with `RUN_DB_MIGRATIONS=true` and `DRY_RUN_DB_MIGRATIONS=true` to verify preflight checks and inspect the generated SQL preview.
5. After DBA review of the SQL preview, trigger Jenkins with `RUN_DB_MIGRATIONS=true`, `DRY_RUN_DB_MIGRATIONS=false`, `EXPECTED_DB_NAME=kube_insightai`, `TARGET_ALEMBIC_REVISION=20261222_0004`, `MIGRATION_SET_ROLE=svc_db_migrator`.
6. Verify `alembic current` reports `20261222_0004` and apply reviewed grants from `06_ai_evolution_role_grants_REVIEW_ONLY.sql` (and any missing Batch 5/AUTH-03-A1 grants).
7. Keep all AI Evolution feature flags `false` until integration testing is signed off.