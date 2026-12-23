# AUTH-03-A1 Option A Implementation Closure & Security Audit Report

## 1. Summary
Implemented the full **Option A** dedicated PostgreSQL identity separation without weakening `database/security/02_cluster_status_trigger.sql` or adding `kube_insightai_app` to the trigger allowlist. Fixed the latent `"degraded"` cluster-status defect in `app/services/agent_connection_manager.py` without changing database constraints.

## 2. Modified & Added Files (What / Why / Requirement / Tests)

| File | What Changed | Why | Security Requirement | Validated By |
| :--- | :--- | :--- | :--- | :--- |
| `app/db_identities.py` *(new)* | Added dedicated SQLAlchemy pools & context managers for `CENTRAL_AGENT_DATABASE_URL` (`svc_central_agent`) and `ENROLLMENT_ADMIN_DATABASE_URL` (`svc_enrollment_admin`), plus `dispose_identity_engines()`. | Separates privileged cluster-state pools from `kube_insightai_app`, refuses fallback, redacts URLs/passwords in errors. | §1A, §1B (No fallback, no secret leaks) | `tests/test_auth03_a1_option_a_closure.py` |
| `app/services/agent_connection_manager.py` *(modified)* | Kept `cluster.status = "connected"` & `conn.connection_status = "connected"` on active sessions; tracked health in `session.health_status` and `conn.connection_metadata["health_status"]` (`"healthy"` / `"unhealthy"`). | Previously wrote `"degraded"` when `health_status != "healthy"`, which violates `ck_clusters_status` and `02_cluster_status_trigger.sql`. | §2 (Degraded-status defect closure without weakening constraints) | `tests/test_auth03_a1_option_a_closure.py` |
| `app/api/agent_ws_routes.py` *(modified)* | Routed `register_connection()`, `record_heartbeat()`, and `disconnect()` through `central_agent_session()`. Kept read-only cert auth on `SessionLocal()`. | Ensures WebSocket cluster-state mutations run exclusively as `svc_central_agent` and close cleanly with code `1011` if unconfigured. | §1A | `tests/test_auth03_a1_option_a_closure.py` |
| `app/api/cluster_routes.py` *(modified)* | Routed `revoke_remote_cluster()` DB revocation through `enrollment_admin_session()` (returns HTTP `503` if unconfigured) and teardown through `central_agent_session()`. | Ensures cluster revocation runs exclusively as `svc_enrollment_admin` with zero fallback to `kube_insightai_app`. | §1B | `tests/test_auth03_a1_option_a_closure.py` |
| `app/main.py` *(modified)* | Routed `_heartbeat_sweeper()` and `shutdown()` through `central_agent_session()`, and called `dispose_identity_engines()` on exit. | Ensures background stale-heartbeat disconnects use `svc_central_agent` and pools dispose cleanly. Remains migration-free. | §1A, §7 | `tests/test_auth03_a1_option_a_closure.py` |
| `alembic/versions/20261221_0003_auth03_a1_pg_security.py` *(included)* | Includes `REVOKE ALL ON public.v_enrollment_tx_status FROM PUBLIC;` on PG creation. | Closes the `PUBLIC` view exposure window prior to running `03_role_privileges.sql`. | §3 | `tests/test_auth03_a1_batch1_unit.py`, `tests/test_auth03_a1_batch1_pg17.py` |
| `database/security/02_cluster_status_trigger.sql` *(unchanged)* | No modifications. | `kube_insightai_app` remains strictly excluded from `clusters` updates. | §3, §9 | `tests/test_auth03_a1_batch1_unit.py` |
| `database/security/07_rag_pgvector_role_grants_REVIEW_ONLY.sql` *(included)* | Tightened `public.rag_chunks` to `SELECT, INSERT, DELETE`. | Matches actual ORM/SQL queries (atomic `DELETE` + `INSERT`, no `UPDATE`). | Least privilege | Review matrix |
| `database/security/08_provision_auth03_roles_REVIEW_ONLY.sql` *(included)* | Review-only idempotent role creation (`NOINHERIT`, `NOSUPERUSER`, password-free) and explicit `REVOKE UPDATE, DELETE, TRUNCATE ON public.clusters FROM kube_insightai_app`. | Safe DBA provisioning template for Option A roles. | §4 | `tests/test_auth03_a1_batch1_unit.py` |
| `tests/test_auth03_a1_option_a_closure.py` *(new)* | Tests missing URLs, secret redaction, pool isolation, rollback, healthy/unhealthy/disconnect/reconnect lifecycle, admin revocation, and route wiring. | Offline regression coverage for Option A closure. | §5 | Ran offline |
| `tests/test_auth03_a1_batch1_pg17.py` *(modified)* | Added `kube_insightai` refusal guard, PG17 version check, trigger matrix for `kube_insightai_app`/`svc_central_agent`/`svc_enrollment_admin`, immutability, monotonicity, function ownership, and view ACL checks. | Safe runnable PG17 integration validation. | §6 | Skipped offline (no PG17 in sandbox) |

## 3. Credential Provisioning (Zero Secrets in Repo)
1. Provision roles manually using `database/security/08_provision_auth03_roles_REVIEW_ONLY.sql` as a DBA.
2. Set passwords out-of-band via secret manager / `psql \password svc_central_agent` and `psql \password svc_enrollment_admin`.
3. Inject `CENTRAL_AGENT_DATABASE_URL` and `ENROLLMENT_ADMIN_DATABASE_URL` into the agent Deployment from Kubernetes Secrets (using `postgresql+psycopg://`).

## 4. Migration `0002`–`0005` Retention Note
- Migration chain remains `20261216_0001 -> 20261219_0002 -> 20261221_0003 -> 20261222_0004 -> 20261223_0005`.
- `20261222_0004_ai_evolution_tables.py` retains `ON DELETE CASCADE` on `clusters.id` unchanged in this task; documented as a future retention-policy decision requiring separate approval to move to `ON DELETE RESTRICT`.
- Application startup (`app/database.py`) and `Jenkinsfile` remain strictly migration-free.

## 5. Verification Status & Local PG17 Run Commands
- **Executed offline in sandbox:**
  - `python3 -m unittest tests/test_auth03_a1_batch1_unit.py tests/test_auth03_a1_option_a_closure.py -v`
  - `python3 scripts/check_migration_chain.py` → `[ci-migration-chain] ok count=5 head=20261223_0005`
- **NOT executed in sandbox (no PG17 binaries installed):**
  - `tests/test_auth03_a1_batch1_pg17.py` (5 tests skipped cleanly).
  - Run locally against a **disposable** PG17 DB (never `kube_insightai`):
    ```bash
    export PG17_TEST_DATABASE_URL="postgresql+psycopg://<ADMIN_USER>:<PASS>@<HOST>:5432/kube_insightai_test"
    python3 -m unittest tests/test_auth03_a1_batch1_pg17.py -v
    ```
