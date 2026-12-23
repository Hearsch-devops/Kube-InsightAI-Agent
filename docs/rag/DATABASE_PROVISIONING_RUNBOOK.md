# Kube-InsightAI-Agentv2.0 — Database Provisioning Runbook (REVIEW ONLY)

**DO NOT execute any command in this document automatically.** Review and run manually by a DBA/platform owner.

## 1. PostgreSQL Image & `pgvector` Requirements
- **Required image:** `pgvector/pgvector:pg17` (PostgreSQL 17 + `pgvector >= 0.7` for optional `halfvec` HNSW support).
- **Manifest check:** Verify `kubernetes-manifests/database/postgres-statefulset.yaml:23` (currently `postgres:17` in repo snapshot) matches production before any StatefulSet restart/rebuild.

## 2. Extension Preflight Checks (Read-Only)
```sql
SELECT version();
SELECT name, default_version, installed_version
FROM pg_available_extensions
WHERE name = 'vector';
SELECT extname, extversion FROM pg_extension WHERE extname = 'vector';
```

## 3. Privileged Extension Provisioning (Separate From `svc_db_migrator`)
Run once per database **as a privileged DBA / database owner** (never grant `SUPERUSER` to `svc_db_migrator`):
```sql
CREATE EXTENSION IF NOT EXISTS vector;
```

## 4. Roles & Least-Privilege Grants
1. Verify live roles in `kube_insightai`:
   ```sql
   SELECT rolname, rolsuper, rolcanlogin, rolcreatedb, rolcreaterole
   FROM pg_roles
   WHERE rolname IN ('appadmin', 'kube_insightai_app', 'svc_central_agent', 'svc_db_migrator');
   ```
2. Review and apply `database/security/07_rag_pgvector_role_grants_REVIEW_ONLY.sql` **only** for roles that actually exist.

## 5. Migration Execution Prerequisites
1. Verify single parent head on host repo: `alembic heads` (confirm `20261222_0004`).
2. Take a verified `pg_dump` backup with checksum before any production migration.
3. Run `alembic upgrade 20261223_0005` as `svc_db_migrator` **only after** disposable PG17 validation passes.
4. **Vector index creation (after embedding dimension lock):**
   - For `D = 768`: `CREATE INDEX ix_rag_chunks_embedding_hnsw_768 ON public.rag_chunks USING hnsw ((embedding::vector(768)) vector_cosine_ops) WHERE embedding_dimensions = 768;`
   - For `D = 3072`: `CREATE INDEX ix_rag_chunks_embedding_halfvec_3072 ON public.rag_chunks USING hnsw ((embedding::halfvec(3072)) halfvec_cosine_ops) WHERE embedding_dimensions = 3072;`

## 6. Disposable PostgreSQL 17 Integration Test Setup
```bash
docker run --rm --name kube-pgvector-test \
  -e POSTGRES_DB=kube_insightai_rag_test \
  -e POSTGRES_PASSWORD=disposable_test_only \
  -p 127.0.0.1:55432:5432 \
  pgvector/pgvector:pg17
```
Enable extension inside the disposable container only, then export:
```bash
export TEST_PGVECTOR_URL="postgresql+psycopg://postgres:disposable_test_only@127.0.0.1:55432/kube_insightai_rag_test"
python3 -m unittest -v tests/test_pgvector_rag_complete.py
```
Never point `TEST_PGVECTOR_URL` at `kube_insightai`.
