-- Kube-InsightAI-Agentv2.0 — Read-Only Post-Migration Schema Verification (PG17)
-- Covers Alembic revisions 20261219_0002 -> 20261221_0003 -> 20261222_0004 -> 20261223_0005.
-- STRICTLY SELECT-ONLY. Safe to run as a read-only DBA/auditor role after manual migration.

-- 1. Verify Alembic head revision (expect exactly one row: '20261223_0005')
SELECT 'alembic_version' AS check_group,
       version_num AS actual_value,
       CASE WHEN version_num = '20261223_0005' THEN 'PASS' ELSE 'FAIL' END AS status
FROM public.alembic_version;

-- 2. Verify pgvector extension is installed (expected 0.8.7 or compatible)
SELECT 'pgvector_extension' AS check_group,
       COALESCE(extversion, 'MISSING') AS actual_value,
       CASE WHEN extname = 'vector' THEN 'PASS' ELSE 'FAIL' END AS status
FROM pg_catalog.pg_extension
WHERE extname = 'vector';

-- 3. Verify all 17 tables from migrations 0002-0005 exist
WITH expected_tables(migration_rev, table_name) AS (
    VALUES
        ('20261219_0002', 'incidents'),
        ('20261219_0002', 'incident_investigations'),
        ('20261219_0002', 'incident_remediations'),
        ('20261219_0002', 'resolution_verifications'),
        ('20261219_0002', 'incident_links'),
        ('20261219_0002', 'incident_knowledge_records'),
        ('20261221_0003', 'enrollment_transactions'),
        ('20261221_0003', 'admin_auth_nonces'),
        ('20261221_0003', 'internal_request_nonces'),
        ('20261221_0003', 'internal_revoked_certs'),
        ('20261222_0004', 'specialist_runs'),
        ('20261222_0004', 'specialist_findings'),
        ('20261222_0004', 'predictive_risk_records'),
        ('20261222_0004', 'prediction_evaluations'),
        ('20261223_0005', 'llm_provider_configs'),
        ('20261223_0005', 'rag_documents'),
        ('20261223_0005', 'rag_chunks')
)
SELECT e.migration_rev,
       e.table_name,
       COALESCE(r.rolname, 'MISSING') AS owner,
       CASE WHEN t.tablename IS NOT NULL THEN 'PASS' ELSE 'FAIL' END AS status
FROM expected_tables e
LEFT JOIN pg_catalog.pg_tables t
       ON t.schemaname = 'public' AND t.tablename = e.table_name
LEFT JOIN pg_catalog.pg_class c
       ON c.relname = e.table_name
      AND c.relnamespace = (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = 'public')
LEFT JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
ORDER BY e.migration_rev, e.table_name;

-- 4. Verify migration 0003 security functions, trigger, and security_barrier view
SELECT p.proname AS object_name,
       'function' AS object_type,
       r.rolname AS owner,
       p.prosecdef AS is_security_definer,
       p.proconfig AS config,
       CASE WHEN p.proacl IS NOT NULL AND p.proacl::text NOT LIKE '%=X/%' THEN 'PASS' ELSE 'CHECK_ACL' END AS status
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
WHERE n.nspname = 'public'
  AND p.proname IN (
      'hash_lease_token_v1',
      'cert_revocation_lock_key',
      'lock_cluster_for_enrollment',
      'mark_cluster_connecting',
      'purge_expired_internal_request_nonces',
      'purge_expired_admin_auth_nonces',
      'trg_enforce_cluster_status_transitions'
  )
ORDER BY p.proname;

SELECT t.tgname AS trigger_name,
       c.relname AS table_name,
       t.tgenabled AS enabled_mode,
       CASE WHEN t.tgenabled = 'O' THEN 'PASS' ELSE 'FAIL' END AS status
FROM pg_catalog.pg_trigger t
JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND NOT t.tgisinternal
  AND t.tgname = 'trg_clusters_status_guard';

SELECT c.relname AS view_name,
       c.reloptions,
       CASE WHEN c.reloptions @> ARRAY['security_barrier=true'] THEN 'PASS' ELSE 'FAIL' END AS status
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'v'
  AND c.relname = 'v_enrollment_tx_status';

-- 5. Verify migration 0005 key CHECK constraints and indexes
SELECT c.relname AS table_name,
       con.conname AS constraint_name,
       pg_catalog.pg_get_constraintdef(con.oid) AS definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN ('llm_provider_configs', 'rag_documents', 'rag_chunks')
  AND con.contype IN ('c', 'f', 'u')
ORDER BY c.relname, con.contype, con.conname;

SELECT tablename, indexname, indexdef
FROM pg_catalog.pg_indexes
WHERE schemaname = 'public'
  AND tablename IN ('llm_provider_configs', 'rag_documents', 'rag_chunks')
ORDER BY tablename, indexname;

-- 6. Verify RAG table grants and ensure ZERO PUBLIC privileges
SELECT grantee, table_name, privilege_type, is_grantable
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND table_name IN ('llm_provider_configs', 'rag_documents', 'rag_chunks')
ORDER BY table_name, grantee, privilege_type;
