-- ADR-AUTH-03-A1 Batch 1: Eight Executable Read-Only PostgreSQL 17 Inspection Queries
-- Execution role: Read-only DBA/auditor role (never a runtime service role).
-- All statements are strictly SELECT-only.

-- Q1: Role attributes and memberships
-- Safe: All 4 runtime roles have false privilege flags and member_of = '{}'.
-- Unsafe/Blocker: Any runtime role with superuser/inherit/bypassrls or role membership.
-- Limitation: Does not verify external PgBouncer or app connection pool isolation.
SELECT r.rolname, r.rolsuper, r.rolinherit, r.rolcreaterole, r.rolcreatedb,
       r.rolcanlogin, r.rolreplication, r.rolbypassrls,
       COALESCE(pg_catalog.array_agg(m.rolname) FILTER (WHERE m.rolname IS NOT NULL), '{}') AS member_of
FROM pg_catalog.pg_roles r
LEFT JOIN pg_catalog.pg_auth_members am ON am.member = r.oid
LEFT JOIN pg_catalog.pg_roles m ON m.oid = am.roleid
WHERE r.rolname IN (
    'svc_db_migrator', 'svc_central_agent', 'svc_ca_signer',
    'svc_enrollment_admin', 'svc_executor'
) OR r.rolname NOT LIKE 'pg_%'
GROUP BY r.rolname, r.rolsuper, r.rolinherit, r.rolcreaterole,
         r.rolcreatedb, r.rolcanlogin, r.rolreplication, r.rolbypassrls
ORDER BY r.rolname;

-- Q2: Table-level privileges (including PUBLIC)
-- Safe: Zero PUBLIC grants; zero DELETE on runtime roles; no UPDATE on clusters for svc_ca_signer.
-- Unsafe/Blocker: Any PUBLIC grant, DELETE grant, or is_grantable='YES' on runtime roles.
-- Limitation: Scoped to public schema.
SELECT grantee, table_schema, table_name, privilege_type, is_grantable
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
ORDER BY table_name, grantee, privilege_type;

-- Q3: Column-level privileges
-- Safe: svc_enrollment_admin INSERT excludes signer columns; svc_executor UPDATE limited to execution_status.
-- Unsafe/Blocker: Any signer-owned column writable by admin/central agent.
-- Limitation: Does not inspect view projections (see Q7).
SELECT grantee, table_schema, table_name, column_name, privilege_type, is_grantable
FROM information_schema.role_column_grants
WHERE table_schema = 'public'
ORDER BY table_name, column_name, grantee, privilege_type;

-- Q4: Function ownership and EXECUTE ACLs
-- Safe: Owned by svc_db_migrator; non-NULL proacl without '=X/' (PUBLIC EXECUTE).
-- Unsafe/Blocker: proacl IS NULL, '=X/' present, or runtime-owned function.
-- Limitation: Does not verify search_path (see Q5).
SELECT p.proname AS function_name,
       pg_catalog.pg_get_function_identity_arguments(p.oid) AS args,
       r.rolname AS owner,
       p.prosecdef AS is_security_definer,
       p.proacl AS acl
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
WHERE n.nspname = 'public'
ORDER BY p.proname, args;

-- Q5: SECURITY DEFINER functions and fixed search_path
-- Safe: Only approved helpers have prosecdef=true with search_path=pg_catalog, public.
-- Unsafe/Blocker: Unexpected SECURITY DEFINER or missing search_path in proconfig.
-- Limitation: Does not statically analyze function bodies for dynamic SQL.
SELECT p.proname AS function_name,
       pg_catalog.pg_get_function_identity_arguments(p.oid) AS args,
       r.rolname AS owner,
       p.proconfig AS function_config,
       p.provolatile AS volatility
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
WHERE n.nspname = 'public' AND p.prosecdef = true
ORDER BY p.proname, args;

-- Q6: Trigger definitions and enabled states ('O' required)
-- Safe: trg_clusters_status_guard present with enabled_mode='O' and owner svc_db_migrator.
-- Unsafe/Blocker: Missing trigger, enabled_mode='D', or runtime-owned trigger function.
-- Limitation: Does not execute runtime rejection tests.
SELECT c.relname AS table_name,
       t.tgname AS trigger_name,
       t.tgenabled AS enabled_mode,
       r.rolname AS trigger_fn_owner,
       pg_catalog.pg_get_triggerdef(t.oid) AS definition
FROM pg_catalog.pg_trigger t
JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
WHERE NOT t.tgisinternal AND n.nspname = 'public'
ORDER BY c.relname, t.tgname;

-- Q7: Constraints, indexes, and security-sensitive views
-- Safe: Composite PK on internal_revoked_certs; security_barrier=true on v_enrollment_tx_status.
-- Unsafe/Blocker: Missing check/PK constraint or view exposing secret columns.
-- Limitation: Requires manual review of returned view SQL text.
SELECT c.relname AS object_name,
       con.conname AS constraint_name,
       con.contype AS constraint_type,
       pg_catalog.pg_get_constraintdef(con.oid) AS definition
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
ORDER BY c.relname, con.contype, con.conname;

SELECT tablename, indexname, indexdef
FROM pg_catalog.pg_indexes
WHERE schemaname = 'public'
ORDER BY tablename, indexname;

SELECT c.relname AS view_name, c.reloptions,
       pg_catalog.pg_get_viewdef(c.oid, true) AS definition
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'v' AND n.nspname = 'public'
ORDER BY c.relname;

-- Q8: Parameter ACLs and data invariants
-- Safe: Zero rows returned.
-- Unsafe/Blocker: Any session_replication_role grant or status/revoked_at mismatch.
-- Limitation: enrollment_transactions check runs after migration 20261221_0003.
SELECT 'param_set_privilege' AS check_name,
       pa.parname AS object_id,
       pa.paracl::text AS detail
FROM pg_catalog.pg_parameter_acl pa
WHERE pa.parname = 'session_replication_role'
  AND pa.paracl IS NOT NULL
UNION ALL
SELECT 'cluster_revocation_mismatch' AS check_name,
       c.id::text AS object_id,
       c.status || ' / revoked_at=' || COALESCE(c.revoked_at::text, 'NULL') AS detail
FROM public.clusters c
WHERE (c.status = 'revoked' AND c.revoked_at IS NULL)
   OR (c.status <> 'revoked' AND c.revoked_at IS NOT NULL);
