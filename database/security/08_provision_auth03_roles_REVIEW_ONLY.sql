-- Kube-InsightAI-Agentv2.0 — AUTH-03-A1 Role Provisioning Template (REVIEW ONLY)
-- DO NOT execute automatically from Jenkins, Alembic, or application startup.
-- Run manually as a bootstrap DBA superuser ONLY after review and approval.
-- Passwords are intentionally NOT included. Set LOGIN role passwords out-of-band
-- via secret management / psql \password.
--
-- Chosen architecture: Option A (Dedicated service identities).
--   - `kube_insightai_app` is deliberately NOT added to the cluster-status
--     trigger allowlist in database/security/02_cluster_status_trigger.sql.
--   - Direct cluster heartbeat/connection updates belong to `svc_central_agent`.
--   - Cluster revocation & pending->enrolling belong to `svc_enrollment_admin`.
--   - Enrollment lease locking & connecting transition belong to `svc_ca_signer`
--     exclusively via SECURITY DEFINER helpers owned by `svc_db_migrator`.

-- 1. Create isolated roles if absent (no SUPERUSER, no INHERIT, no BYPASSRLS)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'svc_db_migrator') THEN
        CREATE ROLE svc_db_migrator
            NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'svc_central_agent') THEN
        CREATE ROLE svc_central_agent
            LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'svc_ca_signer') THEN
        CREATE ROLE svc_ca_signer
            LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'svc_enrollment_admin') THEN
        CREATE ROLE svc_enrollment_admin
            LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'svc_executor') THEN
        CREATE ROLE svc_executor
            LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

-- 2. Database connect & schema usage (never CREATE on schema public for runtime roles)
GRANT CONNECT ON DATABASE kube_insightai
    TO svc_central_agent, svc_ca_signer, svc_enrollment_admin, svc_executor;

GRANT USAGE ON SCHEMA public
    TO svc_central_agent, svc_ca_signer, svc_enrollment_admin, svc_executor;

REVOKE CREATE ON SCHEMA public
    FROM svc_central_agent, svc_ca_signer, svc_enrollment_admin, svc_executor;

-- 3. Explicitly ensure kube_insightai_app does NOT gain bypass privileges
--    on public.clusters or AUTH-03-A1 SECURITY DEFINER functions (only if role exists).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'kube_insightai_app') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON public.clusters FROM kube_insightai_app;
    END IF;
END
$$;
-- Note: After running migration 20261221_0003, apply database/security/03_role_privileges.sql
-- (and 06/07 review-only grant scripts as approved) so table/column/view grants match
-- the exact least-privilege matrix.
