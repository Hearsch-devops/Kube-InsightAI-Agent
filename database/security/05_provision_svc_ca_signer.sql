-- ADR-AUTH-03-A1: Least-Privilege PostgreSQL Role Provisioning for svc_ca_signer
-- REFERENCE ONLY — DO NOT execute against live production database without DBA sign-off.
-- Passwords are intentionally NOT included here. Set password via secret management / psql \password.
--
-- Evidence basis:
--   - app/signer/transport.py currently uses in-memory NonceReplayCache (no SQL issued directly).
--   - app/signer/tx_coordinator.py invokes public.cert_revocation_lock_key(TEXT, TEXT) and
--     checks exact revocation identity via injected callback.
--   - database/security/01_pg_security_functions.sql defines SECURITY DEFINER functions scoped
--     strictly to session_user = 'svc_ca_signer'.
--   - database/security/03_role_privileges.sql defines the Batch 1 planned TX B table/column grants.
--
-- Run as bootstrap DBA superuser ONLY after Alembic migration 20261221_0003 is applied.

-- 1. Create role if absent (no privilege inheritance or admin attributes)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'svc_ca_signer') THEN
        CREATE ROLE svc_ca_signer
            LOGIN
            NOINHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

-- 2. Database connect & schema usage only (replace dbname if different)
GRANT CONNECT ON DATABASE kube_insightai TO svc_ca_signer;
GRANT USAGE ON SCHEMA public TO svc_ca_signer;
REVOKE CREATE ON SCHEMA public FROM svc_ca_signer;

-- 3. Minimal EXECUTE grants on Batch 1 security functions owned by svc_db_migrator
GRANT EXECUTE ON FUNCTION public.hash_lease_token_v1(TEXT) TO svc_ca_signer;
GRANT EXECUTE ON FUNCTION public.cert_revocation_lock_key(TEXT, TEXT) TO svc_ca_signer;
GRANT EXECUTE ON FUNCTION public.lock_cluster_for_enrollment(UUID) TO svc_ca_signer;
GRANT EXECUTE ON FUNCTION public.mark_cluster_connecting(UUID, UUID, TEXT) TO svc_ca_signer;
GRANT EXECUTE ON FUNCTION public.purge_expired_internal_request_nonces() TO svc_ca_signer;

-- 4. Table & column grants matching 03_role_privileges.sql (TX B issuance boundary)
-- clusters: read-only (status transitions go exclusively through SECURITY DEFINER mark_cluster_connecting)
GRANT SELECT ON public.clusters TO svc_ca_signer;

-- enrollment_transactions: read + state/lease/bundle column updates only (no INSERT/DELETE)
GRANT SELECT,
      UPDATE (state, lease_owner, lease_token_hash, lease_expires_at, request_fingerprint,
              consumed_at, issued_credential_id, cert_bundle_enc, recovery_key_version,
              recovery_expires_at, updated_at)
    ON public.enrollment_transactions TO svc_ca_signer;

-- cluster_agent_credentials: read + insert issued credentials (no UPDATE/DELETE)
GRANT SELECT, INSERT ON public.cluster_agent_credentials TO svc_ca_signer;

-- cluster_connections: insert initial connection record only (no SELECT/UPDATE/DELETE)
GRANT INSERT ON public.cluster_connections TO svc_ca_signer;

-- audit_events: append-only (no SELECT/UPDATE/DELETE)
GRANT INSERT ON public.audit_events TO svc_ca_signer;

-- internal_request_nonces: replay protection (deletes go through SECURITY DEFINER purge function)
GRANT SELECT, INSERT ON public.internal_request_nonces TO svc_ca_signer;

-- internal_revoked_certs: read-only exact revocation verification (no INSERT/UPDATE/DELETE)
GRANT SELECT ON public.internal_revoked_certs TO svc_ca_signer;

-- Explicitly NO grants on: users, remediation_proposals, incidents, admin_auth_nonces, alembic_version.
-- Explicitly NO sequences needed: all primary keys in 20261216_0001 / 20261221_0003 are UUIDs
-- (audit_events uses integer/serial id — if inserting into audit_events in TX B, verify sequence grant:
--  GRANT USAGE, SELECT ON SEQUENCE public.audit_events_id_seq TO svc_ca_signer;).
