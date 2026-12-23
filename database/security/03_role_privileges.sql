-- ADR-AUTH-03-A1 Batch 1: Least-Privilege PostgreSQL 17 Role & Grant Specification
-- REFERENCE ONLY — DO NOT execute against live database without DBA sign-off.
-- Passwords are intentionally NOT included here.

-- 1. Create isolated roles (NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS)
--    Execute offline as bootstrap admin only when authorized.
-- CREATE ROLE svc_db_migrator      NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- CREATE ROLE svc_central_agent    LOGIN   NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- CREATE ROLE svc_ca_signer        LOGIN   NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- CREATE ROLE svc_enrollment_admin LOGIN   NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- CREATE ROLE svc_executor         LOGIN   NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- 2. Revoke PUBLIC defaults
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE svc_db_migrator IN SCHEMA public
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE svc_db_migrator IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE svc_db_migrator IN SCHEMA public
    REVOKE ALL ON FUNCTIONS FROM PUBLIC;

-- 3. Schema USAGE only for runtime roles
GRANT USAGE ON SCHEMA public TO svc_central_agent, svc_ca_signer, svc_enrollment_admin, svc_executor;

-- 4. Masked status view for central agent (security_barrier=true)
CREATE OR REPLACE VIEW public.v_enrollment_tx_status
WITH (security_barrier = true) AS
SELECT id, cluster_id, expected_agent_id, state, expires_at,
       consumed_at, issued_credential_id, created_at, updated_at
FROM public.enrollment_transactions;

ALTER VIEW public.v_enrollment_tx_status OWNER TO svc_db_migrator;
REVOKE ALL ON public.v_enrollment_tx_status FROM PUBLIC;
GRANT SELECT ON public.v_enrollment_tx_status TO svc_central_agent;

-- 5. Table & column grants
-- clusters
GRANT SELECT, UPDATE (status, last_seen_at, updated_at, kubernetes_version)
    ON public.clusters TO svc_central_agent;
GRANT SELECT ON public.clusters TO svc_ca_signer; -- NO UPDATE! Locks via SECURITY DEFINER helpers.
GRANT SELECT, INSERT, UPDATE (status, revoked_at, updated_at)
    ON public.clusters TO svc_enrollment_admin;
GRANT SELECT (id, status, revoked_at, connection_method)
    ON public.clusters TO svc_executor;

-- enrollment_transactions
GRANT SELECT,
      UPDATE (state, lease_owner, lease_token_hash, lease_expires_at, request_fingerprint,
              consumed_at, issued_credential_id, cert_bundle_enc, recovery_key_version,
              recovery_expires_at, updated_at)
    ON public.enrollment_transactions TO svc_ca_signer;

GRANT SELECT (id, cluster_id, expected_agent_id, expected_pubkey_sha256, state,
              expires_at, consumed_at, issued_credential_id, created_at, updated_at),
      INSERT (id, cluster_id, expected_agent_id, expected_pubkey_sha256, token_hash,
              challenge_hash, state, expires_at, created_at, updated_at),
      UPDATE (state, updated_at)
    ON public.enrollment_transactions TO svc_enrollment_admin;

-- cluster_agent_credentials
GRANT SELECT ON public.cluster_agent_credentials TO svc_central_agent;
GRANT SELECT, INSERT ON public.cluster_agent_credentials TO svc_ca_signer;
GRANT SELECT, UPDATE (revoked_at) ON public.cluster_agent_credentials TO svc_enrollment_admin;

-- cluster_connections
GRANT SELECT, INSERT,
      UPDATE (connection_status, last_heartbeat_at, disconnected_at, agent_version, connection_metadata)
    ON public.cluster_connections TO svc_central_agent;
GRANT INSERT ON public.cluster_connections TO svc_ca_signer;
GRANT SELECT, UPDATE (connection_status, disconnected_at)
    ON public.cluster_connections TO svc_enrollment_admin;

-- audit_events (append-only for runtime roles)
GRANT INSERT, SELECT ON public.audit_events TO svc_central_agent, svc_enrollment_admin;
GRANT INSERT ON public.audit_events TO svc_ca_signer, svc_executor;

-- nonces & revocation table
GRANT SELECT, INSERT ON public.admin_auth_nonces TO svc_enrollment_admin;
GRANT SELECT, INSERT ON public.internal_request_nonces TO svc_ca_signer;
GRANT SELECT ON public.internal_revoked_certs TO svc_ca_signer;
GRANT SELECT, INSERT ON public.internal_revoked_certs TO svc_enrollment_admin;

-- executor minimal remediation access
GRANT SELECT (id, is_active, role) ON public.users TO svc_executor;
GRANT SELECT (id, cluster_id, status, action, namespace, resource_kind, resource_name,
              label_selector, execution_status, execution_enabled),
      UPDATE (execution_status)
    ON public.remediation_proposals TO svc_executor;

-- 6. AI Evolution tables (Alembic revision 20261222_0004)
--    Explicit least-privilege grants ONLY for svc_central_agent.
--    No PUBLIC grants, no DELETE, no DDL (CREATE/ALTER/DROP), no ownership transfer.
--    All tables remain owned by svc_db_migrator (NOLOGIN).
REVOKE ALL ON public.specialist_runs FROM PUBLIC;
REVOKE ALL ON public.specialist_findings FROM PUBLIC;
REVOKE ALL ON public.predictive_risk_records FROM PUBLIC;
REVOKE ALL ON public.prediction_evaluations FROM PUBLIC;

GRANT SELECT, INSERT ON public.specialist_runs TO svc_central_agent;
GRANT SELECT, INSERT ON public.specialist_findings TO svc_central_agent;
GRANT SELECT, INSERT, UPDATE (lifecycle, risk_level, risk_score)
    ON public.predictive_risk_records TO svc_central_agent;
GRANT SELECT, INSERT ON public.prediction_evaluations TO svc_central_agent;
