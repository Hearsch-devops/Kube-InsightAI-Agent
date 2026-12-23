-- Kube-InsightAI-Agentv2.0 — AI Evolution Table Role Grants (REVIEW ONLY)
-- DO NOT execute automatically from Jenkins or application startup.
-- Run manually as DBA/owner ONLY AFTER Alembic migration 20261222_0004 completes
-- and existing Batch 1-5 grants have been verified.
--
-- Scope:
--   Grants least-privilege access on the 4 additive tables created by 20261222_0004:
--     1. public.specialist_runs
--     2. public.specialist_findings
--     3. public.predictive_risk_records
--     4. public.prediction_evaluations
--
-- Ownership note:
--   All 4 tables use String/Uuid primary keys (zero PostgreSQL sequences needed).
--   Tables should be owned by `svc_db_migrator` (NOLOGIN). Do NOT convert
--   `svc_db_migrator` to LOGIN and do NOT grant SUPERUSER to `svc_central_agent`.
--
-- Optional dedicated migration login pattern (for DBA review only — commented out):
--   CREATE ROLE svc_db_migration_login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB
--       NOCREATEROLE NOREPLICATION NOBYPASSRLS;
--   GRANT svc_db_migrator TO svc_db_migration_login;
--   -- Set password out-of-band via secret manager / psql \password.
--   -- Migration runner connects as svc_db_migration_login and executes SET LOCAL ROLE svc_db_migrator.

-- Central agent runtime role (reads & writes AI Evolution persistence tables).
GRANT SELECT, INSERT, UPDATE
    ON public.specialist_runs
    TO svc_central_agent;

GRANT SELECT, INSERT, UPDATE
    ON public.specialist_findings
    TO svc_central_agent;

GRANT SELECT, INSERT, UPDATE
    ON public.predictive_risk_records
    TO svc_central_agent;

GRANT SELECT, INSERT, UPDATE
    ON public.prediction_evaluations
    TO svc_central_agent;

-- Explicitly NO grants on AI Evolution tables for:
--   - svc_ca_signer  (isolated CA issuance boundary only)
--   - svc_executor   (remediation execution boundary only)
--   - PUBLIC         (must remain revoked)
REVOKE ALL ON public.specialist_runs         FROM PUBLIC, svc_ca_signer, svc_executor;
REVOKE ALL ON public.specialist_findings     FROM PUBLIC, svc_ca_signer, svc_executor;
REVOKE ALL ON public.predictive_risk_records FROM PUBLIC, svc_ca_signer, svc_executor;
REVOKE ALL ON public.prediction_evaluations  FROM PUBLIC, svc_ca_signer, svc_executor;
