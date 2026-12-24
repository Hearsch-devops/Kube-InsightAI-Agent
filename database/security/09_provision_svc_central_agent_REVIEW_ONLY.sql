-- Kube-InsightAI-Agentv2.0 — Provision svc_central_agent (REVIEW ONLY)
-- Run manually as DBA (appadmin) on kube_insightai.
-- Preserves strict Option A identity separation (NO SUPERUSER, NO INHERIT, NO password embedded).
-- Does NOT modify 02_cluster_status_trigger.sql or kube_insightai_app.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'svc_central_agent') THEN
        CREATE ROLE svc_central_agent
            LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO svc_central_agent;

GRANT SELECT, UPDATE (status, last_seen_at, updated_at, kubernetes_version)
    ON public.clusters TO svc_central_agent;

GRANT SELECT ON public.cluster_agent_credentials TO svc_central_agent;

GRANT SELECT, INSERT,
      UPDATE (connection_status, last_heartbeat_at, disconnected_at, agent_version, connection_metadata)
    ON public.cluster_connections TO svc_central_agent;

GRANT INSERT, SELECT ON public.audit_events TO svc_central_agent;

-- Optional masked view grant (only if public.v_enrollment_tx_status exists)
DO $$
BEGIN
    IF to_regclass('public.v_enrollment_tx_status') IS NOT NULL THEN
        EXECUTE 'GRANT SELECT ON public.v_enrollment_tx_status TO svc_central_agent';
    END IF;
END
$$;

-- After running this script, set the login password interactively in psql:
--   \password svc_central_agent
-- Then store the full URL in Jenkins Secret text credential ID CENTRAL_AGENT_DATABASE_URL:
--   postgresql+psycopg://svc_central_agent:<URL_ENCODED_PASSWORD>@postgres.postgresql.svc.cluster.local:5432/kube_insightai
