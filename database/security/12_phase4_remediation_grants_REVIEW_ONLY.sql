-- Review-only least-privilege grants for Phase 4 Remediation Lifecycle (revision 20261225_0009).
-- Run manually as appadmin / DB owner AFTER applying Alembic revision 20261225_0009.
-- Intentionally NO DELETE, NO TRUNCATE, and NO DDL granted to runtime roles.

GRANT USAGE ON SCHEMA public TO svc_executor;

-- Close pre-existing gaps required by executor authorization and TTL checks:
GRANT SELECT (user_id, cluster_id, role)
    ON TABLE public.user_cluster_bindings TO svc_executor;

GRANT SELECT (id, username, is_active, role, token_version)
    ON TABLE public.users TO svc_executor;

GRANT SELECT (
    id,
    cluster_id,
    status,
    action,
    namespace,
    deployment,
    resource_kind,
    resource_name,
    label_selector,
    execution_status,
    execution_enabled,
    requested_by,
    first_approved_by,
    first_approved_at,
    second_approved_by,
    second_approved_at,
    target_uid,
    created_at,
    action_params,
    approval_binding_hash,
    risk_level,
    pre_state,
    verification_status,
    verification_evidence,
    expires_at,
    parent_proposal_id
) ON TABLE public.remediation_proposals TO svc_executor;

GRANT UPDATE (
    execution_status,
    pre_state,
    verification_status,
    verification_evidence
) ON TABLE public.remediation_proposals TO svc_executor;

-- Append-only audit events (no UPDATE, no DELETE):
GRANT INSERT ON TABLE public.audit_events TO svc_executor;

-- If kube_insightai_app is used as the unified app role for the central API:
-- GRANT SELECT, INSERT, UPDATE ON TABLE public.remediation_proposals TO kube_insightai_app;
-- GRANT SELECT, INSERT ON TABLE public.approval_decisions TO kube_insightai_app;
-- GRANT SELECT, INSERT ON TABLE public.audit_events TO kube_insightai_app;

-- Verification query (expected: can_delete=false on all tables for svc_executor):
-- SELECT
--   t.table_name,
--   has_table_privilege('svc_executor', format('public.%I', t.table_name), 'DELETE') AS can_delete
-- FROM unnest(ARRAY[
--   'remediation_proposals',
--   'approval_decisions',
--   'audit_events',
--   'user_cluster_bindings',
--   'users'
-- ]) AS t(table_name)
-- ORDER BY t.table_name;
