-- Review-only least-privilege grants for Batch 5 Incident Memory tables.
-- Run manually as appadmin / DB owner AFTER applying Alembic revision 20261219_0002.
-- All six tables use UUID primary keys (no sequences required).
-- Soft-retraction only: intentionally NO DELETE granted to kube_insightai_app.

GRANT USAGE ON SCHEMA public TO kube_insightai_app;

GRANT SELECT, INSERT, UPDATE ON TABLE
  public.incidents,
  public.incident_investigations,
  public.incident_remediations,
  public.resolution_verifications,
  public.incident_links,
  public.incident_knowledge_records
TO kube_insightai_app;

-- Verification query (expected: can_select=true, can_insert=true, can_update=true, can_delete=false):
-- SELECT
--   t.table_name,
--   has_table_privilege('kube_insightai_app', format('public.%I', t.table_name), 'SELECT') AS can_select,
--   has_table_privilege('kube_insightai_app', format('public.%I', t.table_name), 'INSERT') AS can_insert,
--   has_table_privilege('kube_insightai_app', format('public.%I', t.table_name), 'UPDATE') AS can_update,
--   has_table_privilege('kube_insightai_app', format('public.%I', t.table_name), 'DELETE') AS can_delete
-- FROM unnest(ARRAY[
--   'incidents',
--   'incident_investigations',
--   'incident_remediations',
--   'resolution_verifications',
--   'incident_links',
--   'incident_knowledge_records'
-- ]) AS t(table_name)
-- ORDER BY t.table_name;
