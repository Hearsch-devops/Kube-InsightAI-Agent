-- Review-only least-privilege grants for Phase 3 RAG evaluation persistence.
-- Run manually as appadmin / DB owner AFTER applying Alembic revision 20261225_0008.
-- Evaluation history is append-only (no UPDATE or DELETE granted to kube_insightai_app).

GRANT USAGE ON SCHEMA public TO kube_insightai_app;
GRANT SELECT, INSERT ON TABLE public.rag_evaluation_runs TO kube_insightai_app;

-- Verification query:
-- SELECT
--   has_table_privilege('kube_insightai_app', 'public.rag_evaluation_runs', 'SELECT') AS can_select,
--   has_table_privilege('kube_insightai_app', 'public.rag_evaluation_runs', 'INSERT') AS can_insert,
--   has_table_privilege('kube_insightai_app', 'public.rag_evaluation_runs', 'UPDATE') AS can_update,
--   has_table_privilege('kube_insightai_app', 'public.rag_evaluation_runs', 'DELETE') AS can_delete;
