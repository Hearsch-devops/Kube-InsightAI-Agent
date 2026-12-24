-- Kube-InsightAI-Agentv2.0 — PostgreSQL + pgvector RAG Role Grants (REVIEW ONLY)
-- DO NOT execute automatically from Jenkins, Alembic, or application startup.
-- Run manually as DBA/owner ONLY AFTER:
--   1. Existing roles in kube_insightai are verified live via pg_roles.
--   2. Migrations through 20261223_0005 have been verified on disposable PG17
--      and approved for production.
--
-- Design principles:
--   - Least privilege only; zero PUBLIC permissions.
--   - No broad schema-wide GRANT ALL / CREATE grants to runtime roles.
--   - No SUPERUSER grants to application runtime roles.
--   - No migration/DDL privileges granted to runtime roles.
--   - Does NOT modify existing Batch 1-5 or AUTH-03-A1 security SQL.
--
-- Query validation matrix (verified against repository source):
--   - public.llm_provider_configs : SELECT, INSERT, UPDATE, DELETE
--       app/api/rag_routes.py (rag_health, list_embedding_configs,
--         set_default_embedding_config, update_embedding_config,
--         delete_embedding_config, reconcile_documents)
--       app/rag/pg_embedding_service.py (get_default_embedding_config_row,
--         save_embedding_provider_config, update_embedding_provider_config)
--   - public.rag_documents        : SELECT, INSERT, UPDATE, DELETE
--       app/api/rag_routes.py (list_documents, remove_document)
--       app/rag/ingestion.py (ingest_document_pg, mark_stale_for_model_change,
--         recover_stale_indexing, delete_document_pg)
--       app/rag/pg_retriever.py (JOIN public.rag_documents)
--   - public.rag_chunks           : SELECT, INSERT, DELETE
--       app/rag/ingestion.py (ingest_document_pg does atomic DELETE + INSERT;
--         mark_stale_for_model_change does SELECT)
--       app/rag/pg_retriever.py (SELECT FROM public.rag_chunks)
--       No UPDATE issued by application code (omitted for strict least privilege).
--   - Sequences: None required (all three tables use UUID primary keys).

-- 1. Explicitly revoke PUBLIC access on the three new RAG tables.
REVOKE ALL ON public.llm_provider_configs FROM PUBLIC;
REVOKE ALL ON public.rag_documents        FROM PUBLIC;
REVOKE ALL ON public.rag_chunks           FROM PUBLIC;

-- 2. Central agent runtime role (svc_central_agent — verified in database/security/*.sql)
--    No TRUNCATE, no REFERENCES, no TRIGGER, no DDL, no unused UPDATE on rag_chunks.
GRANT SELECT, INSERT, UPDATE, DELETE
    ON public.llm_provider_configs
    TO svc_central_agent;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON public.rag_documents
    TO svc_central_agent;

GRANT SELECT, INSERT, DELETE
    ON public.rag_chunks
    TO svc_central_agent;

-- 3. Explicitly deny RAG access to isolated boundary roles.
REVOKE ALL ON public.llm_provider_configs FROM svc_ca_signer, svc_executor;
REVOKE ALL ON public.rag_documents        FROM svc_ca_signer, svc_executor;
REVOKE ALL ON public.rag_chunks           FROM svc_ca_signer, svc_executor;

-- 4. Optional role templates (uncomment ONLY after DBA verifies these roles exist):
--    Note: `appadmin` and `kube_insightai_app` were NOT found in the repository's
--    database/ or kubernetes-manifests/ files. Verify with:
--      SELECT rolname, rolcanlogin, rolsuper, rolinherit
--      FROM pg_roles
--      WHERE rolname IN ('appadmin', 'kube_insightai_app', 'svc_central_agent', 'svc_db_migrator');
--
--    If `kube_insightai_app` is the active runtime login role in production:
--      GRANT USAGE ON SCHEMA public TO kube_insightai_app;
--      GRANT SELECT, INSERT, UPDATE, DELETE ON public.llm_provider_configs TO kube_insightai_app;
--      GRANT SELECT, INSERT, UPDATE, DELETE ON public.rag_documents        TO kube_insightai_app;
--      GRANT SELECT, INSERT, DELETE         ON public.rag_chunks           TO kube_insightai_app;
--
--    Ownership: tables should remain owned by `svc_db_migrator` (NOLOGIN).
--    If `appadmin` is the DBA/admin owner role in production, confirm whether
--    it is the approved owner or member of `svc_db_migrator` before executing.

-- 5. Deferred vector index template (REVIEW ONLY — run AFTER embedding model & dimension are locked):
--    NOTE: On pgvector, standard `vector` HNSW indexes support up to 2,000 dimensions.
--      - If dimension <= 2000 (e.g., 768 or 1536):
--          CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_rag_chunks_embedding_hnsw_cosine
--              ON public.rag_chunks
--              USING hnsw ((embedding::vector(768)) vector_cosine_ops)
--              WHERE embedding_dimensions = 768;
--      - If dimension == 3072 (default Gemini embedding-001 output without truncation):
--          CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_rag_chunks_embedding_halfvec_hnsw
--              ON public.rag_chunks
--              USING hnsw ((embedding::halfvec(3072)) halfvec_cosine_ops)
--              WHERE embedding_dimensions = 3072;
