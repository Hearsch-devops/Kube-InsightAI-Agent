# Kube-InsightAI-Agentv2.0 — RAG Deployment Runbook (Documentation Only)

**Do NOT deploy or flip feature flags in production from this package.**

## 1. Dependencies & Image Build
- `requirements.txt` adds `pgvector>=0.3.6,<0.5.0` while keeping `psycopg[binary]==3.3.6`.
- Rebuild backend container image so `pgvector` and new `app/rag/*.py` + `app/api/rag_routes.py` modules are included.
- Keep Chroma volume/directory intact during transition.

## 2. Environment Variables & Feature Flags
| Variable | Default | Purpose |
| --- | --- | --- |
| `LLM_ENCRYPTION_KEY` | *(existing)* | Reused verbatim by `app/llm/crypto.py` for embedding API keys. |
| `RAG_BACKEND` | `chroma` | Retrieval backend: `chroma` (default) \| `shadow` \| `pgvector`. |
| `RAG_PGVECTOR_ENABLED` | `false` | Master feature flag for Layer 6 RAG context injection into LLM prompts. |

## 3. Rollout Sequencing
1. Run `DATABASE_PROVISIONING_RUNBOOK.md` steps on disposable PG17, then production.
2. Deploy code with `RAG_BACKEND=chroma` and `RAG_PGVECTOR_ENABLED=false` (zero behavioral change).
3. Admin configures default embedding provider (`models/gemini-embedding-001`, `768` dims) via `POST /api/rag/embedding-configs`.
4. Enable Stage 2 dual-write/backfill while comparing manifests via `compare_store_manifests()`.
5. Run Stage 3 shadow evaluation (`evaluate_golden_dataset()`) — require `cross_cluster_leaks == 0`, Recall@k / MRR targets met.
6. Flip `RAG_BACKEND=pgvector` and `RAG_PGVECTOR_ENABLED=true` behind change approval.

## 4. Rollback Strategy
- **Immediate runtime rollback:** Set `RAG_BACKEND=chroma` and `RAG_PGVECTOR_ENABLED=false` (no DB rollback needed).
- **Schema rollback:** `alembic downgrade 20261222_0004` drops only `rag_chunks`, `rag_documents`, and `llm_provider_configs`, preserving `vector`, `llm_config`, and all existing tables.

## 5. Chroma Retirement (Deferred)
Only after a multi-week bake period with clean drift reports and verified backups, approve a separate PR to stop dual-writing and remove Chroma references.
