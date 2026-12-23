# Frontend RAG Integration & API Contracts

All RAG UI features are implemented in additive files matching the existing **Pearl White / Light Spatial Liquid Glass** design (`dashboard-pearl-v2.css`):
- `frontend/dashboard/rag-panel.css`
- `frontend/dashboard/rag-panel.js`

Standalone `frontend/assistant/assistant.js` is **intentionally left untouched**.

## 1. Feature Flags & Cluster Isolation
- UI activates only when **both** backend `/api/rag/health` returns `pgvector_rag_enabled: true` **and** `window.KUBE_RAG_UI_ENABLED !== false`.
- Subscribes to existing `kube:cluster-changed` event from `frontend/dashboard/multi-cluster.js`.
- Immediately aborts in-flight retrieval requests and clears cached citations when the cluster changes; discards late responses whose `cluster_id` no longer matches `window.KubeMultiCluster.getActiveClusterId()`.
- Frontend selection is **never** treated as an authorization boundary — backend `401`/`403` responses remain authoritative and show safe, non-leaky messages.

## 2. Backend API Contracts Used
| Frontend Action | Method & Path | Auth | Request / Response Notes |
| --- | --- | --- | --- |
| Status & feature flag | `GET /api/rag/health` | Authenticated | Returns `{ backend, pgvector_rag_enabled, chat_config_authority, embedding_config_authority, default_embedding_config, chroma_retained }`. |
| Retrieve knowledge | `POST /api/rag/retrieve` | Authenticated + Cluster AuthZ | Sends `{ query, cluster_id, include_global, include_incident_scope, top_k, min_similarity }`. Returns `{ count, embedding_model_id, embedding_dimensions, results[] }`. |
| List embedding providers | `GET /api/rag/embedding-configs` | `admin` only | Returns redacted rows (`has_api_key: bool`, never `encrypted_api_key`). |
| Create/update provider | `POST /api/rag/embedding-configs` | `admin` only | Stores encrypted key via `LLM_ENCRYPTION_KEY`; returns redacted row. |
| Set default provider | `POST /api/rag/embedding-configs/{id}/set-default` | `admin` only | Atomically sets single `is_default=true`. |
| List documents | `GET /api/rag/documents?cluster_id=...` | Authenticated + Cluster AuthZ | Returns `{ id, cluster_id, scope, source_identifier, title, category, content_hash, indexing_status, error_message, indexed_at }[]`. |
| Ingest document | `POST /api/rag/documents/ingest` | Authenticated + Cluster AuthZ | Redacts secrets, chunks, embeds, swaps chunks atomically. |
| Delete document | `DELETE /api/rag/documents/{id}` | Authenticated + Cluster AuthZ | Cascades to chunks. |
| Reconcile lifecycle | `POST /api/rag/documents/reconcile` | `admin` only | Recovers stuck `indexing` rows and marks model-mismatched docs `stale`. |

## 3. Minimal Wiring in `frontend/dashboard/dashboard.html`
1. Add `<link rel="stylesheet" href="rag-panel.css">` in `<head>`.
2. Add admin-only nav button inside `AI INTELLIGENCE` (`data-page="rag-config"`).
3. Add `#ragAdminContainer` section and `<div id="assistantRagCitations"></div>` inside the existing AI Assistant panel.
4. Add `<script src="rag-panel.js"></script>` after `multi-cluster.js`.
