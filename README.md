# Kube-InsightAI Agent V2.0

**An AI-powered Kubernetes troubleshooting, multi-cluster investigation, and controlled remediation platform built with FastAPI, LangGraph, LangChain, MCP, PostgreSQL/`pgvector`, and Prometheus observability.**

Kube-InsightAI V2.0 combines live cluster evidence collection (via a Model Context Protocol server and remote mTLS WebSocket agents), knowledge retrieval (PostgreSQL/`pgvector` and Chroma compatibility), centralized outbound LLM/embedding security, provider failover with circuit breaking, and a human-approved remediation workflow isolated in a dedicated executor service.

> **Safety boundary:** LLMs never execute Kubernetes mutations directly. Remediation requires an explicit proposal, authorized approval, and explicit execution request routed through the dedicated local executor service. Remote cluster remediation execution is explicitly blocked in code (`app/api/remediation_routes.py`).

> **Environment notice:** Production deployment requires PostgreSQL with the Psycopg 3 driver (`postgresql+psycopg://`). SQLite is strictly restricted to automated tests (`KUBE_INSIGHTAI_TESTING=1`).

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Feature Implementation Status](#2-feature-implementation-status)
3. [Production Architecture](#3-production-architecture)
4. [Architecture Diagram Color Legend](#4-architecture-diagram-color-legend)
5. [Technology Stack](#5-technology-stack)
6. [Application Components](#6-application-components)
7. [AI Investigation Workflow & MCP Integration](#7-ai-investigation-workflow--mcp-integration)
8. [Multi-Cluster Architecture & Security](#8-multi-cluster-architecture--security)
9. [LLM and Embedding Failover](#9-llm-and-embedding-failover)
10. [Centralized AI Outbound Security (Egress Policy)](#10-centralized-ai-outbound-security-egress-policy)
11. [PostgreSQL, pgvector, and RAG Architecture](#11-postgresql-pgvector-and-rag-architecture)
12. [AI-Native Observability](#12-ai-native-observability)
13. [Remediation Safety and Execution](#13-remediation-safety-and-execution)
14. [Frontend Dashboard](#14-frontend-dashboard)
15. [Verified API Route Surface](#15-verified-api-route-surface)
16. [Repository Structure](#16-repository-structure)
17. [Prerequisites & Configuration](#17-prerequisites--configuration)
18. [Local Development & Kubernetes Deployment](#18-local-development--kubernetes-deployment)
19. [Database Migrations](#19-database-migrations)
20. [Testing and Validation](#20-testing-and-validation)
21. [Security Controls and Known Limitations](#21-security-controls-and-known-limitations)
22. [Troubleshooting](#22-troubleshooting)
23. [Roadmap](#23-roadmap)
24. [Contributing & License](#24-contributing--license)

---

## 1. Project Overview

When Kubernetes workloads degrade, operators must correlate pod state, events, logs, deployment specs, and historical incidents across multiple sources. Kube-InsightAI V2.0 unifies these signals behind a role-protected FastAPI backend and Pearl White dashboard:

- **Evidence-first investigation:** LangGraph workflows collect live cluster state through MCP before invoking an LLM.
- **Controlled execution boundary:** Investigation runs in the agent service; destructive/mutating Kubernetes operations run only in the separate `kube-insightaiv2-executor` service after approval and explicit execution confirmation.
- **Multi-cluster foundation:** Centralized cluster registry, remote mTLS enrollment via an isolated CA signer service, and outbound WebSocket transport for remote agents.
- **Resilient AI layer:** Circuit-broken LLM and embedding failover with single retry budgets, probe lease ownership, and fail-closed embedding-space identity validation.
- **Outbound data protection:** Centralized pre-egress sanitization covering K8s Secret payloads, kubeconfigs, credentials, and typed PII masking with metadata-only audit logging.
- **AI-native observability:** Bounded-cardinality Prometheus metrics across infrastructure, MCP, RAG, agent nodes, provider HTTP wire attempts, circuit breakers, and incident memory.

---

## 2. Feature Implementation Status

Status categories distinguish verified repository code from live-cluster operational validation and incomplete items.

| Feature | Implementation Status | Evidence / Source | Limitations |
| :--- | :--- | :--- | :--- |
| FastAPI backend & Auth/RBAC | Implemented and verified | `app/main.py`, `app/auth.py`, `app/api/auth_routes.py`, `app/api/admin_routes.py` | Cluster/user permissions depend on properly configured `AUTH_SECRET_KEY` and DB roles. |
| PostgreSQL + Psycopg 3 enforcement | Implemented and verified | `app/database.py`, `app/db_identities.py` | SQLite permitted only when `KUBE_INSIGHTAI_TESTING=1`. No automatic schema migrations on startup. |
| LangGraph investigation & MCP tools | Implemented and verified | `app/langgraph/`, `app/mcp/`, `app/api/routes.py` | Live tool output depends on RBAC and cluster API/Metrics Server availability. |
| `pgvector` RAG & Chroma dual-store | Implemented and verified | `app/rag/pg_embedding_service.py`, `app/rag/pg_retriever.py`, `app/rag/dual_store.py` | Compatible embedding **fallback** remains disabled pending verified 5-field `EmbeddingSpaceIdentity` provenance. |
| LLM/embedding failover & circuit breakers (Stage A) | Implemented and verified | `app/llm/resilience.py`, `app/llm/llm.py`, `app/rag/pg_embedding_service.py` | Process-local breaker state (`replicas: 1`). Compatible embedding fallback is blocked by fail-closed policy. |
| Bounded Prometheus metrics (Stage B) | Implemented and verified | `app/monitoring/llm_metrics.py`, `agent_metrics.py`, `cluster_metrics.py`, `incident_metrics.py` | No Grafana dashboard JSONs or Alertmanager rules are bundled in the repo. |
| Agent resilience config & probes (Stage C) | Implemented and deployed (reported) | `kubernetes-manifests/agent.yaml`, `docs/runbooks/failover_validation.md` | Reported live on image tag `535` (primary-only). `fallback` JSON configs remain disabled. |
| Outbound data-egress policy (Area A) | Implemented and verified | `app/security/egress_policy.py`, `tests/test_egress_policy.py` | Regex/structural policy only; no local NER model (e.g., Presidio), no region routing matrix, no DB audit table. |
| Dual-mode AI Assistant UI (full-page + popup) | Implemented and verified | `frontend/dashboard/dashboard.js`, `frontend/dashboard/dashboard-pearl-v2.css` | Requires rebuilding the frontend image to take effect in cluster. |
| Multi-cluster registry & mTLS CA signer | Implemented; remote lifecycle pending full prod validation | `app/api/cluster_routes.py`, `app/services/enrollment_service.py`, `app/signer/` | Default Flannel CNI does **not** enforce `NetworkPolicy` objects (`ca-signer/networkpolicy.yaml`). |
| Remote agent WebSocket connectivity | Implemented; requires end-to-end multi-env validation | `app/api/agent_ws_routes.py`, `remote_agent/`, `gateway/nginx.conf.template` | Remote cluster **remediation execution** is explicitly blocked in `app/api/remediation_routes.py`. |
| Local remediation proposal/approval/executor | Implemented and verified | `app/api/remediation_routes.py`, `app/executor/main.py` | Local cluster only. Six executor endpoints implemented; remote execution returns denied. |
| AI Evolution (multi-agent / predictive / historical) | Implemented behind routes | `app/api/ai_evolution_routes.py`, `app/ai_evolution/` | Treat predictive and specialist outputs as advisory; verify against live cluster evidence. |
| Cross-cluster intelligence | Implemented (read/compare status) | `app/api/cross_cluster_routes.py`, `app/cross_cluster/` | Route surface currently exposes `GET /api/v1/cross-cluster/status`. |
| External log-based egress audit persistence | Planned / not implemented | Currently emits structured JSON stdout logs only | No append-only PostgreSQL egress audit table exists. |
| Weighted canary traffic splitting | Not implemented | No Ingress, Gateway API `HTTPRoute`, or service mesh manifests | Current routing is static ClusterIP / Nginx `proxy_pass` / NodePort `30082`. |

---

## 3. Production Architecture

The diagram below reflects verified components, data flows, and trust boundaries in the repository.

```mermaid
flowchart TB
    USER["Operator / Admin (Browser)"]
    REMOTE_AGT["Remote Cluster Agent<br/>(remote_agent/)"]
    EXT_LLM["External LLM Provider<br/>(e.g., LLMFoundry Gemini)"]
    EXT_EMB["External Embedding Provider<br/>(models/gemini-embedding-001)"]

    subgraph NS_APP["Namespace: kube-insightaiv2"]
        FE["Frontend (Nginx)<br/>NodePort 30082"]
        GW["mTLS Gateway (Nginx)<br/>TLS 1.2/1.3 :8443"]

        subgraph AGENT["Agent Deployment (FastAPI :8000)"]
            API["FastAPI Routers & Auth/RBAC"]
            LG["LangGraph Investigation & Planner"]
            EGRESS["Centralized Egress Policy<br/>(app/security/egress_policy.py)"]
            LLM_LAYER["FailoverChatModel /<br/>_EgressGuardedChatModel"]
            RAG_LAYER["RAG Retriever &<br/>EmbeddingProviderClient"]
            OBS["Prometheus /metrics"]
        end

        MCP["MCP Server (:8001)<br/>Kubernetes Tools"]
        EXEC["Executor Service (:8001)<br/>6 Approved Actions"]
    end

    subgraph NS_SIGNER["Namespace: kube-insightai-ca-signer"]
        SIGNER["Remote CA Signer (:8443)<br/>mTLS Custody Boundary"]
    end

    subgraph NS_DB["Namespace: postgresql"]
        PG[("PostgreSQL 17 + pgvector")]
    end

    LOCAL_K8S["Local Kubernetes API"]
    REMOTE_K8S["Remote Kubernetes API"]

    USER --> FE --> API
    REMOTE_AGT -->|"mTLS WSS /api/agents/ws"| GW --> API
    REMOTE_AGT --> REMOTE_K8S

    API --> LG
    LG --> MCP --> LOCAL_K8S
    LG --> RAG_LAYER
    LG --> LLM_LAYER
    API -->|"mTLS :8443"| SIGNER

    LLM_LAYER --> EGRESS --> EXT_LLM
    RAG_LAYER --> EGRESS --> EXT_EMB

    API --> PG
    RAG_LAYER --> PG
    EXEC --> PG
    SIGNER --> PG

    API -->|"EXECUTOR_URL + EXECUTOR_TOKEN"| EXEC --> LOCAL_K8S
    AGENT --- OBS

    classDef frontend fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;
    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;
    classDef execution fill:#FEE2E2,stroke:#DC2626,color:#7F1D1D,stroke-width:2px;
    classDef external fill:#F1F5F9,stroke:#64748B,color:#334155,stroke-width:2px;

    class USER,FE frontend;
    class GW,API,LG,OBS,SIGNER backend;
    class EGRESS,LLM_LAYER,RAG_LAYER ai;
    class MCP,LOCAL_K8S,REMOTE_K8S,REMOTE_AGT infrastructure;
    class PG database;
    class EXEC execution;
    class EXT_LLM,EXT_EMB external;
```

---

## 4. Architecture Diagram Color Legend

| Color | Category | Architectural Responsibility |
| :--- | :--- | :--- |
| Blue (`#DBEAFE`) | Frontend / User | Dashboard UI and operator entry points |
| Purple (`#EDE9FE`) | Backend / Control Plane | FastAPI APIs, Auth/RBAC, LangGraph orchestration, mTLS gateway, CA signer |
| Cyan (`#CFFAFE`) | AI & Egress Security | LLM abstraction, RAG retrieval, outbound egress policy |
| Green (`#D1FAE5`) | Kubernetes / Infrastructure | MCP server, remote agents, Kubernetes APIs |
| Amber (`#FEF3C7`) | Database / Persistence | PostgreSQL 17, `pgvector`, metadata, audit records |
| Red (`#FEE2E2`) | Execution / Remediation | Separate executor service with mutation permissions |
| Slate (`#F1F5F9`) | External Systems | Third-party LLM and embedding provider endpoints |

---

## 5. Technology Stack

Pinned versions reflect `requirements.txt` and repository configuration.

| Layer | Technology / Version | Purpose |
| :--- | :--- | :--- |
| Frontend | Vanilla HTML, CSS, JavaScript | Pearl White dashboard & dual-mode AI Assistant |
| Backend | Python 3.10+, FastAPI, `uvicorn[standard]` | REST API, WebSocket hub, `/metrics` |
| AI Orchestration | LangGraph, LangChain, `langchain-core`, `langchain-openai` | Stateful investigation workflows & chat models |
| Vector Retrieval | `pgvector>=0.3.6,<0.5.0`, `chromadb`, `langchain-chroma` | Embedding storage, similarity search, dual-store compatibility |
| MCP & K8s | `mcp==2.2.0`, `kubernetes==34.1.0` | Structured cluster investigation tools |
| Database & Migrations | PostgreSQL 17, SQLAlchemy, `psycopg[binary]==3.3.6`, `alembic>=1.13.0` | Relational persistence & offline DBA migrations |
| Security & Auth | `pwdlib[argon2]`, `PyJWT`, `cryptography>=45.0.0` | Password hashing, JWT revocation, Fernet encryption, mTLS/CA |
| Observability | `prometheus-client==0.26.0` | Process-local Prometheus metrics exposition |
| Testing | `pytest`, `pytest-asyncio==1.5.0` | Unit, integration, failover, security, and egress tests |
| Packaging & CI/CD | Docker, Kubernetes, Jenkins, Nginx | Multi-image build/push & deployment automation |

---

## 6. Application Components

- **Agent (`app/main.py`, `kube-insightaiv2-agent`):** FastAPI server on port `8000` handling REST APIs, Auth/RBAC, LangGraph workflows, RAG, LLM/embedding failover, outbound egress policy, remote-agent WebSocket hub, and `/metrics`.
- **Frontend (`frontend/`, `kube-insightaiv2-frontend`):** Nginx serving the dashboard (`dashboard.html`, `dashboard.js`, `dashboard-pearl-v2.css`, feature panels) on `NodePort` `30082`.
- **MCP Server (`app/mcp/`, `kube-insightaiv2-mcp`):** Dedicated Kubernetes tool server on port `8001` (`KUBERNETES_MCP_URL=http://kube-insightaiv2-mcp:8001/mcp`).
- **Executor (`app/executor/`, `kube-insightaiv2-executor`):** Isolated remediation execution service on port `8001`, authenticated via `EXECUTOR_TOKEN` with its own database credentials (`kube-insightai-executor-db-credentials`).
- **CA Signer (`app/signer/`, `kube-insightai-ca-signer`):** Remote mTLS certificate signing service in its own namespace (`kube-insightai-ca-signer`), keeping CA private keys out of the agent pod.
- **mTLS Gateway (`gateway/nginx.conf.template`):** Nginx TLS 1.2/1.3 reverse proxy terminating remote-agent client certificates on port `8443` and forwarding `/api/agents/ws` to `kube-insightaiv2-agent`.
- **Remote Agent (`remote_agent/`):** Lightweight agent designed to run inside target remote Kubernetes clusters and dial out over WebSocket.

---

## 7. AI Investigation Workflow & MCP Integration

```mermaid
flowchart TD
    Q(["User Question"]) --> CTX["Resolve Cluster & Namespace Context"]
    CTX --> PLAN["LangGraph Planner / Intent Routing"]
    PLAN --> MCP["Invoke Kubernetes MCP Tools"]
    MCP --> EV["Collect Live Evidence (Pods, Events, Logs)"]
    EV --> RAG["Retrieve RAG Knowledge & Incident Memory"]
    RAG --> EGRESS["Centralized Egress Policy<br/>(Strip Secrets & Mask PII)"]
    EGRESS --> LLM["FailoverChatModel / Primary LLM"]
    LLM --> OUT["Structured Findings & Recommendations"]
    OUT --> DB[("Save Investigation History")]
    DB --> END(["Return Response to Dashboard"])

    classDef frontend fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A,stroke-width:2px;
    classDef backend fill:#EDE9FE,stroke:#7C3AED,color:#4C1D95,stroke-width:2px;
    classDef infrastructure fill:#D1FAE5,stroke:#059669,color:#064E3B,stroke-width:2px;
    classDef ai fill:#CFFAFE,stroke:#0891B2,color:#164E63,stroke-width:2px;
    classDef database fill:#FEF3C7,stroke:#D97706,color:#78350F,stroke-width:2px;

    class Q,END frontend;
    class CTX,PLAN backend;
    class MCP,EV infrastructure;
    class RAG,EGRESS,LLM,OUT ai;
    class DB database;
```

Evidence collection (`app/mcp/`, `app/langgraph/evidence.py`, `timeline.py`, `traceability.py`, `cross_signal_correlation.py`) separates observed Kubernetes facts from LLM hypotheses.

---

## 8. Multi-Cluster Architecture & Security

Multi-cluster management separates cluster metadata, enrollment, certificate signing, transport authentication, and execution boundaries.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Admin
    participant API as Agent API (/api/clusters)
    participant DB as PostgreSQL
    participant Signer as CA Signer (mTLS :8443)
    participant RAgent as Remote Agent
    participant GW as mTLS Gateway (:8443)

    Admin->>API: POST /api/clusters/register
    API->>DB: Store cluster record (local or agent)
    Admin->>API: POST /api/clusters/{id}/enrollment-token
    API->>DB: Store hashed one-time enrollment token
    RAgent->>API: POST /api/clusters/enroll (CSR + token)
    API->>Signer: Request signed client cert (mTLS)
    Signer-->>API: Return signed client cert (CA key stays isolated)
    API-->>RAgent: Return cert + enrollment status
    RAgent->>GW: Outbound WSS /api/agents/ws (client cert verified)
    GW->>API: Forward with X-Kube-InsightAI-Client-Cert & Gateway Auth
    API->>DB: Track connection & heartbeat state
    Note over API,RAgent: Remote remediation execution is explicitly blocked
```

Key verified security properties:
- **CA key isolation:** Agent mounts only the public CA cert (`/etc/kube-insightai/agent-ca/ca.crt`) and mTLS client credentials (`/etc/kube-insightai/signer-client-tls/`). `SIGNER_TRANSPORT_MODE=remote` enforces remote signing with no in-process CA key fallback.
- **Revocation & lifecycle:** Implemented via `POST /api/clusters/{cluster_id}/revoke`, `app/services/revocation_cache.py`, and periodic stale-heartbeat sweeping in `app/main.py` (`_heartbeat_sweeper()`, every `30s`).
- **Gateway auth:** `gateway/nginx.conf.template` enforces `ssl_verify_client on`, `TLSv1.2 TLSv1.3`, and injects `X-Kube-InsightAI-Gateway-Auth`.
- **Execution boundary:** `app/api/remediation_routes.py:644` explicitly denies remote cluster remediation execution (`"Remote cluster remediation execution is not supported."`).

---

## 9. LLM and Embedding Failover

Implemented across `app/llm/resilience.py`, `app/llm/llm.py`, and `app/rag/pg_embedding_service.py`:

- **Circuit breaker & token-owned `HALF_OPEN` probes:** `ProviderCircuitBreaker` tracks `CLOSED (0)`, `HALF_OPEN (1)`, and `OPEN (2)` states in memory (process-local). After `AI_CB_FAILURE_THRESHOLD` consecutive retryable failures, it opens for `AI_CB_RESET_SECONDS`. `ProbeLease(allowed, is_half_open_probe, token)` assigns a monotonic token so only the admitted probe owner can record recovery/failure or release the lease; concurrent callers are denied cleanly.
- **All-providers-open error:** `AllProvidersOpenError(RuntimeError)` distinguishes `open_providers` (`retry_after_seconds >= 0`) from `probing_providers` (`retry_after_seconds=None`).
- **Retryability & exception chaining:** `is_retryable_provider_error()` checks explicit boolean `retryable` flags first, then walks `__cause__`/`__context__` with a cycle guard. Retryable errors (`HTTP 429`, `HTTP 5xx`, timeout, connection reset) trigger failover; non-retryable errors (`HTTP 4xx`, schema/model/dimension mismatches) fail immediately without failover.
- **Single retry budget per provider:** `ChatOpenAI` is configured with `timeout=AI_LLM_TIMEOUT_SECONDS`, `max_retries=0`, and `httpx.HTTPTransport(retries=0)` / `AsyncHTTPTransport(retries=0)`. Wire-level `_ObservedHTTPTransport` / `_ObservedAsyncHTTPTransport` observe actual HTTP attempts.
- **Embedding space safety (`EmbeddingSpaceIdentity`):** Rejects fallback configs and `HTTP 200` responses unless all 5 fields match (`provider_model`, `checkpoint_version`, `tokenizer_preprocessing`, `dimensions`, `normalization`) and response `model` + `dimensions` match the primary configuration (`models/gemini-embedding-001`, `768`, `cosine`). When `EMBEDDING_FALLBACK_PROVIDERS_JSON` is non-empty and primary provenance is unverified, initialization fails closed.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AI_CB_FAILURE_THRESHOLD` | `3` | Consecutive retryable failures before `CLOSED → OPEN` |
| `AI_CB_RESET_SECONDS` | `30` | Cooldown before allowing one `HALF_OPEN` probe |
| `AI_LLM_TIMEOUT_SECONDS` | `30` | Per-attempt LLM HTTP timeout |
| `AI_LLM_MAX_RETRIES` | `0` | Per-provider SDK retry budget (kept `0` so failover owns attempts) |
| `LLM_FALLBACK_PROVIDERS_JSON` | *(unset)* | Optional JSON list of LLM fallbacks; absent = primary-only |
| `EMBEDDING_PRIMARY_SPACE_IDENTITY_JSON` | *(unset)* | Required 5-field primary provenance before any embedding fallback is allowed |
| `EMBEDDING_FALLBACK_PROVIDERS_JSON` | *(unset)* | Disabled by default pending verified compatible mirror |
| `AI_METRICS_ALLOWED_PROVIDERS` | *(unset)* | Optional comma-separated custom provider IDs (max 4 extra on top of 12 built-ins = 16 + `unknown`) |

---

## 10. Centralized AI Outbound Security (Egress Policy)

Implemented in `app/security/egress_policy.py` and enforced at outbound chokepoints in `app/llm/llm.py` (both `FailoverChatModel` and primary-only `_EgressGuardedChatModel`) and `app/rag/pg_embedding_service.py` (`EmbeddingProviderClient.embed_texts()`). `app/rag/security.py` is loaded directly via `importlib` to avoid eager `app/database.py` imports during unit testing.

1. **Structural sanitization:** Strips `kubeconfig` fields (`client-key-data`, `client-certificate-data`, `certificate-authority-data`, `id-token`, `refresh-token`, `auth-provider`) and sensitive Kubernetes `env[].value` entries (`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*API_KEY*`, `*PRIVATE_KEY*`, `*ENCRYPTION_KEY*`, `*DSN*`, `*DATABASE_URL*`).
2. **Credential sanitization:** Reuses `app/rag/security.py:redact_sensitive_text()` (PEM private keys, `Authorization` headers, `sk-`/`AIza`/`AKIA`/`ghp_` tokens, JWTs, DB DSN passwords, K8s `Secret.data`/`stringData`, generic assignments) plus URL query-string credential parameters (`api_key`, `token`, `access_token`, `secret`, `password`, `sig`, `signature`).
3. **Typed PII masking:** Replaces email addresses (`[EMAIL_1]`), formatted phone numbers (`[PHONE_1]`), and Luhn-validated payment-card numbers (`[CARD_1]`) with stable per-request placeholders so LLM correlation still works without exposing raw values. Non-Luhn 16-digit IDs are preserved.
4. **Classification:** Assigns the highest tier detected in the payload: `INTERNAL` (default), `CONFIDENTIAL` (email/phone PII), or `RESTRICTED` (secrets, PEM keys, kubeconfigs, sensitive env values, K8s Secret payloads, Luhn-valid cards).
5. **Policy modes:**
   - `AI_EGRESS_POLICY_MODE`: `enforce` (default; redacts and sends), `audit` (logs what would be redacted without mutating the payload), or `off`.
   - `AI_EGRESS_BLOCK_RESTRICTED`: `false` (default; redacts `RESTRICTED` content before sending) or `true` (raises `EgressPolicyViolation` on `RESTRICTED` payloads when mode is `enforce`).
6. **Metadata-only JSON audit logging:** Emits `llm_egress_audit` JSON containing `policy_version`, `kind`, `provider`, `classification`, `decision`, `redaction_counts`, and `content_sha256` (hash of the **redacted** payload only). Raw secrets, raw PII, and unredacted payloads are never logged.

**Explicit limitations & residual risk:** Regex and structural sanitization cannot guarantee complete prevention of every arbitrary/encoded/domain-specific sensitive string. Treat this layer as defense-in-depth alongside RBAC, least-privilege log access, and provider data-retention contracts. No local NER model (e.g., Presidio), region routing matrix, or append-only DB audit table is currently implemented.

---

## 11. PostgreSQL, pgvector, and RAG Architecture

- **Driver requirement (`app/database.py`):** Production requires `DATABASE_URL` starting with `postgresql+psycopg://` (Psycopg 3). Engine is created with `pool_pre_ping=True`.
- **Testing-only SQLite:** Allowed **only** when `KUBE_INSIGHTAI_TESTING=1` and `DATABASE_URL` starts with `sqlite:///`.
- **RAG & embeddings:** `app/rag/pg_embedding_service.py` stores and retrieves embeddings in PostgreSQL with `pgvector` (`RAG_BACKEND=pgvector`, `RAG_PGVECTOR_ENABLED=true`). Primary embedding configuration uses `models/gemini-embedding-001` (`768` dimensions, `cosine` distance).
- **No automatic migrations:** Neither `app/main.py` nor `Jenkinsfile` runs `alembic upgrade`. Production schema changes follow the offline DBA-controlled SQL migration workflow.

---

## 12. AI-Native Observability

Conventional infrastructure monitoring tracks pod CPU, memory, and restarts. AI-native observability adds provider-wire telemetry, failover state, token accounting, retrieval behavior, and workflow node execution.

All metrics are exposed on `GET /metrics` (default `prometheus_client` registry, process-local per pod):

| Category | Verified Metric Families | Source Module |
| :--- | :--- | :--- |
| **LLM / Provider** | `kube_insightai_llm_requests_total`, `kube_insightai_llm_input_tokens_total`, `kube_insightai_llm_output_tokens_total`, `kube_insightai_llm_token_usage_unavailable_total`, `kube_insightai_llm_request_duration_seconds`, `kube_insightai_llm_failovers_total`, `kube_insightai_llm_circuit_breaker_trips_total`, `kube_insightai_provider_requests_total`, `kube_insightai_provider_request_duration_seconds`, `kube_insightai_logical_failover_outcomes_total`, `kube_insightai_circuit_breaker_state`, `kube_insightai_circuit_breaker_probes_total`, `kube_insightai_embedding_compatibility_rejections_total` | `app/monitoring/llm_metrics.py` |
| **Agent & Workflow** | `kube_insightai_agent_runs_total`, `kube_insightai_agent_run_duration_seconds`, `kube_insightai_agent_errors_total`, `kube_insightai_agent_node_executions_total`, `kube_insightai_agent_node_duration_seconds`, `kube_insightai_agent_node_errors_total` | `app/monitoring/agent_metrics.py` |
| **RAG & MCP** | `kube_insightai_rag_retrievals_total`, `kube_insightai_rag_retrieval_duration_seconds`, `kube_insightai_rag_documents_retrieved`, `kube_insightai_rag_errors_total`, `kube_insightai_mcp_tool_calls_total`, `kube_insightai_mcp_tool_duration_seconds`, `kube_insightai_mcp_tool_errors_total` | `app/monitoring/agent_metrics.py` |
| **Multi-Cluster** | `kube_insightai_remote_agent_connections_active`, `kube_insightai_remote_agent_connection_attempts_total`, `kube_insightai_remote_agent_auth_failures_total`, `kube_insightai_remote_agent_disconnections_total`, `kube_insightai_remote_agent_heartbeat_age_seconds`, `kube_insightai_cluster_mcp_requests_total`, `kube_insightai_cluster_mcp_duration_seconds`, `kube_insightai_remote_agent_protocol_errors_total` | `app/monitoring/cluster_metrics.py` |
| **Incidents & Auth** | `kube_insightai_incident_retrieval_duration_seconds`, `kube_insightai_incident_retrieval_failures_total` (plus `INCIDENT_AUTH_DENIALS_TOTAL`) | `app/monitoring/incident_metrics.py` |
| **Egress Security** | Structured JSON log `llm_egress_audit` (metadata only) | `app/security/egress_policy.py` |

**Not yet implemented (future enhancements):** Pre-built Grafana dashboards, Alertmanager rules, distributed OpenTelemetry tracing across agent/MCP/executor, and Prometheus counters specifically for egress redaction counts.

---

## 13. Remediation Safety and Execution

```mermaid
sequenceDiagram
    autonumber
    actor User as Authorized Operator
    participant API as Agent API (/api/remediation)
    participant DB as PostgreSQL
    participant Exec as Executor Service (:8001)
    participant K8s as Local Kubernetes API

    API->>DB: Create RemediationProposal (pending)
    User->>API: POST /proposals/{id}/approve
    API->>DB: Record ApprovalDecision & approved state
    Note over User,Exec: Approval alone does NOT execute any Kubernetes change
    User->>API: POST /proposals/{id}/execute (explicit confirmation)
    API->>API: Verify cluster is local (remote execution blocked)
    API->>Exec: POST /execute/<action> (Bearer EXECUTOR_TOKEN)
    Exec->>K8s: Execute approved operation
    K8s-->>Exec: Return result
    Exec-->>API: Return execution outcome
    API->>DB: Persist terminal state & AuditEvent
```

Verified executor endpoints (`app/executor/main.py`): `/execute/pod-deletion`, `/execute/deployment-deletion`, `/execute/deployment-restart`, `/execute/deployment-scale`, `/execute/deployment-rollback`, `/execute/deployment-patch` (plus `GET /` and `GET /healthz`).

---

## 14. Frontend Dashboard

Pearl White / Light Spatial Liquid Glass UI (`frontend/dashboard/`):

- **Dual-mode AI Assistant:** Sidebar **AI Assistant** tab (`data-page="ai-assistant"`) opens a full-page window (`960px` centered column, hiding the floating launcher). Clicking the floating **✦** logo (`#assistantLauncher`) or any quick action (`[data-assistant-query]`) opens the compact popup window. Both reuse the same `#assistantPanel`, preserving conversation history, RAG citations, and active cluster selection.
- **Panels:** Overview, Clusters (`multi-cluster.js`), Cross-Cluster (`cross-cluster.js`), Incidents (`incidents-panel.js`), Investigation (`investigation-view.js`), RAG Config (`rag-panel.js`), Remediation Approvals, Logs, LLM Config, and Settings.

---

## 15. Verified API Route Surface

Mounted under `/api` in `app/main.py` (except `GET /` and `GET /metrics`):

| Group | Verified Endpoints |
| :--- | :--- |
| Health & Metrics | `GET /`, `GET /metrics` |
| Auth (`/api/auth`) | `POST /login`, `GET /me`, `POST /logout` |
| Admin (`/api/admin`) | `POST/GET /users`, `DELETE /users/{user_id}`, `PUT /users/{user_id}/password`, `PATCH /users/{user_id}/role`, `PATCH /users/{user_id}/status`, `GET /clusters`, `PUT /users/{user_id}/clusters`, `GET /audit` |
| Core & LLM (`/api`) | `GET /history`, `POST /chat`, `GET /cluster/namespaces`, `GET /cluster/overview`, `GET /cluster/metrics`, `GET /cluster/ingresses`, `GET /cluster/logs`, `GET /recommendations`, `GET/PUT/DELETE /llm/config`, `POST /llm/test` |
| Clusters (`/api/clusters`) | `POST /register`, `POST /{cluster_id}/enrollment-token`, `GET ""`, `POST /enroll`, `GET /{cluster_id}`, `GET /{cluster_id}/enrollment-status`, `POST /{cluster_id}/revoke` |
| Remote Agents (`/api/agents`) | `WEBSOCKET /ws` |
| Remediation (`/api/remediation`) | `GET /proposals`, `GET /proposals/{id}/history`, `POST /proposals/{id}/approve`, `POST /proposals/{id}/reject`, `POST /proposals/{id}/execute` |
| RAG (`/api/rag`) | `GET /health`, CRUD `/embedding-configs`, `POST /documents/ingest`, `GET /documents`, `DELETE /documents/{id}`, `POST /documents/reconcile`, `POST /retrieve`, `GET /evaluation/latest`, `GET /evaluation/history`, `POST /evaluation/run` |
| Incidents (`/api`) | `GET/POST /incidents`, `GET /incidents/summary`, `GET /incidents/{id}`, `POST .../verify|confirm|retract|lifecycle`, `GET .../related`, `GET/POST .../knowledge/...`, `POST /incident-knowledge/{id}/stale|supersede|retract` |
| AI Evolution (`/api/v1/ai-evolution`) | `GET /status`, `POST /investigations/multi-agent`, `POST /predictive/evaluate`, `POST /historical/match` |
| Cross-Cluster (`/api/v1/cross-cluster`) | `GET /status` |

---

## 16. Repository Structure

Derived from the actual repository snapshot (excluding caches, build artifacts, and virtual environments):

```text
kube-insight-ai-agentv-2/
├── app/
│   ├── main.py                      # FastAPI entrypoint, lifespan, /, /metrics
│   ├── auth.py                      # JWT & RBAC helpers
│   ├── database.py                  # PostgreSQL+Psycopg3 engine & ORM models
│   ├── db_identities.py             # Separate DB identity pools
│   ├── rag_models.py                # pgvector / RAG ORM models
│   ├── api/                         # 10 FastAPI routers
│   ├── agent/                       # Core agent graph/state
│   ├── ai_evolution/                # Multi-agent, predictive, historical modules
│   ├── cross_cluster/               # Cross-cluster comparison & scrubber
│   ├── executor/                    # Isolated remediation executor service
│   ├── langgraph/                   # Planner, evidence, RCA, timeline, incident memory
│   ├── llm/                         # FailoverChatModel, resilience, crypto, auth
│   ├── mcp/                         # MCP server/client & Kubernetes tools
│   ├── monitoring/                  # llm/agent/cluster/incident Prometheus metrics
│   ├── rag/                         # pg_embedding_service, retriever, security, evaluation
│   ├── security/                    # Centralized outbound egress policy
│   ├── services/                    # Cluster registry, enrollment, CA, remediation lifecycle
│   └── signer/                      # Remote mTLS CA signer service
├── frontend/
│   ├── assistant/
│   ├── dashboard/                   # Pearl White dashboard, JS/CSS panels
│   └── nginx.conf
├── gateway/
│   └── nginx.conf.template          # Remote-agent mTLS WebSocket proxy
├── remote_agent/                    # Target-cluster remote agent
├── kubernetes-manifests/            # agent, frontend, execution-service, mcp, gateway, ca-signer, database, remote-agent
├── alembic/versions/                # Schema migrations (head: 20261225_0009)
├── docs/runbooks/                   # failover_validation.md
├── tests/                           # Unit, failover, metrics, egress, RAG, API, remediation tests
├── Dockerfile*                      # Agent, executor, frontend, mcp, remote-agent images
├── Jenkinsfile                      # CI/CD build/push/deploy (BUILD_TAG substitution)
├── pytest.ini
└── requirements*.txt
```

---

## 17. Prerequisites & Configuration

- **Required Secret references (`kubernetes-manifests/agent.yaml`):** `kube-insightai-llm` (`LLMFOUNDRY_TOKEN`, `PROJECT_NAME`), `kube-insightai-db-credentials` (`DB_USERNAME`, `DB_PASSWORD`), `kube-insightai-central-agent-db` (`CENTRAL_AGENT_DATABASE_URL`), `kube-insightaiv2-executor-auth` (`EXECUTOR_TOKEN`), `kube-insightai-llm-encryption` (`LLM_ENCRYPTION_KEY`), `kube-insightai-auth` (`AUTH_SECRET_KEY`), `kube-insightai-gateway-auth` (`GATEWAY_AUTH_TOKEN`), `kube-insightai-agent-ca-public` (`ca.crt`), `kube-insightai-signer-client-tls` (`tls.crt`, `tls.key`, `ca.crt`).
- **Optional fallback Secret references (`optional: true`, not created automatically):** `kube-insightai-llm-fallbacks` (`LLM_FALLBACK_1_API_TOKEN`) and `kube-insightai-embedding-fallbacks` (`EMBEDDING_FALLBACK_1_API_TOKEN`).
- **Storage:** `kube-insightai-data-pvc` (`5Gi`, `ReadWriteMany`, NFS `Retain`).
- **Never commit real credentials, tokens, passwords, or private keys.** *(Note: replace any token-like placeholder value in `.env.example` with a clearly synthetic string before public distribution.)*

---

## 18. Local Development & Kubernetes Deployment

```bash
# Local setup
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

Active Kubernetes deployment (`namespace: kube-insightaiv2`):

| Workload | Service / Port | Image Repo (`BUILD_TAG` via Jenkins) |
| :--- | :--- | :--- |
| `kube-insightaiv2-agent` | `ClusterIP :8000` | `95337/kube-insightaiv2-agent` |
| `kube-insightaiv2-executor` | `ClusterIP :8001` | `95337/kube-insightaiv2-execution-image` |
| `kube-insightaiv2-frontend` | `NodePort :80 → 30082` | `95337/kube-insightaiv2-frontend` |
| `kube-insightaiv2-mcp` | `ClusterIP :8001` | `95337/kube-insightaiv2-mcp-server` |

Agent health probes (`GET /:8000`, matching `Dockerfile` `CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]`):
- `startupProbe`: `periodSeconds: 5`, `timeoutSeconds: 3`, `failureThreshold: 24` (`120s` cold-start grace)
- `readinessProbe`: `periodSeconds: 10`, `timeoutSeconds: 3`, `failureThreshold: 3`
- `livenessProbe`: `periodSeconds: 20`, `timeoutSeconds: 3`, `failureThreshold: 3`

**Rollout behavior:** `kube-insightaiv2-agent` runs `replicas: 1` with `strategy: Recreate` (expect a brief ~15–60s interruption during pod replacement).

---

## 19. Database Migrations

- **Confirmed Alembic head:** `20261225_0009` (`20261225_0009_phase4_remediation_lifecycle.py`).
- **Policy:** Offline DBA-controlled SQL migrations only. Neither application startup (`app/main.py`) nor `Jenkinsfile` runs `alembic upgrade`. Never run destructive resets against production databases.

---

## 20. Testing and Validation

`pytest.ini` sets `testpaths = tests`, `pythonpath = .`, `python_files = test_*.py`. Test categories cover failover/resilience (`test_phase2_llm_embedding_failover.py`), Stage B Prometheus metrics (`test_stage_b_failover_metrics.py`), outbound egress policy (`test_egress_policy.py`), `pgvector` RAG (`test_pgvector_rag_complete.py`), remediation lifecycle/API/persistence, remote agent, multi-cluster, and UI suites.

```bash
DATABASE_URL=sqlite:////tmp/kube-insightai-full-suite-test.db \
.venv/bin/python -m pytest -q
```

**Latest user-reported full-suite result (not independently re-executed in this documentation task):** `800 passed, 16 skipped, 1 warning, 35 subtests passed in 26.30s`. Re-run the full suite after any subsequent code change.

---

## 21. Security Controls and Known Limitations

- **Controls verified in code:** Argon2 password hashing, JWT authentication/revocation, RBAC & cluster scoping, Fernet encryption for stored LLM API keys, isolated remote mTLS CA signer, mTLS WebSocket gateway, separate executor token & DB identity, explicit block on remote remediation execution, and centralized outbound egress policy.
- **Known limitations:**
  1. **CNI `NetworkPolicy` enforcement:** As documented in `kubernetes-manifests/ca-signer/networkpolicy.yaml`, default Flannel CNI does **not** enforce `NetworkPolicy` objects. Effective runtime isolation requires Calico, Cilium, or Canal verified in the live cluster.
  2. **`.env.example` hygiene:** Contains a JWT-formatted string in `LLMFOUNDRY_TOKEN` — rotate if real and replace with a synthetic placeholder.
  3. **Egress policy scope:** Deterministic regex/structural filtering reduces leakage risk but does not guarantee zero leakage of arbitrary encoded or unrecognized sensitive data.
  4. **Process-local metrics/breakers:** Accurate for `replicas: 1`; multi-replica scaling requires cross-pod Prometheus aggregation and breaker coordination.

---

## 22. Troubleshooting

- **Initial `Startup probe failed ... connection refused` event:** Normal on cold start (`initialDelaySeconds: 0`) while `uvicorn` imports dependencies and runs `init_db()`. Confirm `Ready: True` and `0` restarts once startup finishes.
- **Safe read-only checks (never dump Secret values):**
  ```bash
  kubectl -n kube-insightaiv2 get pods -o wide
  kubectl -n kube-insightaiv2 logs deploy/kube-insightaiv2-agent --tail=150
  kubectl -n kube-insightaiv2 get deploy kube-insightaiv2-agent \
    -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}{"\n"}{end}' | sort
  ```
- **Failover & rollback runbook:** See `docs/runbooks/failover_validation.md` for staging fault-injection matrices, Prometheus accounting rules, concurrency/recovery checks, and primary-only rollback steps.

---

## 23. Roadmap

- [x] FastAPI backend, PostgreSQL+Psycopg3, Alembic offline migrations
- [x] MCP server integration & LangGraph investigation workflow
- [x] Multi-cluster registry, CA signer isolation, mTLS gateway
- [x] Local remediation proposal/approval/executor separation (remote blocked)
- [x] Stage A LLM/embedding failover & circuit breakers
- [x] Stage B bounded Prometheus failover metrics
- [x] Stage C agent resilience defaults, optional fallback Secrets, health probes
- [x] Lean centralized outbound data-egress policy (`app/security/egress_policy.py`)
- [x] Dual-mode Pearl White AI Assistant (full-page tab + floating popup)
- [ ] Verify live CNI `NetworkPolicy` enforcement (Calico/Cilium/Canal)
- [ ] Independently verify 5-field `EmbeddingSpaceIdentity` before enabling embedding fallback
- [ ] End-to-end validation of remote agent enrollment across separate clusters
- [ ] Grafana dashboards, Alertmanager rules, and OpenTelemetry tracing
- [ ] Append-only PostgreSQL egress audit table & optional local NER (Presidio)
- [ ] Weighted L7 traffic routing if progressive canary rollouts are later required

---

## 24. Contributing & License

Contributions are welcome! Please follow these guidelines:

- Follow modular boundaries (keep frontend, agent, MCP, signer, and executor isolated).
- Use offline DBA-reviewed Alembic migrations for schema changes.
- Never commit secrets or sensitive credentials.
- Preserve explicit approval/execution separation for remediation.
- Add automated tests for every change.

### License

Copyright (c) 2026 Hearschdevops

This project is licensed under the **Apache License, Version 2.0**.

You may obtain a copy of the License in the [LICENSE](LICENSE) file or at:

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
