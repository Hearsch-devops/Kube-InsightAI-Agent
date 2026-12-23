# Kube-InsightAI-Agentv2.0 — AI Evolution Architecture

This package implements three additive AI Evolution capabilities on top of the existing Kube-InsightAI-Agentv2.0 architecture without replacing or duplicating existing MCP, Prometheus, RAG, Incident Memory, or AUTH-03-A1 security components.

## 1. Component Architecture

```mermaid
flowchart TB
    API["FastAPI Router (/api/v1/ai-evolution)"] --> CFG["AIEvolutionConfig (Feature Flags & Budgets)"]
    API --> ORCH["InvestigationOrchestrator (Phase A)"]
    API --> PRED["PredictiveIntelligenceEngine (Phase B)"]
    API --> HIST["HistoricalIncidentMatcher (Phase C)"]

    ORCH --> W1["Wave 1: Parallel (Bounded)"]
    ORCH --> W2["Wave 2: Sequential (Dependent)"]
    W1 --> S1["k8s_workload (MCP)"]
    W1 --> S2["logs_events (MCP)"]
    W1 --> S3["metrics_performance (Existing Prometheus)"]
    W1 --> S4["network_dependency (MCP)"]
    W2 --> S5["config_change (MCP + Redaction)"]

    ORCH --> CF["Conflict Detector & Confidence Penalty"]
    ORCH -. optional enrichment .-> HIST
    ORCH -. optional enrichment .-> PRED

    HIST --> IM["Batch 5 Incident Memory Contracts"]
    PRED --> ST["Batch 6 Phase 6B-Core Statistical Thresholds"]
```

## 2. Independent Feature Flags

All capabilities default to `False` for safe incremental rollout:

| Environment Variable | Default | Scope |
|---|---|---|
| `AI_EVOLUTION_MULTI_AGENT_ENABLED` | `false` | Phase A orchestrator and 5 read-only specialists |
| `AI_EVOLUTION_PREDICTIVE_ENABLED` | `false` | Phase B deterministic statistical risk engine |
| `AI_EVOLUTION_HISTORICAL_ENABLED` | `false` | Phase C cluster-scoped incident matching and recurrence |

## 3. Operational & Resource Budgets

| Environment Variable | Default | Bounds | Purpose |
|---|---|---|---|
| `AI_EVOLUTION_MAX_CONCURRENCY` | `3` | `1..5` | Parallel specialist thread cap |
| `AI_EVOLUTION_SPECIALIST_TIMEOUT_S` | `15.0` | `1.0..60.0` | Per-specialist timeout |
| `AI_EVOLUTION_MAX_INVESTIGATION_S` | `60.0` | `5.0..180.0` | Total orchestration wall-clock cap |
| `AI_EVOLUTION_MAX_RETRIES` | `1` | `0..3` | Max retry attempts per specialist |
| `AI_EVOLUTION_MAX_LLM_CALLS` | `6` | `0..20` | Hard LLM invocation cap |
| `AI_EVOLUTION_MAX_EVIDENCE_ITEMS` | `50` | `5..200` | Max findings retained per investigation |
| `AI_EVOLUTION_MAX_TOKEN_BUDGET` | `8000` | `500..32000` | Token budget ceiling |
| `AI_EVOLUTION_MIN_BASELINE_SAMPLES` | `12` | `6..100` | Minimum samples for baseline statistics |
| `AI_EVOLUTION_MIN_TREND_TIMESTAMPS` | `6` | `4..50` | Minimum unique timestamps for OLS trend |
| `AI_EVOLUTION_MAX_SAMPLES_PER_METRIC` | `1000` | `50..1000` | Series cap aligned with Phase 6B-Core |
| `AI_EVOLUTION_MAX_WINDOW_S` | `86400` | `300..86400` | Max 24h evaluation window |
| `AI_EVOLUTION_MAX_METRIC_STALENESS_S` | `300` | `30..3600` | Stale data threshold |
| `AI_EVOLUTION_MIN_SCRAPE_COVERAGE` | `0.7` | `0.1..1.0` | Minimum scrape coverage ratio |
| `AI_EVOLUTION_MAX_HISTORICAL_RESULTS` | `5` | `1..20` | Max similar incidents returned |
| `AI_EVOLUTION_HISTORICAL_LOOKBACK_DAYS` | `90` | `1..365` | Historical search horizon |
| `AI_EVOLUTION_MIN_SIMILARITY_SCORE` | `0.35` | `0.1..1.0` | Minimum Jaccard/metadata match threshold |

## 4. Security & Isolation Guarantees

- **Zero autonomous remediation**: `ConsolidatedInvestigationResult.human_verification_required` is always `True`. No specialist accepts or triggers mutating actions.
- **Strict cluster isolation**: `InvestigationRequest` rejects empty `cluster_id` with no local fallback. `_adapt_items` drops any item whose `cluster_id` mismatches the target cluster. `HistoricalIncidentMatcher.find_similar` raises `PermissionError` if `target_cluster_id` is not in `authorized_cluster_ids` and skips unauthorized candidate rows.
- **Secret redaction**: `redact_sensitive_text()` masks PEM private keys, `password`/`secret`/`token`/`api_key`/`authorization`/`bearer` assignments, and PostgreSQL URI credentials before findings enter output or LLM context.
- **Provenance integrity**: Unsupported `hypothesis` findings without `supporting_evidence_refs` are automatically capped at `confidence <= 0.4`. Contradictory findings sharing `(resource_identity, claim_key)` produce `ConflictRecord` entries with a `0.2` confidence penalty instead of discarding disagreements.
- **No LLM math**: Predictive risk scoring, MAD/modified Z-scores, OLS slopes, and $R^2$ are computed deterministically in pure Python.
- **Authoritative resolution learning**: `derive_authoritative_outcome()` maps strictly from Batch 5 `resolution_verifications.aggregate_status_after` (`recovered`, `partially_recovered`, `unresolved`); absent or pending verification defaults to `unknown`.

## 5. FastAPI Router & RBAC Wiring

`app/api/ai_evolution_routes.py` is wired directly to the repository's real authentication and cluster authorization layer with fail-closed behavior on every endpoint:

- Authentication: `app.auth.get_current_user` and `app.auth.get_db`
- Cluster authorization: `app.services.cluster_registry.get_cluster` and `list_clusters`
- Mounted in `app/main.py` via `app.include_router(ai_evolution_router, prefix="/api")` (serving `/api/v1/ai-evolution/...`)
- Zero header-based stubs; revoked clusters and empty authorized cluster scopes return `403 Forbidden`.

## 6. Database Migration

`alembic/versions/20261222_0004_ai_evolution_tables.py` revises `20261221_0003` and adds four tables:

1. `specialist_runs`
2. `specialist_findings`
3. `predictive_risk_records`
4. `prediction_evaluations`

Apply with the dedicated migration identity (`svc_db_migrator`):

```bash
alembic upgrade head
```

## 7. Frontend Integration Plan (Pearl White UI)

When integrating into the existing React/Tailwind frontend under the Pearl White design system:

- **Investigation Console**: Add a collapsible *Specialist Findings* drawer displaying provenance badges (`observed_fact`, `derived_finding`, `llm_interpretation`, `hypothesis`), conflict callout banners, and per-specialist execution status chips.
- **Predictive Risk Panel**: Display risk cards (`none`/`low`/`medium`/`high`/`critical`) with explicit `insufficient_data` / `stale_data` empty states, horizon countdowns, and lifecycle badges (`new`, `active`, `escalated`, `reduced`, `expired`, `dismissed`, `correlated`).
- **Historical Context Sidebar**: Keep similar incidents visually separated in a secondary *Historical Context Only* section with match explanations, differences from current incident, and authoritative verification outcome tags.

## 8. Troubleshooting

- **`503 Service Unavailable`**: Confirm the corresponding `AI_EVOLUTION_*_ENABLED=true` environment flag is set.
- **`403 Forbidden` on `/historical/match`**: The endpoint requires an explicit non-empty authorized cluster scope covering `target_cluster_id`.
- **`status: "insufficient_data"` or `"stale_data"` from Predictive Engine**: Check sample count (`>= 12`), unique timestamps (`>= 6` for trend), scrape coverage (`>= 0.7`), and sample recency (`<= 300s`).
