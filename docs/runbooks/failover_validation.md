# Kube-InsightAI V2.0 — Failover Configuration & Staging Validation Runbook (Stage C)

**Scope:** LLM and embedding provider failover readiness, controlled staging fault injection, Prometheus metric verification, recovery/concurrency validation, and primary-only rollback.  
**Environment restriction:** **STAGING ONLY.** Do not target real upstream provider endpoints to induce failures, do not run outage tests against production, and do not expose or log Secret values.

---

## 1. Prerequisite Verification

Before executing any staging validation step:

1. **Confirm Stage A and Stage B integration on `main`:**
   - Stage A files: `app/llm/resilience.py`, `app/llm/llm.py`, `app/rag/pg_embedding_service.py`, `tests/test_phase2_llm_embedding_failover.py`.
   - Stage B files: `app/monitoring/llm_metrics.py`, `app/llm/resilience.py`, `app/llm/llm.py`, `app/rag/pg_embedding_service.py`, `tests/test_stage_b_failover_metrics.py`.
2. **Run a fresh full test suite in the target repository (`.venv`):**
   ```bash
   python -m pytest -q
   ```
   > **Historical baseline (not a substitute for a new run):** `792 passed, 16 skipped, 1 warning, 35 subtests passed in 26.96s` (reported prior to Stage C edits).
3. **Verify deployed image parity:** Compare the running image tag in namespace `kube-insightaiv2` against the expected CI build tag from Jenkins (`IMAGE_TAG = "${BUILD_NUMBER}"`).
4. **Verify runtime dependencies:** Confirm `prometheus_client`, `httpx`, and `langchain_core` match the repository's `requirements.txt`.
5. **Confirm target environment is staging:** Verify your active `kubectl` context and namespace before running any command.

---

## 2. Configuration Contract & Separate Fallback Secrets

### Verified Source Defaults (`kubernetes-manifests/agent.yaml`)

| Environment Variable | Default | Source File | Purpose |
| :--- | :--- | :--- | :--- |
| `AI_CB_FAILURE_THRESHOLD` | `3` | `app/llm/resilience.py` | Consecutive retryable failures required to transition `CLOSED -> OPEN`. |
| `AI_CB_RESET_SECONDS` | `30` | `app/llm/resilience.py` | Cooldown window before an `OPEN` breaker permits one `HALF_OPEN` probe. |
| `AI_LLM_TIMEOUT_SECONDS` | `30` | `app/llm/llm.py` | Per-attempt HTTP timeout for LLM calls. |
| `AI_LLM_MAX_RETRIES` | `0` | `app/llm/llm.py` | SDK/client retry budget per provider (kept at `0` so failover owns attempts). |
| `AI_METRICS_ALLOWED_PROVIDERS` | *(unset)* | `app/monitoring/llm_metrics.py` | Optional comma-separated custom canonical provider IDs (max 4 extra on top of 12 built-ins = 16 total + `"unknown"` sentinel = 17 max per `kind`). |
| `LLM_FALLBACK_PROVIDERS_JSON` | *(unset)* | `app/llm/llm.py` | Optional JSON list of LLM fallback entries. Absent = primary-only behavior. |
| `EMBEDDING_PRIMARY_SPACE_IDENTITY_JSON` | *(unset)* | `app/rag/pg_embedding_service.py` | Pinned 5-field primary provenance required before any embedding fallback is accepted. |
| `EMBEDDING_FALLBACK_PROVIDERS_JSON` | *(unset)* | `app/rag/pg_embedding_service.py` | Optional JSON list of verified compatible embedding fallback entries. **Must remain unset until proven compatible.** |

### Separate Optional Fallback Secrets (Names & Keys Only)

| Purpose | Secret Name | Key Name | Referenced Env Var | Status |
| :--- | :--- | :--- | :--- | :--- |
| LLM fallback credential | `kube-insightai-llm-fallbacks` | `LLM_FALLBACK_1_API_TOKEN` | `LLM_FALLBACK_1_API_TOKEN` (`optional: true`) | Not created by manifest |
| Embedding fallback credential | `kube-insightai-embedding-fallbacks` | `EMBEDDING_FALLBACK_1_API_TOKEN` | `EMBEDDING_FALLBACK_1_API_TOKEN` (`optional: true`) | Not created by manifest |

**Rules:**
- Never inline `api_token` values in manifests or JSON strings. Always reference environment variables via `api_token_env`.
- Do not set empty string JSON (`""`) for fallback lists. Leave the env vars absent when disabled.
- Primary LLM Secret (`kube-insightai-llm`) and database/auth/CA Secrets remain unchanged.

### Verified Fallback JSON Parser Fields

- **LLM (`app/llm/llm.py`, `_load_env_llm_fallbacks()`):** `provider` (default `"custom"`), `model` (required), `api_token_env` (recommended; never inline `api_token`), `base_url` (required when `provider == "custom"`), `temperature` (default `0`), `auth_header` (default `"Authorization: Bearer"`).
  ```json
  [
    {
      "provider": "operator-approved-provider",
      "api_token_env": "LLM_FALLBACK_1_API_TOKEN",
      "base_url": "https://operator-configured-endpoint",
      "model": "operator-configured-model"
    }
  ]
  ```
- **Embedding (`app/rag/pg_embedding_service.py`, `load_compatible_embedding_fallbacks()`):** `provider_type` (one of `gemini`, `openai`, `openai_compatible`), `model_id` (must match primary `models/gemini-embedding-001`), `dimensions` (must match `768`), `api_endpoint` (must be unique and non-empty), `api_token_env` (recommended), `auth_header` (default `"Authorization: Bearer"`), and `embedding_space_identity` (required 5-field object: `provider_model`, `checkpoint_version`, `tokenizer_preprocessing`, `dimensions`, `normalization`).
  - **Restriction:** Embedding fallback remains **DISABLED** until all 5 fields are independently verified against the primary provider. Identical dimensions or similar model names do **not** prove vector-space compatibility, and cosine similarity between two providers is diagnostic only. No pgvector schema changes, collection creation, re-embedding, or migrations are authorized.

---

## 3. Safe Read-Only Configuration Inspection

Never dump Secret data or full environment values. Use these key-name-only commands:

```bash
# 1. Active image tag and deployment readiness
kubectl -n kube-insightaiv2 get deploy kube-insightaiv2-agent \
  -o jsonpath='image={.spec.template.spec.containers[0].image}{"\n"}ready={.status.readyReplicas}/{.spec.replicas}{"\n"}'

# 2. Pod status
kubectl -n kube-insightaiv2 get pods -l app=kube-insightaiv2-agent -o wide

# 3. Environment-variable NAMES only (never values)
kubectl -n kube-insightaiv2 get deploy kube-insightaiv2-agent \
  -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}{"\n"}{end}' | sort

# 4. Secret NAMES and KEY NAMES only (never values)
kubectl -n kube-insightaiv2 get secrets \
  -o jsonpath='{range .items[*]}{.metadata.name}: {range $k,$v := .data}{$k} {end}{"\n"}{end}' | sort

# 5. Recent agent failover / circuit-breaker log lines (credential-free)
kubectl -n kube-insightaiv2 logs deploy/kube-insightaiv2-agent --tail=200 \
  | grep -E "circuit breaker|failing over|All .* providers|embedding|LLM_FALLBACK|EMBEDDING_FALLBACK" || true

# 6. Local Prometheus scrape (read-only)
kubectl -n kube-insightaiv2 port-forward svc/kube-insightaiv2-agent 18000:8000 &
PF_PID=$!
sleep 2
curl -sS http://127.0.0.1:18000/metrics | grep -E "^kube_insightai_(llm_failovers|llm_circuit_breaker_trips|provider_request|logical_failover_outcomes|circuit_breaker_|embedding_compatibility_rejections)"
kill "$PF_PID" 2>/dev/null || true
```

---

## 4. Staging-Only Controlled Fault-Injection Simulator

Deploy or run an isolated local HTTP stub/proxy **inside the staging test harness only** (never pointing at a real upstream provider endpoint). The simulator must support deterministic scenario routing by path or header for:

- `HTTP 200` (valid LLM completion JSON / valid embedding payload with matching `model` and 768-dim vector)
- `HTTP 400` (non-retryable client error)
- `HTTP 429` (retryable rate limit)
- `HTTP 503` (retryable upstream unavailable)
- **Timeout** (sleep longer than `AI_LLM_TIMEOUT_SECONDS`)
- **Connection reset** (close TCP socket without HTTP response)
- **Invalid embedding response** (`HTTP 200` with missing `model`, mismatched `model`, or malformed JSON schema)
- **Incorrect embedding dimensions** (`HTTP 200` with matching `model` but vector length != `768`)

Run all tests against ephemeral stub URLs (for example `http://127.0.0.1:<port>/...` in unit/integration tests or a staging-only ClusterIP fault-injection Service).

---

## 5. LLM Failover Validation Matrix

Defaults assumed below: `AI_CB_FAILURE_THRESHOLD=3`, `AI_CB_RESET_SECONDS=30`, `AI_LLM_TIMEOUT_SECONDS=30`, `AI_LLM_MAX_RETRIES=0`, 2-provider topology (`primary`, `fallback-1`), and 3-provider topology for Scenario 6 (`primary`, `fallback-1`, `fallback-2`).

| # | Scenario | Initial Breaker State | HTTP Attempts | Expected Logical Outcome | `kube_insightai_llm_failovers_total` Delta | Expected Breaker Transition (primary) | Final Provider |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | Primary success | `primary=CLOSED` | `1` (primary) | `primary_success` | `0` | Stays `CLOSED` (`0`) | `primary` |
| 2 | Primary HTTP 429 → fallback success | `primary=CLOSED` (failures=0) | `2` (primary `http_429`, fb-1 `http_2xx`) | `fallback_success` | `+1` (`primary -> fallback-1`) | Stays `CLOSED` (`0`) until 3rd failure | `fallback-1` |
| 3 | Primary HTTP 503 → fallback success | `primary=CLOSED` (failures=0) | `2` (primary `http_5xx`, fb-1 `http_2xx`) | `fallback_success` | `+1` (`primary -> fallback-1`) | Stays `CLOSED` (`0`) until 3rd failure | `fallback-1` |
| 4 | Primary connection reset → fallback success | `primary=CLOSED` (failures=0) | `2` (primary `connection_error`, fb-1 `http_2xx`) | `fallback_success` | `+1` (`primary -> fallback-1`) | Stays `CLOSED` (`0`) until 3rd failure | `fallback-1` |
| 5 | Primary timeout → fallback success | `primary=CLOSED` (failures=0) | `2` (primary `timeout`, fb-1 `http_2xx`) | `fallback_success` | `+1` (`primary -> fallback-1`) | Stays `CLOSED` (`0`) until 3rd failure | `fallback-1` |
| 6 | Multi-hop fallback (primary 503, fb-1 429, fb-2 200) | All `CLOSED` | `3` (primary `http_5xx`, fb-1 `http_429`, fb-2 `http_2xx`) | `fallback_success` | `+2` (`primary -> fallback-1`, `fallback-1 -> fallback-2`) | `primary` and `fallback-1` record 1 failure each (stay `CLOSED` if threshold=3) | `fallback-2` |
| 7 | Non-retryable HTTP 400 | `primary=CLOSED` | `1` (primary `http_4xx_other`) | `non_retryable_failure` | `0` (no failover) | Stays `CLOSED` (`0`) | None (error raised) |
| 8 | All providers unavailable (both fail retryably on attempt) | `primary=CLOSED`, `fb-1=CLOSED` | `2` (primary fail, fb-1 fail) | `all_failed` | `+1` (`primary -> fallback-1`) | Each increments failure count; trips `OPEN` (`2`) on 3rd consecutive failure | None (error raised) |
| 9 | `OPEN` primary skipped | `primary=OPEN`, `fb-1=CLOSED` | `1` (fb-1 `http_2xx`; primary skipped) | `fallback_success` | `0` (skipped before attempt) | `primary` stays `OPEN` (`2`) during cooldown | `fallback-1` |
| 10 | Primary recovery after cooldown | `primary=OPEN` (elapsed >= 30s) | `1` (primary `HALF_OPEN` probe `http_2xx`) | `primary_success` | `0` | `OPEN (2) -> HALF_OPEN (1) -> CLOSED (0)`; probe `admitted` then `recovered` | `primary` |

> **All-providers-open check:** When both `primary` and `fallback-1` are `OPEN` (or one is `OPEN` and the other has an in-flight `HALF_OPEN` probe), `0` HTTP attempts occur, `AllProvidersOpenError` is raised, and `kube_insightai_logical_failover_outcomes_total{kind="llm",outcome="all_providers_open"}` increments by `+1`.

---

## 6. Embedding Failover Validation Matrix

> **Hard gate:** Every incompatible embedding test (#4–#8) must assert **zero incompatible vectors reach the pgvector write path**. Never claim embedding fallback success when only fail-closed rejection has been tested.

| # | Scenario | Status / Gate | HTTP Attempts | Transport Outcome | Compatibility Rejection Counter Delta | Logical Outcome | pgvector Write |
| :-: | :--- | :--- | :-: | :--- | :--- | :--- | :-: |
| 1 | Primary success (`models/gemini-embedding-001`, 768 dims) | Active | `1` (primary) | `http_2xx` | `0` | `primary_success` | Allowed (valid) |
| 2 | Compatible fallback on HTTP 429/503 | **BLOCKED** (requires verified matching 5-field `EmbeddingSpaceIdentity` mirror) | `2` (primary `http_429`/`http_5xx`, fb-1 `http_2xx`) | `http_429`/`http_5xx`, then `http_2xx` | `0` | `fallback_success` | Allowed (verified match) |
| 3 | Timeout / connection reset (primary only) | Active | `1` (primary) | `timeout` or `connection_error` | `0` | `all_failed` | None (`0`) |
| 4 | Missing response `model` field (`HTTP 200`) | Active | `1` (primary) | `http_2xx` | `+1` (`reason="missing_response_model"`) | `non_retryable_failure` | **BLOCKED (`0`)** |
| 5 | Response `model` mismatch (`HTTP 200`) | Active | `1` (primary) | `http_2xx` | `+1` (`reason="model_mismatch"`) | `non_retryable_failure` | **BLOCKED (`0`)** |
| 6 | Response dimension mismatch (`HTTP 200`, len != 768) | Active | `1` (primary) | `http_2xx` | `+1` (`reason="dimension_mismatch"`) | `non_retryable_failure` | **BLOCKED (`0`)** |
| 7 | Checkpoint or preprocessing mismatch in fallback config | Active (startup/config gate) | `0` (rejected before HTTP) | N/A | `+1` (`reason="space_identity_mismatch"`) | Config error (`EmbeddingServiceError`) | **BLOCKED (`0`)** |
| 8 | Invalid vector response schema (`HTTP 200`, malformed JSON/NaN/non-list) | Active | `1` (primary) | `http_2xx` | `+1` (`reason="invalid_schema"`) | `non_retryable_failure` | **BLOCKED (`0`)** |
| 9 | All providers unavailable (`OPEN` or probing) | Active | `0` | N/A | `0` | `all_providers_open` | None (`0`) |

---

## 7. Prometheus Metric Validation Contract

All metric names, types, label names, and label orders match `app/monitoring/llm_metrics.py` exactly:

### Preserved Existing Metric Families
- `kube_insightai_llm_requests_total` (`Counter`, `["model", "status"]`)
- `kube_insightai_llm_input_tokens_total` (`Counter`, `["model"]`)
- `kube_insightai_llm_output_tokens_total` (`Counter`, `["model"]`)
- `kube_insightai_llm_token_usage_unavailable_total` (`Counter`, `["model"]`)
- `kube_insightai_llm_request_duration_seconds` (`Histogram`, `["model"]`)
- `kube_insightai_llm_failovers_total` (`Counter`, `["kind", "from_provider", "to_provider", "reason"]`)
- `kube_insightai_llm_circuit_breaker_trips_total` (`Counter`, `["kind", "provider"]`)

### Stage B Bounded-Cardinality Metric Families
- `kube_insightai_provider_requests_total` (`Counter`, `["kind", "provider", "role", "outcome"]`)
  - `kind`: `llm`, `embedding`
  - `role`: `primary`, `fallback`
  - `outcome`: `http_2xx`, `http_429`, `http_5xx`, `http_4xx_other`, `timeout`, `connection_error`, `transport_error`
- `kube_insightai_provider_request_duration_seconds` (`Histogram`, `["kind", "provider", "role"]`, buckets `(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 60.0)`)
- `kube_insightai_logical_failover_outcomes_total` (`Counter`, `["kind", "outcome"]`)
  - `outcome`: `primary_success`, `fallback_success`, `all_failed`, `non_retryable_failure`, `all_providers_open`, `cancelled`, `internal_error`
- `kube_insightai_circuit_breaker_state` (`Gauge`, `["kind", "provider"]`, values `0=closed`, `1=half_open`, `2=open`)
- `kube_insightai_circuit_breaker_probes_total` (`Counter`, `["kind", "provider", "event"]`)
  - `event`: `admitted`, `denied`, `recovered`, `reopened`, `released`
- `kube_insightai_embedding_compatibility_rejections_total` (`Counter`, `["reason"]`)
  - `reason`: `missing_primary_identity`, `missing_fallback_identity`, `invalid_identity`, `space_identity_mismatch`, `missing_response_model`, `model_mismatch`, `dimension_mismatch`, `invalid_schema`, `invalid_config`

### Mandatory Accounting Rules
1. **HTTP attempts and logical operations are separate units.**
2. One logical operation may trigger multiple wire-level HTTP attempts (one per provider tried).
3. One `HTTP 200` with an invalid embedding response still records exactly `+1` `http_2xx` transport outcome.
4. That invalid response records a separate `+1` `kube_insightai_embedding_compatibility_rejections_total{reason=...}`.
5. That operation records exactly `+1` `kube_insightai_logical_failover_outcomes_total{kind="embedding",outcome="non_retryable_failure"}`.
6. Zero incompatible vectors reach the pgvector write path.
7. Never assume a single retryable failure opens a circuit breaker; compute expected trips using the active `AI_CB_FAILURE_THRESHOLD` (`3`) and the initial breaker state.

---

## 8. Recovery, Concurrency & Isolation Validation

Run these checks against the staging stub before authorizing broader rollout:

1. **Single half-open probe admission:** After `AI_CB_RESET_SECONDS` (`30s`), send 2 concurrent requests to an `OPEN` provider; confirm exactly `1` request receives `event="admitted"` and executes an upstream HTTP attempt.
2. **Concurrent denied probe requests:** Confirm the second concurrent request receives `event="denied"`, performs `0` HTTP attempts against the probing provider, and falls back (or raises `AllProvidersOpenError` if no other provider is eligible).
3. **Successful probe recovery:** Return `HTTP 200` on the admitted probe; confirm `kube_insightai_circuit_breaker_state` transitions `1 -> 0` and `probes_total{event="recovered"}` increments by `+1`.
4. **Failed probe reopening:** Return `HTTP 503` on the admitted probe; confirm state transitions `1 -> 2`, `probes_total{event="reopened"}` increments by `+1`, and `llm_circuit_breaker_trips_total` increments by `+1`.
5. **Probe cancellation and lease release:** Cancel an async `HALF_OPEN` probe task mid-flight; confirm `probes_total{event="released"}` increments by `+1`, `logical_failover_outcomes_total{outcome="cancelled"}` increments by `+1`, and the breaker accepts a new probe cleanly without getting stuck.
6. **Primary traffic restoration:** After recovery (`state=0`), confirm subsequent requests route to `primary` with `0` fallback attempts.
7. **LLM vs. embedding breaker isolation:** Trip `kind="llm"` breaker to `OPEN` (`2`); confirm `kind="embedding"` breaker remains `CLOSED` (`0`) and unaffected.
8. **No uncontrolled retry multiplication:** Confirm `AI_LLM_MAX_RETRIES=0`, `httpx` inner transports use `retries=0`, and a single logical call across `N` providers issues at most `N` HTTP requests.
9. **Process-local state notice:** Circuit breakers and Prometheus counters are **process-local** in memory. The current deployment runs `replicas: 1`. If scaled beyond 1 replica in the future, do not assume breaker state or counters are shared across pods; aggregate counters in Prometheus across pods.

---

## 9. Primary-Only Rollback Procedure (Do Not Execute Without Approval)

Use this non-destructive rollback if staging validation shows unexpected failover behavior:

1. **Remove or re-comment fallback JSON environment variables** in `kubernetes-manifests/agent.yaml`:
   - `LLM_FALLBACK_PROVIDERS_JSON`
   - `EMBEDDING_FALLBACK_PROVIDERS_JSON`
   - `EMBEDDING_PRIMARY_SPACE_IDENTITY_JSON`
   - Keep `AI_CB_FAILURE_THRESHOLD=3`, `AI_CB_RESET_SECONDS=30`, `AI_LLM_TIMEOUT_SECONDS=30`, `AI_LLM_MAX_RETRIES=0`, and `optional: true` Secret refs (or leave fallback Secrets unused).
2. **Preserve untouched:**
   - Primary LLM Secret (`kube-insightai-llm`) and primary provider configuration.
   - All existing Kubernetes Secrets (do **not** delete fallback or primary Secrets).
   - PostgreSQL database data, schema, Alembic revision, and all `pgvector` collections/embeddings.
   - No database migrations and no destructive cleanup.
3. **Re-apply via the standard CI/CD pipeline** (with explicit operator approval) so Jenkins substitutes `BUILD_TAG` consistently.
4. **Verify primary-only operation:**
   - Confirm deployment rollout completes and readiness is `1/1`.
   - Confirm env-var names do **not** include `LLM_FALLBACK_PROVIDERS_JSON` or `EMBEDDING_FALLBACK_PROVIDERS_JSON`.
   - Send one normal LLM request and one normal embedding request; verify `primary_success` increments and `kube_insightai_llm_failovers_total` delta is `0`.
