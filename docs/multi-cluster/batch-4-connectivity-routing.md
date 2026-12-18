# Batch 4 — Secure Connectivity, Cluster-Aware MCP Routing & Executor Isolation

## Architecture Overview

```mermaid
flowchart LR
  User["Authenticated User"] --> API["Central FastAPI Backend"]
  API --> Router["Cluster MCP Router"]
  Router -->|connection_method=local| LocalMCP["Existing Local MCP Server"]
  Router -->|connection_method=agent| ConnMgr["AgentConnectionManager"]
  ConnMgr <-->|Outbound WSS + mTLS| Agent["Remote Cluster Agent"]
  Agent --> Disp["Read-Only OperationDispatcher"]
  API --> Exec["Separate Executor (Local Cluster Only)"]
  API --> DB[("PostgreSQL")]
```

- Remote agents initiate **outbound-only** `wss://<platform>/api/agents/ws` connections using their locally generated private key and Batch 2 CA-issued client certificate.
- No inbound port or public Service is opened on remote clusters.
- The central backend authenticates the agent strictly via mTLS client certificate + `ClusterAgentCredential` DB lookup (serial, fingerprint, expiry, revocation, cluster/agent UUID match) before requiring an `agent_register` message.

## Wire Protocol (v1)

All messages are UTF-8 JSON objects capped at **1 MiB** (`MAX_MESSAGE_BYTES`) with **64 KiB** max parameters (`MAX_PARAMS_BYTES`), strict Pydantic schemas (`extra="forbid"`), and `protocol_version: "1"`:

- `agent_register` — sent once immediately after TLS handshake; `cluster_id` and `agent_id` must match the authenticated certificate.
- `heartbeat` — periodic liveness + health status (`healthy`, `degraded`, `unhealthy`).
- `operation_request` — correlated by UUID `request_id`; `operation` must be in the 15-tool read-only allowlist.
- `operation_response` — matched strictly to the owning agent's pending request future.
- `error` — structured protocol error without internal stack traces.

## Lifecycle & Resilience

- Lifecycle states: `connecting` → `authenticated` → `connected` → `degraded` / `disconnected` / `revoked`.
- Duplicate connections for the same `cluster_id` cleanly close and replace the older session.
- Stale heartbeats (`AGENT_HEARTBEAT_TIMEOUT_SECONDS`, default `90s`) trigger automatic disconnect and status update.
- Remote agents reconnect with bounded exponential backoff + jitter (`1s` base, `60s` max).
- Revoking a cluster (`POST /api/clusters/{cluster_id}/revoke`) immediately disconnects any active WebSocket session.

## Cluster-Aware MCP Routing & Isolation

- `app/services/cluster_mcp_router.py` resolves `"local"` / `None` to the singleton Local Cluster and preserves the existing Local MCP client untouched.
- Remote clusters route exclusively through `AgentConnectionManager` — **never** falling back to Local MCP on failure or disconnect.
- `ChatRequest` accepts an optional `cluster_id` (captured immutably for the request); `GET /api/history` supports optional `?cluster_id=` filtering.

## Executor & Remediation Isolation

- The Executor remains a separate service.
- Remote remediation is **disabled** in Batch 4.
- `validate_local_cluster_binding()` in `app/executor/service.py` enforces that every executed proposal is bound to the non-revoked Local Cluster singleton, rejecting remote and cross-cluster proposals.

## New Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `AGENT_MAX_CONCURRENT_CONNECTIONS` | `100` | Max concurrent remote agent WebSockets |
| `AGENT_HEARTBEAT_TIMEOUT_SECONDS` | `90` | Seconds before an idle agent is disconnected |
| `AGENT_OPERATION_TIMEOUT_SECONDS` | `20` | RPC timeout for remote agent operations |
| `KUBE_INSIGHTAI_ENABLE_WS_CLIENT` | `false` | Enable outbound WSS client loop on the remote agent |

## Multi-Replica Limitation

Active WebSocket sessions live in process memory inside `AgentConnectionManager`. Initial deployments must run **1 central backend replica** (lifecycle history is persisted in PostgreSQL `cluster_connections`). Multi-replica horizontal scaling requires adding a shared message broker (e.g., Redis Pub/Sub or NATS) in a future release.

## Test Commands

```bash
# Backend Batch 4 unit tests
pytest tests/test_batch4_connectivity_routing.py -v

# Remote agent tests (Batch 3 + WS client)
pytest tests/test_remote_agent.py -v
```

## Scope Confirmation

Batch 4 does **not** include frontend UI changes (Clusters tab, Add Cluster modal, cluster/namespace selectors — Batch 5) or remote remediation.
