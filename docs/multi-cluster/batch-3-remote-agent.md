# Batch 3 — Remote Kubernetes Agent, Restricted RBAC & Installer

## Overview

Batch 3 introduces the standalone, lightweight **Kube-InsightAI V2.0 Remote Agent** (`remote_agent/`) designed to run inside external Kubernetes clusters with minimal read-only RBAC, local private-key generation, strict certificate validation, and zero public ingress exposure.

Batch 3 intentionally does **not** implement the central outbound persistent mTLS connection manager, cluster-aware MCP routing (Batch 4), or frontend cluster selector UI (Batch 5).

## Architecture

- **Package (`remote_agent/`):** Decoupled from `app/mcp/server.py` and the central FastAPI app.
  - `config.py` — Validates environment variables, UUIDs, intervals, and enforces HTTPS in production.
  - `schemas.py` — Defines Pydantic request/response/health/heartbeat schemas and exact Batch 2 enrollment contract (`EnrollmentPayload`, `EnrollmentResponse`), rejecting any PEM containing `PRIVATE KEY`.
  - `k8s_client.py` — Centralized `KubernetesClientManager` with request timeouts and graceful connection-pool shutdown.
  - `identity.py` — Generates ECDSA P-256 (or RSA-2048) keys locally, builds CSRs, verifies issued certs against the CA, and stages and validates the identity files before replacing the existing files, with rollback on detected replacement failures. This protects against ordinary write failures but is not a crash-proof multi-file transaction.
  - `dispatcher.py` — Strictly allowlisted dispatcher for the 15 read-only Kubernetes inspection operations with parameter validation, timeouts, log-line/byte caps, and response-size truncation.
  - `health.py` — Evaluates certificate validity + Kubernetes API reachability and builds Batch 4-ready `HeartbeatMessage` payloads.
  - `enroll.py` — Bootstrap CLI invoked over `stdin` (never CLI args, env vars, or logs) during installation.
  - `main.py` — Internal-only FastAPI service exposing `/healthz` and `/readyz` with graceful shutdown.

## Required Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `KUBE_INSIGHTAI_API_URL` | Yes | — | Central platform URL (`https://...` enforced in production) |
| `KUBE_INSIGHTAI_CLUSTER_ID` | Yes | — | Registered cluster UUID from Batch 2 |
| `KUBE_INSIGHTAI_AGENT_ID` | Yes | — | Unique agent UUID supplied during installation |
| `KUBE_INSIGHTAI_AGENT_ENV` | No | `production` | Runtime environment (`production`, `staging`, `development`, `testing`) |
| `KUBE_INSIGHTAI_AGENT_NAMESPACE` | No | `kube-insightai-agent` | Dedicated agent namespace |
| `KUBE_INSIGHTAI_AGENT_VERSION` | No | `1.0.0` | Agent version string |
| `KUBE_INSIGHTAI_AGENT_HEARTBEAT_INTERVAL` | No | `30` | Heartbeat interval in seconds (`5–300`) |
| `KUBE_INSIGHTAI_AGENT_REQUEST_TIMEOUT` | No | `15` | Kubernetes/HTTP timeout in seconds (`1–120`) |
| `KUBE_INSIGHTAI_AGENT_MAX_RESPONSE_BYTES` | No | `1048576` | Max serialized response size |
| `KUBE_INSIGHTAI_AGENT_MAX_LOG_LINES` | No | `500` | Max pod log lines per request |
| `KUBE_INSIGHTAI_AGENT_MAX_LOG_BYTES` | No | `262144` | Max pod log bytes per request |
| `KUBE_INSIGHTAI_AGENT_CERT_PATH` | No | `/etc/kube-insightai/identity/tls.crt` | Mounted client certificate |
| `KUBE_INSIGHTAI_AGENT_KEY_PATH` | No | `/etc/kube-insightai/identity/tls.key` | Mounted private key |
| `KUBE_INSIGHTAI_AGENT_CA_PATH` | No | `/etc/kube-insightai/identity/ca.crt` | Mounted central CA certificate |

## Restricted RBAC Permissions

All permissions are read-only (`get`, `list`) with **no** wildcards, **no** write verbs, and **no** `cluster-admin`:

- **ClusterRole (`kube-insightai-agent-readonly`):**
  - Core (`""`): `nodes`, `namespaces`, `pods`, `pods/log`, `events`, `services`
  - `apps`: `deployments`, `replicasets`
  - `networking.k8s.io`: `ingresses`
  - `metrics.k8s.io` (optional, when metrics-server is installed): `nodes`, `pods`
- **Role (`kube-insightai-agent-identity-reader`, namespace `kube-insightai-agent`):**
  - Core (`""`): `secrets` (`get` only, strictly restricted to `resourceNames: ["kube-insightai-agent-identity"]`)

## Identity & Secret Storage Security

- The agent generates its private key **locally inside the target cluster** and only transmits `public_key` and `csr` to `POST /api/clusters/enroll`.
- Kubernetes Secrets are **base64-encoded, not encrypted by default**. Enable etcd encryption at rest (KMS provider or AES-CBC/Secretbox `EncryptionConfiguration`) and keep namespace RBAC tightly restricted.
- Enrollment tokens are prompted with echo disabled (`read -r -s`), streamed to the bootstrap pod via `stdin`, and never placed in Deployment YAML, ConfigMaps, CLI arguments, or logs.

## Build & Test Commands

Run these commands from the repository root:

```bash
cd batch-three/kube-insight-ai-v2-batch3-only

# Build remote agent container image
docker build -f Dockerfile.remote-agent -t kube-insightai-agent:1.0.0 .

# Run Batch 3 unit and static security tests
pytest tests/test_remote_agent.py -v

# Syntax-check installer and uninstaller scripts
bash -n scripts/install-agent.sh scripts/uninstall-agent.sh

# Static RBAC inspection
grep -E "create|update|patch|delete|impersonate|bind|escalate|\*|cluster-admin" \
  kubernetes-manifests/remote-agent/rbac.yaml || echo "OK: no forbidden verbs or wildcards"
```

## Install & Uninstall

```bash
# Install (interactive confirmation + hidden token prompt)
bash scripts/install-agent.sh

# Uninstall (local resources only; set SAVE_LOGS=true to capture logs first)
SAVE_LOGS=true bash scripts/uninstall-agent.sh
```

> Local uninstallation removes only the remote agent's Kubernetes resources. Revoke the cluster separately inside Kube-InsightAI or via `POST /api/clusters/{cluster_id}/revoke`.

## Resource Requests & Limits

- **Requests:** `50m` CPU, `128Mi` memory
- **Limits:** `250m` CPU, `256Mi` memory
- **Security context:** `runAsNonRoot: true` (`10001:10001`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.

## Batch 4 Hand-off Requirements

Batch 4 will add:
1. Outbound persistent mTLS connection (using `/etc/kube-insightai/identity/{tls.crt,tls.key,ca.crt}`) from the remote agent to the central platform.
2. Periodic transmission of `HeartbeatMessage` payloads and cluster status transition from `connecting` to `connected`.
3. Central cluster-aware MCP routing invoking `OperationDispatcher.dispatch(...)` over the authenticated channel.
