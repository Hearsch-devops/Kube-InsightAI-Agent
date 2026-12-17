# Batch 2: Multi-Cluster Registration API & Secure One-Time Enrollment

## 1. Endpoints (`app/api/cluster_routes.py`, mounted under `/api/clusters`)

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/clusters/register` | Admin | Register a remote cluster (`status='pending'`), issue one-time 900s token (returned once), return token-free install command |
| `POST` | `/api/clusters/{cluster_id}/enrollment-token` | Admin | Revoke prior unused tokens and issue a new one-time 900s token (locked transaction on PostgreSQL) |
| `GET` | `/api/clusters` | Authenticated | List clusters authorized for the current user (excludes revoked) |
| `GET` | `/api/clusters/{cluster_id}` | Authenticated | Fetch safe metadata for an authorized cluster (supports `"local"` and UUID) |
| `GET` | `/api/clusters/{cluster_id}/enrollment-status` | Authenticated | Return token existence/expiry, credential issuance, and last connection/heartbeat (never token or hash) |
| `POST` | `/api/clusters/{cluster_id}/revoke` | Admin | Revoke remote cluster, tokens, credentials, and active connections while preserving history (blocks `"local"`) |
| `POST` | `/api/clusters/enroll` | One-time token | Validate token (constant-time SHA-256), validate public key + CSR signature, atomically consume token, sign short-lived client cert, set cluster status to `connecting` |

## 2. Token-Free Installer Command

Generated installation commands never include enrollment tokens, query parameters, or CLI secret arguments:

```bash
curl -fsSL https://<PUBLIC_PLATFORM_URL>/install-agent.sh | sudo bash
```

The Batch 3 installer must confirm the active Kubernetes context, ask operator confirmation, and read the one-time token via hidden/no-echo prompt or secure stdin.

## 3. Central Certificate Authority Setup (`app/services/certificate_authority.py`)

No development CA or placeholder certificate is ever generated automatically. In production, provision a dedicated CA key pair in a mounted Kubernetes Secret (read-only, restrictive file mode) and configure:

- `PUBLIC_PLATFORM_URL`: Externally reachable HTTPS base URL of the platform.
- `AGENT_CA_CERT_PATH`: Path to the PEM-encoded CA certificate (e.g., `/etc/kube-insightai/ca/ca.crt`).
- `AGENT_CA_KEY_PATH`: Path to the PEM-encoded CA private key (e.g., `/etc/kube-insightai/ca/ca.key`).
- `AGENT_CA_KEY_PASSPHRASE`: Optional passphrase if the CA key is encrypted.
- `AGENT_CERT_TTL_HOURS`: Short-lived client certificate lifetime (default `24`, range `1–720`).

If `AGENT_CA_CERT_PATH` or `AGENT_CA_KEY_PATH` is missing/invalid, `POST /api/clusters/enroll` fails cleanly with HTTP `503`.

## 4. Rate Limiting

`app/api/cluster_routes.py` includes an in-memory sliding-window rate limiter for failed `/api/clusters/enroll` attempts (`ENROLLMENT_RATE_LIMIT_MAX_ATTEMPTS=10`, `ENROLLMENT_RATE_LIMIT_WINDOW_SECONDS=300`). For multi-replica production deployments, enforce equivalent rate limiting at your Ingress/API gateway or Redis layer.

## 5. Verification Commands

```bash
pytest tests/test_cluster_routes.py -v
pytest tests/test_cluster_registry.py -v
pytest -v
```
