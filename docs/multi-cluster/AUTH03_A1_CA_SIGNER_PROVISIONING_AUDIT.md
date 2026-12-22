# AUTH-03-A1 CA Signer Provisioning Audit & Remediation

**Project:** Kube-InsightAI-Agentv2.0  
**Scope:** Isolated CA Signer Infrastructure, mTLS Identity Provisioning, PostgreSQL Least Privilege, and Jenkins Integration  
**Status:** Static audit & file remediation complete (no live cluster, DB, Jenkins, or Git mutations executed).

---

## 1. Executive Audit Summary

The Batch 3/4 mTLS signer transport (`app/signer/transport.py`, `app/signer/tls_protocol.py`, `app/signer/custody.py`, `app/signer/service.py`) and Kubernetes manifests (`kubernetes-manifests/ca-signer/*.yaml`) are well-designed, but **deploying them as-is fails on three confirmed blockers and one security boundary violation**:

1. **Confirmed Defect (Blocker):** `app/signer/main.py` does not exist in the repository even though `kubernetes-manifests/ca-signer/deployment.yaml:55` runs `uvicorn app.signer.main:app`.
2. **Confirmed Defect (Security Violation):** `Jenkinsfile` still creates `kube-insightai-agent-ca` (containing `ca.key`) inside `kube-insightaiv2`, violating the CA private-key custody boundary.
3. **Confirmed Defect / Missing Infrastructure:** `Jenkinsfile` never replaces `BUILD_TAG` in `kubernetes-manifests/ca-signer/deployment.yaml`, never applies `kubernetes-manifests/ca-signer/*.yaml`, and never provisions `kube-insightai-ca-private-key`, `kube-insightai-signer-server-tls`, `kube-insightai-signer-db-credentials`, or `kube-insightai-signer-client-tls`.
4. **Confirmed Gap:** No deterministic, non-rotating offline bootstrap script exists for the internal mTLS PKI (distinct from the Agent CA).

All four gaps are remediated with complete replacement/new files included alongside this report.

---

## 2. Existing Architecture & Actual Trust Relationships

- **Agent CA (`kube-insightai-agent-ca-private-key`):** Signs remote-agent client certificates issued by `CASignerService`. Public cert (`ca.crt`) is shared into `kube-insightaiv2/kube-insightai-agent-ca-public` so the central agent and gateway can verify enrolled remote agents. Private key (`ca.key`) belongs **exclusively** in `kube-insightai-ca-signer`.
- **Internal Signer mTLS CA (separate from Agent CA):** Authenticates the HTTPS channel between `kube-insightaiv2-agent` (`enrollment-authority`) and `kube-insightai-ca-signer`.
  - Server side (`kube-insightai-ca-signer`): presents `tls.crt`/`tls.key` (EKU `serverAuth`, DNS SAN `kube-insightai-ca-signer.kube-insightai-ca-signer.svc.cluster.local`), requires peer cert (`--ssl-cert-reqs 2`), verifies caller cert against `client-ca.crt`, and enforces `SIGNER_ALLOWED_CALLER_CNS=enrollment-authority` inside `app/signer/transport.py:147-209`.
  - Client side (`kube-insightaiv2-agent`): runs with `SIGNER_TRANSPORT_MODE=remote`, presents `tls.crt`/`tls.key` (CN `enrollment-authority`, EKU `clientAuth`), and validates the signer server cert against `ca.crt` with `check_hostname=True` and TLS 1.2+ (`app/signer/tls_protocol.py:129-147`).
- **Header-spoofing defense:** `MTLSHeaderSanitizingH11Protocol` (`app/signer/tls_protocol.py:73-102`) strips forwarded client-cert headers and binds raw TLS peer DER bytes directly into `scope["kiai_verified_peer_der"]`.

---

## 3. Confirmed Defects, Missing Components & Recommendations

### Confirmed Defects
- **Missing `app/signer/main.py`:** Referenced by `kubernetes-manifests/ca-signer/deployment.yaml:55`.
- **`ca.key` leaked to `kube-insightaiv2`:** `Jenkinsfile` created `kube-insightai-agent-ca` with `--from-file=ca.key="$AGENT_CA_KEY_FILE"` in `kube-insightaiv2`.
- **`BUILD_TAG` not replaced in `ca-signer/deployment.yaml`:** `Jenkinsfile` `sed -i` covered only `agent.yaml`, `frontend.yaml`, `mcp.yaml`, and `execution-service.yaml`.
- **Signer deployment not wired in `Jenkinsfile`:** `namespace.yaml`, `rbac.yaml`, `networkpolicy.yaml`, and `deployment.yaml` under `kubernetes-manifests/ca-signer/` were never applied.

### Missing Infrastructure
- Empty namespace `kube-insightai-ca-signer` with none of its 3 required Secrets.
- Missing `kube-insightai-signer-client-tls` Secret in `kube-insightaiv2`.
- Missing offline mTLS bootstrap script (`scripts/bootstrap_signer_mtls.sh`).
- Missing standalone DBA-reviewable `svc_ca_signer` provisioning script (`database/security/05_provision_svc_ca_signer.sql`).

### Recommended Improvements
- Add a dedicated readiness probe endpoint (e.g., unauthenticated or mTLS-gated `/healthz`) only if your security review approves exposing health outside `POST /v1/sign-client-certificate`.
- Replace `Flannel` with a policy-enforcing CNI (`Calico`, `Cilium`, or `Canal`) if runtime `NetworkPolicy` enforcement is required.

### Assumptions Requiring Human Confirmation
- Whether the DBA has already created the `svc_ca_signer` role in PostgreSQL (`database/security/05_provision_svc_ca_signer.sql` is idempotent and reference-only).
- Whether `audit_events` sequence grant is needed when TX B writes audit rows directly from the signer (noted inline in `05_provision_svc_ca_signer.sql`).
- Whether the existing `kube-insightai-agent-ca` Secret in `kube-insightaiv2` should be manually deleted **after** confirming `kube-insightai-ca-signer` is running cleanly.

---

## 4. Certificate Issuance & Bootstrap Design

The remote-agent enrollment API (`/api/clusters/enroll`) **cannot** bootstrap the central agent's `signer-client` certificate because it already depends on `get_default_signer_client()` calling `kube-insightai-ca-signer` over mTLS (circular dependency).

**Bootstrap mechanism (`scripts/bootstrap_signer_mtls.sh`):**
1. Runs **offline** in a private directory outside Git (`umask 077`, `chmod 600` on keys).
2. Refuses to overwrite existing files unless `--rotate` is explicitly passed.
3. Generates a dedicated internal ECDSA P-256 mTLS CA (`ca.crt` / `ca.key`), completely separate from the Agent CA.
4. Issues `tls.crt` / `tls.key` for the central agent (`CN=enrollment-authority`, `keyUsage=critical,digitalSignature`, `extendedKeyUsage=clientAuth`, `CA:FALSE`).
5. Issues `server-tls.crt` / `server-tls.key` for `kube-insightai-ca-signer` (`CN=kube-insightai-ca-signer` to stay under the 64-char X.509 CN limit; `subjectAltName=DNS:kube-insightai-ca-signer.kube-insightai-ca-signer.svc.cluster.local,DNS:kube-insightai-ca-signer`; `extendedKeyUsage=serverAuth`).
6. Verifies both leaf certs against `ca.crt` via `openssl verify`.

**Deployment order (non-circular):**
1. DBA runs Alembic migrations + `database/security/05_provision_svc_ca_signer.sql` and sets `svc_ca_signer` password.
2. Operator runs `scripts/bootstrap_signer_mtls.sh` once offline and uploads the certs/keys/DB creds to Jenkins credentials.
3. Jenkins applies `ca-signer/namespace.yaml` and `ca-signer/rbac.yaml`, provisions all 3 Secrets in `kube-insightai-ca-signer` and `kube-insightai-signer-client-tls` in `kube-insightaiv2`.
4. Jenkins applies `ca-signer/networkpolicy.yaml` + `ca-signer/deployment.yaml` and waits for `deployment/kube-insightai-ca-signer` rollout **before** rolling out `kube-insightaiv2-agent`.

---

## 5. PostgreSQL Access Matrix & Least-Privilege SQL

Based on live code inspection:
- `app/signer/transport.py` currently uses an in-memory `NonceReplayCache` and issues **zero** SQL queries directly.
- `app/signer/tx_coordinator.py` executes `SET LOCAL lock_timeout`, `SET LOCAL statement_timeout`, and `SELECT pg_advisory_xact_lock(public.cert_revocation_lock_key(:issuer, :serial))`.
- `database/security/01_pg_security_functions.sql` grants `EXECUTE` strictly to `svc_ca_signer` on `hash_lease_token_v1`, `cert_revocation_lock_key`, `lock_cluster_for_enrollment`, `mark_cluster_connecting`, and `purge_expired_internal_request_nonces`.
- `database/security/03_role_privileges.sql` specifies TX B table/column grants: `clusters` (`SELECT`), `enrollment_transactions` (`SELECT`, narrow `UPDATE`), `cluster_agent_credentials` (`SELECT`, `INSERT`), `cluster_connections` (`INSERT`), `audit_events` (`INSERT`), `internal_request_nonces` (`SELECT`, `INSERT`), `internal_revoked_certs` (`SELECT`).

See `database/security/05_provision_svc_ca_signer.sql` for the complete DBA-reviewable SQL.

---

## 6. Jenkins Credential Inventory

| Jenkins Credential ID | Type | Target Namespace / Secret | Secret Key |
|---|---|---|---|
| `AGENT_CA_CERT` | Secret file | `kube-insightai-ca-signer/kube-insightai-ca-private-key` AND `kube-insightaiv2/kube-insightai-agent-ca-public` | `ca.crt` |
| `AGENT_CA_KEY` | Secret file | `kube-insightai-ca-signer/kube-insightai-ca-private-key` ONLY | `ca.key` |
| `SIGNER_SERVER_CERT` | Secret file | `kube-insightai-ca-signer/kube-insightai-signer-server-tls` | `tls.crt` |
| `SIGNER_SERVER_KEY` | Secret file | `kube-insightai-ca-signer/kube-insightai-signer-server-tls` | `tls.key` |
| `SIGNER_CLIENT_CA_CERT` | Secret file | `kube-insightai-ca-signer/kube-insightai-signer-server-tls` | `client-ca.crt` |
| `DB_USERNAME_SIGNER` | Secret text | `kube-insightai-ca-signer/kube-insightai-signer-db-credentials` | `DB_USERNAME` |
| `DB_PASSWORD_SIGNER` | Secret text | `kube-insightai-ca-signer/kube-insightai-signer-db-credentials` | `DB_PASSWORD` |
| `SIGNER_CLIENT_CERT` | Secret file | `kube-insightaiv2/kube-insightai-signer-client-tls` | `tls.crt` |
| `SIGNER_CLIENT_KEY` | Secret file | `kube-insightaiv2/kube-insightai-signer-client-tls` | `tls.key` |
| `SIGNER_SERVER_CA_CERT` | Secret file | `kube-insightaiv2/kube-insightai-signer-client-tls` | `ca.crt` |

*(When using one internal mTLS CA, `SIGNER_CLIENT_CA_CERT` and `SIGNER_SERVER_CA_CERT` can both be uploaded from `~/kube-insightai-signer-mtls/ca.crt`; keeping separate credential IDs allows independent rotation later.)*

---

## 7. Complete Updated/New Files (in zip bundle)

- `app/signer/main.py` (new)
- `Jenkinsfile` (updated)
- `scripts/bootstrap_signer_mtls.sh` (new)
- `database/security/05_provision_svc_ca_signer.sql` (new)
- `scripts/validate_auth03_a1_batch4_manifests.py` (updated)
- `tests/test_auth03_a1_provisioning.py` (new)
- `docs/AUTH03_A1_CA_SIGNER_PROVISIONING_AUDIT.md` (new)

---

## 8. Tests Added

`tests/test_auth03_a1_provisioning.py` verifies:
- `app/signer/main.py` exists and fails closed on missing CA/allowlist env vars.
- `Jenkinsfile` never places `ca.key` or `AGENT_CA_KEY` into `kube-insightaiv2`.
- `Jenkinsfile` provisions all 5 required Secrets in the correct namespaces and deploys/waits on `kube-insightai-ca-signer`.
- `05_provision_svc_ca_signer.sql` enforces `LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS` and no `ALL PRIVILEGES`.
- `scripts/bootstrap_signer_mtls.sh` creates `0600` private keys, `CN=enrollment-authority` with `clientAuth`, full FQDN DNS SAN with `serverAuth`, and refuses to overwrite existing material without `--rotate`.

---

## 9. Exact Local Validation Commands

```bash
python3 -m py_compile app/signer/main.py scripts/validate_auth03_a1_batch4_manifests.py tests/test_auth03_a1_provisioning.py
python3 scripts/validate_auth03_a1_batch4_manifests.py
python3 -m unittest tests/test_auth03_a1_provisioning.py -v
pytest tests/test_auth03_a1_batch3_mtls.py tests/test_auth03_a1_batch4_manifests.py tests/test_auth03_a1_provisioning.py -v
```

---

## 10. Expected Validation Results

- `validate_auth03_a1_batch4_manifests.py` prints `VALIDATION PASSED: 0 errors ...`.
- `test_auth03_a1_provisioning.py` passes all 5 tests (`OK`).
- Existing `test_auth03_a1_batch3_mtls.py` and `test_auth03_a1_batch4_manifests.py` continue to pass unchanged.

---

## 11. Remaining Security Risks & Unresolved Decisions

1. **Flannel does not enforce `NetworkPolicy`:** `kubernetes-manifests/ca-signer/networkpolicy.yaml` is declarative intent only until a policy-enforcing CNI (`Calico`, `Cilium`, or `Canal`) is installed and verified.
2. **Existing `kube-insightai-agent-ca` Secret in `kube-insightaiv2`:** Removing it from `Jenkinsfile` stops future recreation, but any existing Secret already in the cluster must be removed manually after verifying `kube-insightai-ca-signer` is healthy.
3. **In-memory `NonceReplayCache`:** Current `transport.py` uses a per-process replay cache (`replicas: 1`, `strategy: Recreate`). Scaling beyond 1 replica requires switching nonce persistence to PostgreSQL `internal_request_nonces`.
4. **No `livenessProbe`/`readinessProbe` on `ca-signer`:** Left unchanged because the signer currently exposes only `POST /v1/sign-client-certificate`.
