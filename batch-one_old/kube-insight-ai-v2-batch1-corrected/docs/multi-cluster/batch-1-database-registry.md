# Batch 1: Multi-Cluster Database Models, Alembic Migration & Cluster Registry

## 1. Database Architecture

Batch 1 extends the existing PostgreSQL + SQLAlchemy 2.x database (`app/database.py`) using the existing `Base`, `engine`, `SessionLocal`, and `User` model. All new cluster-related tables use UUID primary keys (`Uuid(as_uuid=True)`) and timezone-aware UTC timestamps (`utc_now`).

## 2. New Models & Relationships

- **`Cluster` (`clusters`)**:
  - Fields: `id` (UUID PK), `name` (unique, 100 chars), `description` (500 chars, nullable), `connection_method` (`local` | `agent`), `status` (`pending` | `enrolling` | `connecting` | `connected` | `disconnected` | `revoked`), `kubernetes_version`, `created_by` (FK `users.id`, nullable only for `local`), `created_at`, `updated_at`, `last_seen_at`, `revoked_at`.
  - Constraints: `ck_clusters_connection_method`, `ck_clusters_status`, `ck_clusters_remote_requires_creator`, and partial unique index `uq_clusters_single_local` enforcing at most one Local Cluster.
- **`ClusterRegistrationToken` (`cluster_registration_tokens`)**:
  - Fields: `id` (UUID PK), `cluster_id` (FK `clusters.id`, indexed), `token_hash` (unique, SHA-256 hex digest—plaintext is never stored), `expires_at` (indexed), `consumed_at`, `revoked_at`, `created_by` (FK `users.id`), `created_at`.
- **`ClusterAgentCredential` (`cluster_agent_credentials`)**:
  - Fields: `id` (UUID PK), `cluster_id` (FK `clusters.id`, indexed), `agent_id` (UUID, unique), `certificate_fingerprint`, `certificate_serial` (unique when non-null), `expires_at`, `revoked_at`, `created_at`. Stores no private keys or plaintext secrets.
- **`ClusterConnection` (`cluster_connections`)**:
  - Fields: `id` (UUID PK), `cluster_id` (FK `clusters.id`, indexed), `agent_id` (UUID, nullable for Local Cluster, indexed), `connection_status` (`connecting` | `connected` | `disconnected` | `revoked`), `connected_at`, `last_heartbeat_at`, `disconnected_at`, `agent_version`, `connection_metadata` (JSON). Preserves full connection history.
- **Existing Model Extensions**:
  - Added nullable `cluster_id` (UUID FK to `clusters.id`, indexed) to `RemediationProposal`, `AuditEvent`, and `InvestigationHistory`.

## 3. Local Cluster Compatibility & Initialization

- The frontend continues sending `"local"` as the cluster identifier. `cluster_registry.resolve_cluster_id(db, "local")` resolves `"local"` to the stable UUID of the singleton Local Cluster record.
- `app/database.py:init_db()` calls `app.services.cluster_registry.ensure_local_cluster(db)` idempotently on startup (handling concurrent startup attempts via `uq_clusters_single_local` + `IntegrityError` fallback) without running schema migrations automatically.

## 4. Access Control Policy

- **Local Cluster**: Accessible to all active authenticated users (`user`, `approver`, `admin`), preserving existing single-cluster behavior.
- **Remote Clusters**:
  - Only `admin` users can register (`create_cluster`), issue registration tokens (`generate_registration_token`), or revoke (`revoke_cluster`) remote clusters.
  - `admin` users can list and inspect all non-revoked clusters.
  - Non-admin users (`user`, `approver`) can only see the Local Cluster and remote clusters they created (`created_by == current_user.id`). `_user_can_access_cluster()` in `app/services/cluster_registry.py` serves as the extension point for future per-cluster RBAC.

## 5. Migration & Rollback Process

```bash
cd /home/ubuntu/kube-insight-ai-agent-v2
# Activate your project virtual environment if required
# source .venv/bin/activate

# Review current Alembic state
alembic current

# Preview migration SQL before applying
alembic upgrade --sql head

# Apply migration when approved
alembic upgrade head
```

### Rollback Warning

Running `alembic downgrade base` drops `cluster_connections`, `cluster_agent_credentials`, `cluster_registration_tokens`, `clusters`, and the `cluster_id` columns on `remediation_proposals`, `audit_events`, and `investigation_history`. **Downgrading discards the new cluster registry and cluster associations**, while preserving all pre-existing application tables and records.

```bash
alembic downgrade base
```

## 6. Environment & Test Commands

- Requires `alembic>=1.13.0` (added to `requirements.txt`) and `DATABASE_URL` set to PostgreSQL (`postgresql+psycopg://...`) or SQLite with `KUBE_INSIGHTAI_TESTING=1` for local tests.

```bash
pytest tests/test_cluster_registry.py -v
pytest -v
```

## 7. Guidance for Batch 2 (Enrollment API & Certificate Issuance)

- Use `cluster_registry.generate_registration_token(db, cluster_id, current_user.id)` to issue 900-second one-time tokens.
- Validate incoming enrollment tokens by hashing with `cluster_registry.hash_registration_token(token)` and performing an atomic conditional `UPDATE` checking `consumed_at IS NULL`, `revoked_at IS NULL`, and `expires_at > utc_now()`.
- Persist issued agent certificate fingerprints/serials in `ClusterAgentCredential` (never storing private keys).

## 8. Known Limitations

- Per-cluster RBAC grants for non-admin users are not yet implemented (conservative creator-only policy applies to remote clusters).
- `app/executor/database.py` is unchanged in Batch 1; executor cluster-aware routing is deferred to Batch 4.
