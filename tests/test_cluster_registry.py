import os
import subprocess
import sys


def test_cluster_models_and_constraints(tmp_path):
    db_path = tmp_path / "cluster_models.db"

    script = r"""
import uuid
from sqlalchemy.exc import IntegrityError
from app.database import (
    Cluster,
    SessionLocal,
    User,
    UserClusterBinding,
    init_db,
)

init_db()

with SessionLocal() as db:
    admin = User(
        username="model-admin",
        password_hash="hashed-secret",
        role="admin",
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)

    # Local Cluster was seeded by init_db
    local = db.query(Cluster).filter(Cluster.connection_method == "local").one()
    assert isinstance(local.id, uuid.UUID)
    assert local.name == "Local Cluster"
    assert local.status == "connected"

    # Enforcing single Local Cluster
    dup_local = Cluster(
        name="Second Local",
        connection_method="local",
        status="connected",
    )
    db.add(dup_local)
    try:
        db.commit()
        raise AssertionError("Expected IntegrityError for second Local Cluster")
    except IntegrityError:
        db.rollback()

    # Invalid connection_method rejected by model validation
    try:
        Cluster(
            name="Bad Method",
            connection_method="ssh",
            status="pending",
            created_by=admin.id,
        )
        raise AssertionError("Expected ValueError for invalid connection_method")
    except ValueError:
        pass

    # Invalid status rejected by model validation
    try:
        Cluster(
            name="Bad Status",
            connection_method="agent",
            status="unknown",
            created_by=admin.id,
        )
        raise AssertionError("Expected ValueError for invalid status")
    except ValueError:
        pass

    # Remote cluster without created_by rejected by DB check constraint
    no_creator = Cluster(
        name="Orphan Remote",
        connection_method="agent",
        status="pending",
        created_by=None,
    )
    db.add(no_creator)
    try:
        db.commit()
        raise AssertionError("Expected IntegrityError for remote cluster without created_by")
    except IntegrityError:
        db.rollback()

print("Cluster model and constraint tests passed")
"""

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["KUBE_INSIGHTAI_TESTING"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=os.getcwd(),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Cluster model and constraint tests passed" in result.stdout


def test_cluster_registry_and_tokens(tmp_path):
    db_path = tmp_path / "cluster_registry.db"

    script = r"""
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from sqlalchemy import select
from app.database import (
    ClusterAgentCredential,
    ClusterConnection,
    ClusterRegistrationToken,
    SessionLocal,
    User,
    UserClusterBinding,
    init_db,
    utc_now,
)
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterConflictError,
    ClusterNotFoundError,
    ClusterRevokedError,
    ClusterValidationError,
    create_cluster,
    ensure_local_cluster,
    get_enrollment_status,
    generate_registration_token,
    get_cluster,
    hash_registration_token,
    list_clusters,
    resolve_cluster_id,
    revoke_cluster,
    update_cluster_status,
)

init_db()

# Idempotency & concurrent Local Cluster initialization
def _init_local():
    with SessionLocal() as session:
        return ensure_local_cluster(session).id

with ThreadPoolExecutor(max_workers=4) as pool:
    ids = list(pool.map(lambda _: _init_local(), range(4)))
assert len(set(ids)) == 1
local_id = ids[0]

with SessionLocal() as db:
    assert resolve_cluster_id(db, "local") == local_id
    assert resolve_cluster_id(db, str(local_id)) == local_id

    try:
        resolve_cluster_id(db, "not-a-uuid")
        raise AssertionError("Expected ClusterValidationError")
    except ClusterValidationError:
        pass

    try:
        resolve_cluster_id(db, str(uuid.uuid4()))
        raise AssertionError("Expected ClusterNotFoundError")
    except ClusterNotFoundError:
        pass

    admin = User(
        username="reg-admin",
        password_hash="hashed-secret",
        role="admin",
        is_active=True,
    )
    normal_user = User(
        username="reg-user",
        password_hash="hashed-secret",
        role="user",
        is_active=True,
    )
    db.add_all([admin, normal_user])
    db.commit()
    db.refresh(admin)
    db.refresh(normal_user)

    remote = create_cluster(
        db,
        name="Prod Cluster",
        description="Primary production cluster",
        connection_method="agent",
        created_by=admin.id,
    )
    assert remote.status == "pending"
    assert remote.connection_method == "agent"

    # Duplicate name rejected
    try:
        create_cluster(
            db,
            name="Prod Cluster",
            connection_method="agent",
            created_by=admin.id,
        )
        raise AssertionError("Expected ClusterConflictError")
    except ClusterConflictError:
        pass

    # Strict RBAC: unbound users see nothing until explicitly assigned
    assert list_clusters(db, normal_user) == []
    assert {c.id for c in list_clusters(db, admin)} == {remote.id}

    db.add_all([
        UserClusterBinding(user_id=admin.id, cluster_id=local_id, role="admin"),
        UserClusterBinding(user_id=normal_user.id, cluster_id=local_id, role="user"),
    ])
    db.commit()

    # After binding to Local Cluster: admin sees both, normal_user sees only Local Cluster
    admin_clusters = list_clusters(db, admin)
    assert {c.id for c in admin_clusters} == {local_id, remote.id}

    user_clusters = list_clusters(db, normal_user)
    assert [c.id for c in user_clusters] == [local_id]

    try:
        get_cluster(db, remote.id, normal_user)
        raise AssertionError("Expected ClusterAccessDeniedError")
    except ClusterAccessDeniedError:
        pass

    # Token generation: >=256-bit entropy, hash-only, 900s expiry, revokes previous
    t1 = generate_registration_token(db, remote.id, admin.id)
    assert len(t1) >= 43
    tok1 = db.scalar(
        select(ClusterRegistrationToken).where(
            ClusterRegistrationToken.token_hash == hash_registration_token(t1)
        )
    )
    assert tok1 is not None
    ttl = (tok1.expires_at - tok1.created_at).total_seconds()
    assert 895 <= ttl <= 905

    t2 = generate_registration_token(db, remote.id, admin.id)
    db.refresh(tok1)
    assert tok1.revoked_at is not None
    assert t1 != t2

    # Status updates
    updated = update_cluster_status(db, remote.id, "connected")
    assert updated.last_seen_at is not None

    # Add credential and connection; verify enrollment status expiry semantics.
    credential = ClusterAgentCredential(
        cluster_id=remote.id,
        agent_id=uuid.uuid4(),
        certificate_fingerprint="sha256:abc",
        expires_at=utc_now() + timedelta(days=30),
    )
    db.add(credential)
    db.add(
        ClusterConnection(
            cluster_id=remote.id,
            agent_id=uuid.uuid4(),
            connection_status="connected",
        )
    )
    db.commit()

    # An unexpired, non-revoked credential is reported as issued.
    enrollment = get_enrollment_status(db, remote.id, admin)
    assert enrollment["agent_credential_issued"] is True
    assert enrollment["credential_expires_at"] is not None

    # Expiry alone makes the credential inactive, even without revocation.
    credential.expires_at = utc_now() - timedelta(seconds=1)
    db.commit()
    enrollment = get_enrollment_status(db, remote.id, admin)
    assert enrollment["agent_credential_issued"] is False
    assert enrollment["credential_expires_at"] is None

    # Revocation also makes the credential inactive.
    credential.expires_at = utc_now() + timedelta(days=30)
    credential.revoked_at = utc_now()
    db.commit()
    enrollment = get_enrollment_status(db, remote.id, admin)
    assert enrollment["agent_credential_issued"] is False
    assert enrollment["credential_expires_at"] is None

    # Local Cluster cannot be revoked
    try:
        revoke_cluster(db, "local", admin)
        raise AssertionError("Expected ClusterValidationError")
    except ClusterValidationError:
        pass

    # Revoke remote cluster
    revoked = revoke_cluster(db, remote.id, admin)
    assert revoked.status == "revoked"
    assert revoked.revoked_at is not None

    # Revoked cluster rejected by resolve_cluster_id and status updates
    try:
        resolve_cluster_id(db, remote.id)
        raise AssertionError("Expected ClusterRevokedError")
    except ClusterRevokedError:
        pass

    # Historical connection record preserved and marked revoked
    conns = db.scalars(
        select(ClusterConnection).where(ClusterConnection.cluster_id == remote.id)
    ).all()
    assert len(conns) == 1
    assert conns[0].connection_status == "revoked"

print("Cluster registry and token tests passed")
"""

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["KUBE_INSIGHTAI_TESTING"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=os.getcwd(),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Cluster registry and token tests passed" in result.stdout


def test_alembic_upgrade_backfill_and_downgrade(tmp_path):
    db_path = tmp_path / "alembic_test.db"

    script = r"""
from datetime import datetime, timezone
import os
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

url = os.environ["DATABASE_URL"]
engine = create_engine(url)

with engine.begin() as conn:
    conn.execute(text(
        "CREATE TABLE users ("
        "id INTEGER PRIMARY KEY, username VARCHAR(100) NOT NULL UNIQUE, "
        "password_hash VARCHAR(255) NOT NULL, role VARCHAR(30) NOT NULL, "
        "is_active BOOLEAN NOT NULL, created_at DATETIME NOT NULL)"
    ))
    conn.execute(text(
        "CREATE TABLE remediation_proposals ("
        "id INTEGER PRIMARY KEY, action VARCHAR(100) NOT NULL, namespace VARCHAR(63) NOT NULL, "
        "deployment VARCHAR(253) NOT NULL, resource_kind VARCHAR(63) NOT NULL, "
        "resource_name VARCHAR(253) NOT NULL, label_selector VARCHAR(253), "
        "reason TEXT NOT NULL, status VARCHAR(30) NOT NULL, execution_enabled BOOLEAN NOT NULL, "
        "execution_status VARCHAR(30) NOT NULL, requested_by VARCHAR(255), created_at DATETIME NOT NULL)"
    ))
    conn.execute(text(
        "CREATE TABLE audit_events ("
        "id INTEGER PRIMARY KEY, proposal_id INTEGER, actor VARCHAR(255), "
        "event_type VARCHAR(100) NOT NULL, details JSON NOT NULL, created_at DATETIME NOT NULL)"
    ))
    conn.execute(text(
        "CREATE TABLE investigation_history ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, question TEXT NOT NULL, "
        "response TEXT NOT NULL, route VARCHAR(100), namespace VARCHAR(63), "
        "sources JSON NOT NULL, created_at DATETIME NOT NULL)"
    ))
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(text(
        "INSERT INTO users (id, username, password_hash, role, is_active, created_at) "
        "VALUES (1, 'admin', 'hash', 'admin', 1, :now)"
    ), {"now": now})
    conn.execute(text(
        "INSERT INTO remediation_proposals (id, action, namespace, deployment, resource_kind, "
        "resource_name, reason, status, execution_enabled, execution_status, created_at) "
        "VALUES (1, 'restart_deployment', 'default', 'web', 'Deployment', 'web', 'OOM', 'proposed', 0, 'not_started', :now)"
    ), {"now": now})
    conn.execute(text(
        "INSERT INTO audit_events (id, proposal_id, actor, event_type, details, created_at) "
        "VALUES (1, 1, 'admin', 'proposal_created', '{}', :now)"
    ), {"now": now})
    conn.execute(text(
        "INSERT INTO investigation_history (id, user_id, question, response, sources, created_at) "
        "VALUES (1, 1, 'Why crash?', 'OOMKilled', '[]', :now)"
    ), {"now": now})

cfg = Config("alembic.ini")
command.upgrade(cfg, "head")

with engine.connect() as conn:
    tables = set(inspect(engine).get_table_names())
    assert "clusters" in tables
    assert "cluster_registration_tokens" in tables
    assert "cluster_agent_credentials" in tables
    assert "cluster_connections" in tables

    local_id = conn.execute(
        text("SELECT id FROM clusters WHERE connection_method = 'local'")
    ).scalar_one()
    assert conn.execute(text("SELECT cluster_id FROM remediation_proposals WHERE id = 1")).scalar_one() == local_id
    assert conn.execute(text("SELECT cluster_id FROM audit_events WHERE id = 1")).scalar_one() == local_id
    assert conn.execute(text("SELECT cluster_id FROM investigation_history WHERE id = 1")).scalar_one() == local_id

command.downgrade(cfg, "base")

tables_after = set(inspect(engine).get_table_names())
assert "clusters" not in tables_after
assert "cluster_registration_tokens" not in tables_after
assert "cluster_agent_credentials" not in tables_after
assert "cluster_connections" not in tables_after
assert "cluster_id" not in {c["name"] for c in inspect(engine).get_columns("remediation_proposals")}

print("Alembic upgrade, backfill, and downgrade passed")
"""

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["KUBE_INSIGHTAI_TESTING"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=os.getcwd(),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Alembic upgrade, backfill, and downgrade passed" in result.stdout


def test_init_db_excludes_multi_cluster_tables_on_postgresql(tmp_path):
    """Verify legacy metadata excludes Alembic-managed cluster schema."""
    db_path = tmp_path / "pg_guard.db"

    script = r"""
from app import database

expected_cluster_tables = {
    "clusters",
    "cluster_registration_tokens",
    "cluster_agent_credentials",
    "cluster_connections",
}

assert database.MULTI_CLUSTER_TABLE_NAMES == expected_cluster_tables

legacy_metadata = database._build_legacy_metadata()

# Multi-cluster tables must not be included.
assert not (
    expected_cluster_tables
    & set(legacy_metadata.tables.keys())
)

# Legacy tables must remain present.
assert "users" in legacy_metadata.tables
assert "remediation_proposals" in legacy_metadata.tables
assert "audit_events" in legacy_metadata.tables
assert "investigation_history" in legacy_metadata.tables

# Alembic-managed cluster_id columns must be excluded.
for table_name in (
    "remediation_proposals",
    "audit_events",
    "investigation_history",
):
    table = legacy_metadata.tables[table_name]
    assert "cluster_id" not in table.c

    # No legacy constraint may reference the clusters table.
    for constraint in table.foreign_key_constraints:
        for element in constraint.elements:
            assert element.target_fullname != "clusters.id"

# Other legacy foreign keys must remain intact.
assert any(
    element.target_fullname == "remediation_proposals.id"
    for constraint in legacy_metadata.tables["audit_events"].foreign_key_constraints
    for element in constraint.elements
)

print("PostgreSQL legacy metadata ownership check passed")
"""

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["KUBE_INSIGHTAI_TESTING"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=os.getcwd(),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        "PostgreSQL legacy metadata ownership check passed"
        in result.stdout
    )

    
