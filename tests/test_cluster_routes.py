import os
import subprocess
import sys


def test_cluster_registration_and_enrollment_api(tmp_path):
    db_path = tmp_path / "cluster_api.db"
    ca_dir = tmp_path / "ca"

    script = rf"""
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

# Generate an ephemeral CA strictly inside this test directory
ca_dir = Path(r"{ca_dir}")
ca_dir.mkdir(parents=True, exist_ok=True)
ca_key = ec.generate_private_key(ec.SECP256R1())
now = datetime.now(timezone.utc)
ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Kube-InsightAI CA")])
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(ca_subject)
    .issuer_name(ca_subject)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - timedelta(minutes=1))
    .not_valid_after(now + timedelta(days=7))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=None,
            decipher_only=None,
        ),
        critical=True,
    )
    .sign(ca_key, hashes.SHA256())
)
ca_cert_path = ca_dir / "ca.crt"
ca_key_path = ca_dir / "ca.key"
ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
ca_key_path.write_bytes(
    ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
)
os.chmod(ca_key_path, 0o600)

os.environ["SIGNER_TRANSPORT_MODE"] = "in_process"
os.environ["AGENT_CA_CERT_PATH"] = str(ca_cert_path)
os.environ["AGENT_CA_KEY_PATH"] = str(ca_key_path)
os.environ["PUBLIC_PLATFORM_URL"] = "https://platform.example.test"
os.environ["AUTH_SECRET_KEY"] = "test-secret-key-at-least-32-characters-long"
os.environ["ENROLLMENT_RATE_LIMIT_MAX_ATTEMPTS"] = "3"
os.environ["ENROLLMENT_RATE_LIMIT_WINDOW_SECONDS"] = "60"

from app.api.cluster_routes import reset_enrollment_rate_limiter, router as cluster_router
from app.auth import create_access_token
from app.database import (
    AuditEvent,
    ClusterAgentCredential,
    ClusterConnection,
    ClusterRegistrationToken,
    SessionLocal,
    User,
    init_db,
)
from app.services.cluster_registry import hash_registration_token
from app.services.agent_connection_manager import agent_connection_manager

init_db()

app = FastAPI()
app.include_router(cluster_router, prefix="/api")
client = TestClient(app)

with SessionLocal() as db:
    admin = User(username="api-admin", password_hash="x", role="admin", is_active=True)
    user = User(username="api-user", password_hash="x", role="user", is_active=True)
    db.add_all([admin, user])
    db.commit()
    db.refresh(admin)
    db.refresh(user)
    admin_headers = {{"Authorization": f"Bearer {{create_access_token(admin)}}"}}
    user_headers = {{"Authorization": f"Bearer {{create_access_token(user)}}"}}

# Non-admin cannot register cluster
r = client.post("/api/clusters/register", json={{"name": "Remote A"}}, headers=user_headers)
assert r.status_code == 403

# Admin registers remote cluster
r = client.post(
    "/api/clusters/register",
    json={{"name": "Prod EU", "description": "EU prod", "connection_method": "agent"}},
    headers=admin_headers,
)
assert r.status_code == 201, r.text
body = r.json()
cluster_id = body["cluster"]["id"]
token_1 = body["enrollment"]["token"]
assert body["cluster"]["status"] == "pending"
assert token_1 not in body["installation"]["command"]
assert body["installation"]["command"] == "curl -fsSL https://platform.example.test/install-agent.sh | sudo bash"

# Verify only hash stored in DB
with SessionLocal() as db:
    tok_row = db.scalar(select(ClusterRegistrationToken).where(ClusterRegistrationToken.cluster_id == uuid.UUID(cluster_id)))
    assert tok_row.token_hash == hash_registration_token(token_1)
    assert tok_row.token_hash != token_1

# Regenerate token revokes previous token
r = client.post(f"/api/clusters/{{cluster_id}}/enrollment-token", headers=admin_headers)
assert r.status_code == 200
token_2 = r.json()["enrollment"]["token"]
assert token_2 != token_1

# Check enrollment status never exposes token or hash
r = client.get(f"/api/clusters/{{cluster_id}}/enrollment-status", headers=admin_headers)
assert r.status_code == 200
st = r.json()["enrollment_status"]
assert st["has_active_enrollment_token"] is True
assert token_2 not in r.text

# Generate agent key + CSR (private key stays client-side)
agent_id = str(uuid.uuid4())
agent_key = ec.generate_private_key(ec.SECP256R1())
agent_pub_pem = agent_key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("utf-8")
agent_csr_pem = (
    x509.CertificateSigningRequestBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, agent_id)]))
    .sign(agent_key, hashes.SHA256())
    .public_bytes(serialization.Encoding.PEM)
    .decode("utf-8")
)

# Old revoked token rejected with generic 401
r = client.post(
    "/api/clusters/enroll",
    json={{
        "cluster_id": cluster_id,
        "enrollment_token": token_1,
        "agent_id": agent_id,
        "public_key": agent_pub_pem,
        "csr": agent_csr_pem,
        "agent_version": "1.0.0",
    }},
)
assert r.status_code == 401

# Mismatched public key rejected
other_key = ec.generate_private_key(ec.SECP256R1())
other_pub_pem = other_key.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("utf-8")
r = client.post(
    "/api/clusters/enroll",
    json={{
        "cluster_id": cluster_id,
        "enrollment_token": token_2,
        "agent_id": agent_id,
        "public_key": other_pub_pem,
        "csr": agent_csr_pem,
        "agent_version": "1.0.0",
    }},
)
assert r.status_code == 400, f"{{r.status_code}}: {{r.text}}"

reset_enrollment_rate_limiter()

# Valid enrollment succeeds and issues real client cert
r = client.post(
    "/api/clusters/enroll",
    json={{
        "cluster_id": cluster_id,
        "enrollment_token": token_2,
        "agent_id": agent_id,
        "public_key": agent_pub_pem,
        "csr": agent_csr_pem,
        "agent_version": "1.0.0",
    }},
)
assert r.status_code == 200, r.text
enroll_data = r.json()
assert enroll_data["cluster_status"] == "connecting"
assert "BEGIN CERTIFICATE" in enroll_data["certificate"]
assert "BEGIN CERTIFICATE" in enroll_data["ca_certificate"]
assert "PRIVATE KEY" not in r.text

# Replay of consumed token fails
r = client.post(
    "/api/clusters/enroll",
    json={{
        "cluster_id": cluster_id,
        "enrollment_token": token_2,
        "agent_id": str(uuid.uuid4()),
        "public_key": agent_pub_pem,
        "csr": agent_csr_pem,
        "agent_version": "1.0.0",
    }},
)
assert r.status_code == 401

# Rate limit triggers after repeated failures
reset_enrollment_rate_limiter()
for _ in range(3):
    client.post(
        "/api/clusters/enroll",
        json={{
            "cluster_id": cluster_id,
            "enrollment_token": "bad-token-value-1234567890",
            "agent_id": str(uuid.uuid4()),
            "public_key": agent_pub_pem,
            "csr": agent_csr_pem,
        }},
    )
r = client.post(
    "/api/clusters/enroll",
    json={{
        "cluster_id": cluster_id,
        "enrollment_token": "bad-token-value-1234567890",
        "agent_id": str(uuid.uuid4()),
        "public_key": agent_pub_pem,
        "csr": agent_csr_pem,
    }},
)
assert r.status_code == 429

# Local Cluster cannot be revoked
r = client.post("/api/clusters/local/revoke", headers=admin_headers)
assert r.status_code == 400

# Track live-session invalidation during cluster revocation.
disconnect_calls = []
original_disconnect = agent_connection_manager.disconnect

async def tracking_disconnect(**kwargs):
    disconnect_calls.append(kwargs.copy())
    await original_disconnect(**kwargs)

agent_connection_manager.disconnect = tracking_disconnect

# Admin revokes remote cluster
r = client.post(f"/api/clusters/{{cluster_id}}/revoke", headers=admin_headers)
assert r.status_code == 200
assert r.json()["cluster"]["status"] == "revoked"
assert len(disconnect_calls) == 1
assert str(disconnect_calls[0]["cluster_id"]) == cluster_id
assert disconnect_calls[0]["reason"] == "revoked"

agent_connection_manager.disconnect = original_disconnect

# Revoked cluster returns 404 on normal lookup
r = client.get(f"/api/clusters/{{cluster_id}}", headers=admin_headers)
assert r.status_code == 404

print("Batch 2 cluster registration and enrollment API tests passed")
"""

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["ENROLLMENT_ADMIN_DATABASE_URL"] = env["DATABASE_URL"]
    env["CENTRAL_AGENT_DATABASE_URL"] = env["DATABASE_URL"]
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
    assert "Batch 2 cluster registration and enrollment API tests passed" in result.stdout