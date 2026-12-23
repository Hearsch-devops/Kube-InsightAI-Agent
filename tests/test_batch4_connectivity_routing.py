"""Unit tests for Batch 4: mTLS auth, protocol v1, connection manager, MCP router, and Executor isolation."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.services.agent_protocol import (
    OperationResponseMessage,
    ProtocolError,
    parse_agent_message,
)
from remote_agent.ws_client import (
    build_mtls_ssl_context,
    build_ws_url,
    compute_backoff_seconds,
)


def test_protocol_valid_and_invalid_messages():
    cid = str(uuid.uuid4())
    aid = str(uuid.uuid4())
    rid = str(uuid.uuid4())

    hb = parse_agent_message(
        f'{{"protocol_version":"1","message_type":"heartbeat","agent_id":"{aid}",'
        f'"cluster_id":"{cid}","health_status":"healthy"}}'
    )
    assert hb.message_type == "heartbeat"

    req = parse_agent_message(
        f'{{"protocol_version":"1","message_type":"operation_request","request_id":"{rid}",'
        f'"operation":"list_pods","parameters":{{"namespace":"default"}}}}'
    )
    assert req.operation == "list_pods"

    # Unsupported version
    with pytest.raises(ProtocolError):
        parse_agent_message('{"protocol_version":"99","message_type":"heartbeat"}')

    # Unknown message type
    with pytest.raises(ProtocolError):
        parse_agent_message('{"protocol_version":"1","message_type":"exec_shell"}')

    # Forbidden operation
    with pytest.raises(ProtocolError):
        parse_agent_message(
            f'{{"protocol_version":"1","message_type":"operation_request","request_id":"{rid}",'
            f'"operation":"delete_pod","parameters":{{}}}}'
        )

    # Malformed JSON
    with pytest.raises(ProtocolError):
        parse_agent_message("{not-json")


def test_ws_url_and_backoff_bounds():
    assert build_ws_url("https://platform.example.com") == "wss://platform.example.com/api/agents/ws"
    assert build_ws_url("http://localhost:8000/") == "ws://localhost:8000/api/agents/ws"
    assert build_ws_url(
        "https://platform.example.com",
        "wss://192.168.48.171:30443",
    ) == "wss://192.168.48.171:30443/api/agents/ws"
    assert build_ws_url(
        "https://platform.example.com",
        "wss://192.168.48.171:30443/api/agents/ws",
    ) == "wss://192.168.48.171:30443/api/agents/ws"
    assert build_ws_url(
        "https://platform.example.com",
        "wss://gateway.internal/platform",
    ) == "wss://gateway.internal/platform/api/agents/ws"
    for attempt in range(0, 12):
        delay = compute_backoff_seconds(attempt, base_seconds=1.0, max_seconds=60.0)
        assert 0.0 <= delay <= 60.0


def test_mtls_ssl_context_uses_gateway_ca_and_agent_identity(monkeypatch):
    import remote_agent.ws_client as ws_client

    captured = {}
    loaded_identity = {}

    class FakeSSLContext:
        minimum_version = None
        check_hostname = False
        verify_mode = None

        def load_cert_chain(self, *, certfile, keyfile):
            loaded_identity["certfile"] = certfile
            loaded_identity["keyfile"] = keyfile

    fake_context = FakeSSLContext()

    def fake_create_default_context(*, purpose, cafile):
        captured["purpose"] = purpose
        captured["cafile"] = cafile
        return fake_context

    monkeypatch.setattr(
        ws_client.ssl,
        "create_default_context",
        fake_create_default_context,
    )

    config = SimpleNamespace(
        server_ca_path="/identity/gateway-ca.crt",
        cert_path="/identity/tls.crt",
        key_path="/identity/tls.key",
    )

    result = build_mtls_ssl_context(config)

    assert result is fake_context
    assert captured["purpose"] == ws_client.ssl.Purpose.SERVER_AUTH
    assert captured["cafile"] == "/identity/gateway-ca.crt"
    assert loaded_identity == {
        "certfile": "/identity/tls.crt",
        "keyfile": "/identity/tls.key",
    }
    assert result.check_hostname is True
    assert result.verify_mode == ws_client.ssl.CERT_REQUIRED
    assert result.minimum_version == ws_client.ssl.TLSVersion.TLSv1_2


def test_connection_manager_lifecycle_and_isolation():
    pytest.importorskip("sqlalchemy")
    from app.services.agent_auth import AuthenticatedAgentIdentity
    from app.services.agent_connection_manager import (
        AgentConnectionManager,
        AgentDisconnectedError,
    )

    async def _run():
        mgr = AgentConnectionManager(heartbeat_timeout_seconds=1, operation_timeout_seconds=2)
        cid_a, aid_a = uuid.uuid4(), uuid.uuid4()
        cid_b, aid_b = uuid.uuid4(), uuid.uuid4()
        sent_a: list[dict] = []

        async def send_a(msg: dict):
            sent_a.append(msg)
            resp = OperationResponseMessage(
                request_id=msg["request_id"],
                success=True,
                data=[{"name": "pod-a"}],
            )
            await mgr.handle_operation_response(
                cluster_id=cid_a,
                agent_id=aid_a,
                response=resp,
            )

        async def noop_close(_code: int, _reason: str):
            return None

        id_a = AuthenticatedAgentIdentity(
            cluster_id=cid_a,
            agent_id=aid_a,
            credential_id=uuid.uuid4(),
            certificate_serial="abc",
            certificate_fingerprint="def",
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        )
        await mgr.register_connection(
            db=None,
            identity=id_a,
            agent_version="1.0.0",
            send_json=send_a,
            close_fn=noop_close,
        )
        assert mgr.is_connected(cid_a) is True
        assert mgr.is_connected(cid_b) is False

        result = await mgr.dispatch_operation(cluster_id=cid_a, operation="list_pods")
        assert result.success is True
        assert result.data == [{"name": "pod-a"}]

        # Cluster B is not connected -> error
        with pytest.raises(AgentDisconnectedError):
            await mgr.dispatch_operation(cluster_id=cid_b, operation="list_pods")

        # Spoofed response from wrong agent is rejected
        ok = await mgr.handle_operation_response(
            cluster_id=cid_a,
            agent_id=aid_b,
            response=OperationResponseMessage(
                request_id=str(uuid.uuid4()),
                success=True,
                data={},
            ),
        )
        assert ok is False

        await mgr.disconnect(db=None, cluster_id=cid_a, reason="revoked")
        assert mgr.is_connected(cid_a) is False

    asyncio.run(_run())


def test_mtls_auth_rejects_expired_revoked_and_untrusted():
    pytest.importorskip("cryptography")
    pytest.importorskip("sqlalchemy")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    from app.services.agent_auth import AgentAuthError, authenticate_agent_certificate

    def make_ca():
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=5))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        return key, cert, cert.public_bytes(serialization.Encoding.PEM)

    cid, aid = uuid.uuid4(), uuid.uuid4()
    ca_key, ca_cert, ca_pem = make_ca()
    _, _, other_ca_pem = make_ca()
    agent_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)

    agent_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{aid}"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cid}"),
        ]
    )
    agent_san = x509.SubjectAlternativeName(
        [
            x509.UniformResourceIdentifier(
                f"urn:kube-insightai:cluster:{cid}:agent:{aid}"
            )
        ]
    )

    def make_agent_cert(not_before, not_after, eku, subject=None):
        return (
            x509.CertificateBuilder()
            .subject_name(subject if subject is not None else agent_subject)
            .issuer_name(ca_cert.subject)
            .public_key(agent_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=True,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([eku]),
                critical=False,
            )
            .add_extension(agent_san, critical=False)
            .sign(ca_key, hashes.SHA256())
        )

    agent_cert = make_agent_cert(
        now - timedelta(minutes=1),
        now + timedelta(hours=24),
        ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    agent_pem = agent_cert.public_bytes(serialization.Encoding.PEM)

    cred = SimpleNamespace(
        id=uuid.uuid4(),
        cluster_id=cid,
        agent_id=aid,
        certificate_fingerprint="",
        certificate_serial="",
        expires_at=now + timedelta(hours=24),
        revoked_at=None,
    )

    def set_credential(cert):
        cred.certificate_serial = format(cert.serial_number, "x")
        cred.certificate_fingerprint = hashlib.sha256(
            cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()

    set_credential(agent_cert)

    cluster = SimpleNamespace(
        id=cid,
        connection_method="agent",
        status="connecting",
        revoked_at=None,
    )

    from app.database import ClusterAgentCredential, InternalRevokedCert

    db = MagicMock()

    def scalar_side_effect(statement):
        entity = statement.column_descriptions[0]["entity"]

        if entity is InternalRevokedCert:
            return None  # No certificate revocation record.

        if entity is ClusterAgentCredential:
            return cred  # Registered agent credential.

        raise AssertionError(f"Unexpected db.scalar query: {entity}")

    db.scalar.side_effect = scalar_side_effect
    db.get.return_value = cluster

    ident = authenticate_agent_certificate(
        db,
        client_cert_pem=agent_pem,
        ca_cert_pem=ca_pem,
    )
    assert ident.cluster_id == cid
    assert ident.agent_id == aid

    # Duplicate and missing subject identity attributes must be rejected.
    malformed_subjects = {
        "duplicate CN": x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{aid}"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{aid}"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cid}"),
        ]),
        "duplicate OU": x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{aid}"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cid}"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cid}"),
        ]),
        "missing CN": x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cid}"),
        ]),
        "missing OU": x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{aid}"),
        ]),
    }

    for case_name, malformed_subject in malformed_subjects.items():
        malformed_cert = make_agent_cert(
            now - timedelta(minutes=1),
            now + timedelta(hours=24),
            ExtendedKeyUsageOID.CLIENT_AUTH,
            subject=malformed_subject,
        )
        set_credential(malformed_cert)

        with pytest.raises(AgentAuthError, match="exactly one CN and one OU"):
            authenticate_agent_certificate(
                db,
                client_cert_pem=malformed_cert.public_bytes(serialization.Encoding.PEM),
                ca_cert_pem=ca_pem,
            )

    set_credential(agent_cert)

    no_client_auth = make_agent_cert(
        now - timedelta(minutes=1),
        now + timedelta(hours=24),
        ExtendedKeyUsageOID.SERVER_AUTH,
    )
    set_credential(no_client_auth)

    with pytest.raises(AgentAuthError, match="TLS client authentication"):
        authenticate_agent_certificate(
            db,
            client_cert_pem=no_client_auth.public_bytes(serialization.Encoding.PEM),
            ca_cert_pem=ca_pem,
        )

    expired_cert = make_agent_cert(
        now - timedelta(days=2),
        now - timedelta(days=1),
        ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    set_credential(expired_cert)

    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(
            db,
            client_cert_pem=expired_cert.public_bytes(serialization.Encoding.PEM),
            ca_cert_pem=ca_pem,
        )

    set_credential(agent_cert)

    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(
            db,
            client_cert_pem=agent_pem,
            ca_cert_pem=other_ca_pem,
        )

    # Missing SAN is rejected.
    missing_san_cert = (
        x509.CertificateBuilder()
        .subject_name(agent_subject)
        .issuer_name(ca_cert.subject)
        .public_key(agent_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=24))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    set_credential(missing_san_cert)

    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(
            db,
            client_cert_pem=missing_san_cert.public_bytes(serialization.Encoding.PEM),
            ca_cert_pem=ca_pem,
        )

    # Incorrect SAN identity is rejected.
    wrong_san = x509.SubjectAlternativeName(
        [
            x509.UniformResourceIdentifier(
                f"urn:kube-insightai:cluster:{uuid.uuid4()}:agent:{aid}"
            )
        ]
    )
    mismatched_san_cert = (
        x509.CertificateBuilder()
        .subject_name(agent_subject)
        .issuer_name(ca_cert.subject)
        .public_key(agent_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=24))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(wrong_san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    set_credential(mismatched_san_cert)

    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(
            db,
            client_cert_pem=mismatched_san_cert.public_bytes(serialization.Encoding.PEM),
            ca_cert_pem=ca_pem,
        )

    # A certificate without CA authorization is rejected.
    invalid_ca_key = ec.generate_private_key(ec.SECP256R1())
    invalid_ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Invalid CA")]
    )
    invalid_ca_cert = (
        x509.CertificateBuilder()
        .subject_name(invalid_ca_name)
        .issuer_name(invalid_ca_name)
        .public_key(invalid_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=5))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(invalid_ca_key, hashes.SHA256())
    )

    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(
            db,
            client_cert_pem=agent_pem,
            ca_cert_pem=invalid_ca_cert.public_bytes(serialization.Encoding.PEM),
        )

    # A CA certificate without certificate-signing permission is rejected.
    no_sign_ca_key = ec.generate_private_key(ec.SECP256R1())
    no_sign_ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "No Sign CA")]
    )
    no_sign_ca_cert = (
        x509.CertificateBuilder()
        .subject_name(no_sign_ca_name)
        .issuer_name(no_sign_ca_name)
        .public_key(no_sign_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=5))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(no_sign_ca_key, hashes.SHA256())
    )

    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(
            db,
            client_cert_pem=agent_pem,
            ca_cert_pem=no_sign_ca_cert.public_bytes(serialization.Encoding.PEM),
        )

    cred.revoked_at = now

    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(
            db,
            client_cert_pem=agent_pem,
            ca_cert_pem=ca_pem,
        )


def test_executor_rejects_remote_and_mismatched_cluster_proposals():
    pytest.importorskip("sqlalchemy")
    from app.executor.service import ExecutionValidationError, validate_local_cluster_binding

    local_id = uuid.uuid4()
    remote_id = uuid.uuid4()

    db = MagicMock()
    local_cluster = SimpleNamespace(id=local_id, connection_method="local", status="connected", revoked_at=None)
    remote_cluster = SimpleNamespace(id=remote_id, connection_method="agent", status="connected", revoked_at=None)
    db.get.side_effect = lambda _model, cid: local_cluster if cid == local_id else remote_cluster

    # Local proposal succeeds
    local_prop = SimpleNamespace(cluster_id=local_id)
    validate_local_cluster_binding(db, local_prop)

    # Remote proposal rejected
    remote_prop = SimpleNamespace(cluster_id=remote_id)
    with pytest.raises(ExecutionValidationError):
        validate_local_cluster_binding(db, remote_prop)

    # Cross-cluster mismatch rejected
    with pytest.raises(ExecutionValidationError):
        validate_local_cluster_binding(db, local_prop, expected_cluster_id=remote_id)


def test_gateway_authentication_requires_shared_secret(monkeypatch):
    from app.api.agent_ws_routes import _is_trusted_gateway_request

    websocket = SimpleNamespace(headers={})

    monkeypatch.delenv("GATEWAY_AUTH_TOKEN", raising=False)
    assert _is_trusted_gateway_request(websocket) is False

    monkeypatch.setenv("GATEWAY_AUTH_TOKEN", "expected-secret")
    assert _is_trusted_gateway_request(websocket) is False

    websocket.headers["x-kube-insightai-gateway-auth"] = "wrong-secret"
    assert _is_trusted_gateway_request(websocket) is False

    websocket.headers["x-kube-insightai-gateway-auth"] = "expected-secret"
    assert _is_trusted_gateway_request(websocket) is True


def test_gateway_extracts_forwarded_client_certificate():
    from app.api.agent_ws_routes import _extract_client_cert_pem

    cert = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
    websocket = SimpleNamespace(
        headers={"x-kube-insightai-client-cert": cert}
    )

    assert _extract_client_cert_pem(websocket) == cert


def test_gateway_rejects_missing_malformed_and_oversized_client_certificate():
    from app.api.agent_ws_routes import _extract_client_cert_pem

    # Missing certificate
    assert _extract_client_cert_pem(SimpleNamespace(headers={})) is None

    # Missing PEM marker
    malformed = SimpleNamespace(
        headers={"x-kube-insightai-client-cert": "not-a-certificate"}
    )
    assert _extract_client_cert_pem(malformed) is None

    # Oversized certificate header
    oversized = SimpleNamespace(
        headers={
            "x-kube-insightai-client-cert":
                "-----BEGIN CERTIFICATE-----" + ("A" * (16 * 1024))
        }
    )
    assert _extract_client_cert_pem(oversized) is None


def test_gateway_decodes_url_encoded_client_certificate():
    from app.api.agent_ws_routes import _extract_client_cert_pem
    from urllib.parse import quote

    cert = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
    websocket = SimpleNamespace(
        headers={"x-kube-insightai-client-cert": quote(cert, safe="")}
    )

    assert _extract_client_cert_pem(websocket) == cert


def test_agent_websocket_endpoint_rejects_untrusted_gateway(monkeypatch):
    import asyncio

    from app.api import agent_ws_routes

    class FakeWebSocket:
        headers = {}

        def __init__(self):
            self.accepted = False
            self.closed = []

        async def accept(self):
            self.accepted = True

        async def close(self, code, reason):
            self.closed.append((code, reason))

    async def run():
        monkeypatch.delenv("GATEWAY_AUTH_TOKEN", raising=False)
        websocket = FakeWebSocket()

        await agent_ws_routes.agent_websocket_endpoint(websocket)

        assert websocket.accepted is False
        assert websocket.closed
        assert websocket.closed[0][0] == 1008

    asyncio.run(run())


def test_agent_websocket_endpoint_rejects_missing_or_invalid_certificate(monkeypatch):
    import asyncio

    from app.api import agent_ws_routes

    class FakeWebSocket:
        def __init__(self, headers):
            self.headers = headers
            self.accepted = False
            self.closed = []

        async def accept(self):
            self.accepted = True

        async def close(self, code, reason):
            self.closed.append((code, reason))

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    async def run():
        monkeypatch.setenv("GATEWAY_AUTH_TOKEN", "test-gateway-secret")
        monkeypatch.setattr(
            agent_ws_routes,
            "SessionLocal",
            lambda: FakeSession(),
        )

        missing = FakeWebSocket(
            {"x-kube-insightai-gateway-auth": "test-gateway-secret"}
        )
        await agent_ws_routes.agent_websocket_endpoint(missing)

        assert missing.accepted is False
        assert missing.closed[0][0] == 1008

        invalid = FakeWebSocket(
            {
                "x-kube-insightai-gateway-auth": "test-gateway-secret",
                "x-kube-insightai-client-cert":
                    "-----BEGIN CERTIFICATE-----INVALID-----END CERTIFICATE-----",
            }
        )

        def reject_certificate(_db, *, client_cert_pem):
            from app.services.agent_auth import AgentAuthError
            raise AgentAuthError("Invalid test certificate")

        monkeypatch.setattr(
            agent_ws_routes,
            "authenticate_agent_certificate",
            reject_certificate,
        )

        await agent_ws_routes.agent_websocket_endpoint(invalid)

        assert invalid.accepted is False
        assert invalid.closed[0][0] == 1008

    asyncio.run(run())


def test_agent_websocket_endpoint_rejects_registration_identity_mismatch(monkeypatch):
    import asyncio
    import json

    from app.api import agent_ws_routes
    from app.services.agent_auth import AuthenticatedAgentIdentity

    cluster_id = uuid.uuid4()
    agent_id = uuid.uuid4()

    identity = AuthenticatedAgentIdentity(
        cluster_id=cluster_id,
        agent_id=agent_id,
        credential_id=uuid.uuid4(),
        certificate_serial="test-serial",
        certificate_fingerprint="test-fingerprint",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeWebSocket:
        headers = {
            "x-kube-insightai-gateway-auth": "test-gateway-secret",
            "x-kube-insightai-client-cert":
                "-----BEGIN CERTIFICATE-----TEST-----END CERTIFICATE-----",
        }

        accepted = False

        def __init__(self):
            self.closed = []

        async def accept(self):
            self.accepted = True

        async def receive_text(self):
            return json.dumps(
                {
                    "protocol_version": "1",
                    "message_type": "agent_register",
                    "cluster_id": str(uuid.uuid4()),
                    "agent_id": str(agent_id),
                    "agent_version": "1.0.0",
                }
            )

        async def close(self, code, reason):
            self.closed.append((code, reason))

    async def run():
        monkeypatch.setenv("GATEWAY_AUTH_TOKEN", "test-gateway-secret")
        monkeypatch.setattr(agent_ws_routes, "SessionLocal", lambda: FakeSession())
        monkeypatch.setattr(agent_ws_routes, "central_agent_session", lambda: FakeSession())
        monkeypatch.setattr(
            agent_ws_routes,
            "authenticate_agent_certificate",
            lambda _db, *, client_cert_pem: identity,
        )

        websocket = FakeWebSocket()
        await agent_ws_routes.agent_websocket_endpoint(websocket)

        assert websocket.accepted is True
        assert websocket.closed
        assert websocket.closed[0][0] == 1008

    asyncio.run(run())


def test_agent_websocket_endpoint_registers_authenticated_agent(monkeypatch):
    import asyncio
    import json

    from app.api import agent_ws_routes
    from app.services.agent_auth import AuthenticatedAgentIdentity

    cluster_id = uuid.uuid4()
    agent_id = uuid.uuid4()

    identity = AuthenticatedAgentIdentity(
        cluster_id=cluster_id,
        agent_id=agent_id,
        credential_id=uuid.uuid4(),
        certificate_serial="test-serial",
        certificate_fingerprint="test-fingerprint",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeWebSocket:
        headers = {
            "x-kube-insightai-gateway-auth": "test-gateway-secret",
            "x-kube-insightai-client-cert":
                "-----BEGIN CERTIFICATE-----TEST-----END CERTIFICATE-----",
        }

        def __init__(self):
            self.accepted = False
            self.closed = []
            self.receive_count = 0

        async def accept(self):
            self.accepted = True

        async def receive_text(self):
            self.receive_count += 1
            if self.receive_count == 1:
                return json.dumps(
                    {
                        "protocol_version": "1",
                        "message_type": "agent_register",
                        "cluster_id": str(cluster_id),
                        "agent_id": str(agent_id),
                        "agent_version": "1.0.0",
                    }
                )
            raise agent_ws_routes.WebSocketDisconnect()

        async def send_json(self, _payload):
            pass

        async def close(self, code, reason):
            self.closed.append((code, reason))

    async def run():
        monkeypatch.setenv("GATEWAY_AUTH_TOKEN", "test-gateway-secret")
        monkeypatch.setattr(agent_ws_routes, "SessionLocal", lambda: FakeSession())
        monkeypatch.setattr(agent_ws_routes, "central_agent_session", lambda: FakeSession())
        monkeypatch.setattr(
            agent_ws_routes,
            "authenticate_agent_certificate",
            lambda _db, *, client_cert_pem: identity,
        )

        registered = {}

        async def fake_register_connection(**kwargs):
            registered.update(kwargs)

        disconnected = {}

        async def fake_disconnect(**kwargs):
            disconnected.update(kwargs)

        monkeypatch.setattr(
            agent_ws_routes.agent_connection_manager,
            "register_connection",
            fake_register_connection,
        )
        monkeypatch.setattr(
            agent_ws_routes.agent_connection_manager,
            "disconnect",
            fake_disconnect,
        )

        websocket = FakeWebSocket()
        await agent_ws_routes.agent_websocket_endpoint(websocket)

        assert websocket.accepted is True
        assert registered["identity"] is identity
        assert registered["agent_version"] == "1.0.0"
        assert callable(registered["send_json"])
        assert callable(registered["close_fn"])
        assert disconnected["cluster_id"] == cluster_id
        assert disconnected["expected_agent_id"] == agent_id

    asyncio.run(run())


def test_gateway_extracts_forwarded_client_certificate():
    from app.api.agent_ws_routes import _extract_client_cert_pem

    cert = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
    websocket = SimpleNamespace(
        headers={"x-kube-insightai-client-cert": cert}
    )

    assert _extract_client_cert_pem(websocket) == cert


def test_gateway_rejects_missing_malformed_and_oversized_client_certificate():
    from app.api.agent_ws_routes import _extract_client_cert_pem

    # Missing certificate
    assert _extract_client_cert_pem(SimpleNamespace(headers={})) is None

    # Missing PEM marker
    malformed = SimpleNamespace(
        headers={"x-kube-insightai-client-cert": "not-a-certificate"}
    )
    assert _extract_client_cert_pem(malformed) is None

    # Oversized certificate header
    oversized = SimpleNamespace(
        headers={
            "x-kube-insightai-client-cert":
                "-----BEGIN CERTIFICATE-----" + ("A" * (16 * 1024))
        }
    )
    assert _extract_client_cert_pem(oversized) is None


def test_gateway_decodes_url_encoded_client_certificate():
    from app.api.agent_ws_routes import _extract_client_cert_pem
    from urllib.parse import quote

    cert = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
    websocket = SimpleNamespace(
        headers={"x-kube-insightai-client-cert": quote(cert, safe="")}
    )

    assert _extract_client_cert_pem(websocket) == cert
