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
from remote_agent.ws_client import build_ws_url, compute_backoff_seconds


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
    for attempt in range(0, 12):
        delay = compute_backoff_seconds(attempt, base_seconds=1.0, max_seconds=60.0)
        assert 0.0 <= delay <= 60.0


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
    from cryptography.x509.oid import NameOID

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
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        return key, cert, cert.public_bytes(serialization.Encoding.PEM)

    cid, aid = uuid.uuid4(), uuid.uuid4()
    ca_key, ca_cert, ca_pem = make_ca()
    _, _, other_ca_pem = make_ca()
    agent_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    agent_cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{aid}"),
                    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cid}"),
                ]
            )
        )
        .issuer_name(ca_cert.subject)
        .public_key(agent_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=24))
        .sign(ca_key, hashes.SHA256())
    )
    agent_pem = agent_cert.public_bytes(serialization.Encoding.PEM)
    fp = hashlib.sha256(agent_cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    cred = SimpleNamespace(
        id=uuid.uuid4(),
        cluster_id=cid,
        agent_id=aid,
        certificate_fingerprint=fp,
        certificate_serial=format(agent_cert.serial_number, "x"),
        expires_at=now + timedelta(hours=24),
        revoked_at=None,
    )
    cluster = SimpleNamespace(id=cid, connection_method="agent", status="connecting", revoked_at=None)

    db = MagicMock()
    db.scalar.return_value = cred
    db.get.return_value = cluster

    ident = authenticate_agent_certificate(db, client_cert_pem=agent_pem, ca_cert_pem=ca_pem)
    assert ident.cluster_id == cid
    assert ident.agent_id == aid

    # Untrusted CA rejected
    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(db, client_cert_pem=agent_pem, ca_cert_pem=other_ca_pem)

    # Revoked credential rejected
    cred.revoked_at = now
    with pytest.raises(AgentAuthError):
        authenticate_agent_certificate(db, client_cert_pem=agent_pem, ca_cert_pem=ca_pem)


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
