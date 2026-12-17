"""Unit and static security tests for the Kube-InsightAI V2.0 remote agent (Batch 3)."""

from __future__ import annotations

import os
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from remote_agent.config import AgentConfigError, load_config
from remote_agent.dispatcher import OperationDispatcher
from remote_agent.health import AgentHealthMonitor
from remote_agent.k8s_client import KubernetesClientManager
from remote_agent.schemas import OperationRequest

REPO_ROOT = Path(__file__).resolve().parent.parent
CLUSTER_ID = str(uuid.uuid4())
AGENT_ID = str(uuid.uuid4())


def _base_env(**overrides: str) -> dict[str, str]:
    env = {
        "KUBE_INSIGHTAI_API_URL": "https://platform.example.com",
        "KUBE_INSIGHTAI_CLUSTER_ID": CLUSTER_ID,
        "KUBE_INSIGHTAI_AGENT_ID": AGENT_ID,
        "KUBE_INSIGHTAI_AGENT_ENV": "production",
    }
    env.update(overrides)
    return env


# ---------------------------------------------------------------------------
# Configuration tests
# ---------------------------------------------------------------------------

def test_valid_config_accepted():
    cfg = load_config(_base_env())
    assert cfg.api_url == "https://platform.example.com"
    assert cfg.cluster_id == CLUSTER_ID
    assert cfg.agent_id == AGENT_ID
    assert cfg.heartbeat_interval_seconds == 30


def test_missing_required_config_rejected():
    with pytest.raises(AgentConfigError):
        load_config({"KUBE_INSIGHTAI_API_URL": "https://platform.example.com"})


def test_invalid_url_rejected():
    with pytest.raises(AgentConfigError):
        load_config(_base_env(KUBE_INSIGHTAI_API_URL="not-a-url"))


def test_production_http_url_rejected():
    with pytest.raises(AgentConfigError):
        load_config(
            _base_env(
                KUBE_INSIGHTAI_API_URL="http://platform.example.com",
                KUBE_INSIGHTAI_AGENT_ENV="production",
            )
        )


def test_invalid_heartbeat_interval_rejected():
    with pytest.raises(AgentConfigError):
        load_config(_base_env(KUBE_INSIGHTAI_AGENT_HEARTBEAT_INTERVAL="1"))


# ---------------------------------------------------------------------------
# Identity & certificate tests (requires cryptography)
# ---------------------------------------------------------------------------

def _generate_ephemeral_ca():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return ca_key, ca_cert, ca_pem


def _sign_csr(ca_key, ca_cert, csr_pem: str, *, ttl_hours: int = 24) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=ttl_hours))
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def test_identity_csr_excludes_private_key_and_validates(tmp_path: Path):
    pytest.importorskip("cryptography")
    from remote_agent.identity import (
        IdentityError,
        build_enrollment_payload,
        generate_key_and_csr,
        save_identity_atomically,
        validate_certificate_bundle,
    )

    id_req = generate_key_and_csr(cluster_id=CLUSTER_ID, agent_id=AGENT_ID)
    payload = build_enrollment_payload(
        cluster_id=CLUSTER_ID,
        agent_id=AGENT_ID,
        enrollment_token="A" * 32,
        identity_request=id_req,
        agent_version="1.0.0",
    )
    dumped = payload.model_dump_json()
    assert "PRIVATE KEY" not in dumped

    ca_key, ca_cert, ca_pem = _generate_ephemeral_ca()
    cert_pem = _sign_csr(ca_key, ca_cert, id_req.csr_pem, ttl_hours=24)

    status = validate_certificate_bundle(
        certificate_pem=cert_pem,
        ca_certificate_pem=ca_pem,
        expected_agent_id=AGENT_ID,
        expected_cluster_id=CLUSTER_ID,
    )
    assert status.valid is True

    # Atomic save succeeds for valid cert
    cert_path = tmp_path / "tls.crt"
    key_path = tmp_path / "tls.key"
    ca_path = tmp_path / "ca.crt"
    save_identity_atomically(
        cert_path=cert_path,
        key_path=key_path,
        ca_path=ca_path,
        certificate_pem=cert_pem,
        private_key_pem=id_req.private_key_pem,
        ca_certificate_pem=ca_pem,
        expected_agent_id=AGENT_ID,
        expected_cluster_id=CLUSTER_ID,
    )
    original_cert = cert_path.read_text()

    # Invalid replacement must NOT overwrite existing valid cert
    with pytest.raises(IdentityError):
        save_identity_atomically(
            cert_path=cert_path,
            key_path=key_path,
            ca_path=ca_path,
            certificate_pem="not-a-cert",
            private_key_pem=None,
            ca_certificate_pem=ca_pem,
        )
    assert cert_path.read_text() == original_cert


def test_expired_and_wrong_ca_rejected():
    pytest.importorskip("cryptography")
    from remote_agent.identity import generate_key_and_csr, validate_certificate_bundle

    id_req = generate_key_and_csr(cluster_id=CLUSTER_ID, agent_id=AGENT_ID)
    ca_key, ca_cert, ca_pem = _generate_ephemeral_ca()
    _, _, other_ca_pem = _generate_ephemeral_ca()
    expired_pem = _sign_csr(ca_key, ca_cert, id_req.csr_pem, ttl_hours=-1)

    res_expired = validate_certificate_bundle(
        certificate_pem=expired_pem,
        ca_certificate_pem=ca_pem,
    )
    assert res_expired.valid is False
    assert res_expired.reason == "certificate_expired"

    valid_pem = _sign_csr(ca_key, ca_cert, id_req.csr_pem, ttl_hours=24)
    res_wrong_ca = validate_certificate_bundle(
        certificate_pem=valid_pem,
        ca_certificate_pem=other_ca_pem,
    )
    assert res_wrong_ca.valid is False
    assert res_wrong_ca.reason == "ca_signature_verification_failed"


# ---------------------------------------------------------------------------
# Dispatcher tests
# ---------------------------------------------------------------------------

def _make_mock_dispatcher(**kwargs) -> OperationDispatcher:
    core_v1 = MagicMock()
    apps_v1 = MagicMock()
    networking_v1 = MagicMock()
    custom_objects = MagicMock()
    ns = SimpleNamespace(
        metadata=SimpleNamespace(name="default"),
        status=SimpleNamespace(phase="Active"),
    )
    core_v1.list_namespace.return_value = SimpleNamespace(items=[ns])
    core_v1.read_namespaced_pod_log.return_value = "line1\nline2\nline3"
    mgr = KubernetesClientManager(
        request_timeout_seconds=5,
        core_v1=core_v1,
        apps_v1=apps_v1,
        networking_v1=networking_v1,
        custom_objects=custom_objects,
    )
    return OperationDispatcher(mgr, **kwargs)


def test_dispatcher_allowed_and_rejected_operations():
    dispatcher = _make_mock_dispatcher()

    ok = dispatcher.dispatch(OperationRequest(operation="list_namespaces"))
    assert ok.success is True
    assert ok.data == [{"name": "default", "status": "Active"}]

    for forbidden in (
        "get_secret",
        "list_secrets",
        "delete_pod",
        "exec_command",
        "/api/v1/secrets",
        "unknown_op",
    ):
        resp = dispatcher.dispatch(OperationRequest(operation=forbidden))
        assert resp.success is False
        assert resp.error_code == "operation_not_allowed"


def test_dispatcher_validates_parameters_and_log_limits():
    dispatcher = _make_mock_dispatcher(max_log_lines=2)

    bad_ns = dispatcher.dispatch(
        OperationRequest(operation="list_pods", params={"namespace": "INVALID_NS!"})
    )
    assert bad_ns.success is False
    assert bad_ns.error_code == "invalid_parameters"

    bad_pod = dispatcher.dispatch(
        OperationRequest(operation="get_pod_logs", params={"pod_name": "../secret"})
    )
    assert bad_pod.success is False
    assert bad_pod.error_code == "invalid_parameters"

    dispatcher.dispatch(
        OperationRequest(
            operation="get_pod_logs",
            params={"pod_name": "app-pod", "namespace": "default", "tail_lines": 99999},
        )
    )
    called_kwargs = dispatcher._k8s.core_v1.read_namespaced_pod_log.call_args.kwargs
    assert called_kwargs["tail_lines"] == 2


def test_dispatcher_handles_timeout():
    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.core_v1.list_namespace.side_effect = TimeoutError("boom")
    resp = dispatcher.dispatch(OperationRequest(operation="list_namespaces"))
    assert resp.success is False
    assert resp.error_code == "timeout"


# ---------------------------------------------------------------------------
# RBAC static security verification
# ---------------------------------------------------------------------------

def test_rbac_manifest_has_no_wildcards_or_write_verbs():
    rbac_text = (REPO_ROOT / "kubernetes-manifests" / "remote-agent" / "rbac.yaml").read_text()
    forbidden_verbs = [
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
        "impersonate",
        "bind",
        "escalate",
    ]
    for verb in forbidden_verbs:
        assert f"- {verb}" not in rbac_text
    assert "- '*'" not in rbac_text
    assert '- "*"' not in rbac_text
    assert "cluster-admin" not in rbac_text


# ---------------------------------------------------------------------------
# Deployment & runtime hardening tests
# ---------------------------------------------------------------------------

def test_deployment_manifest_is_hardened_and_token_free():
    dep_text = (REPO_ROOT / "kubernetes-manifests" / "remote-agent" / "deployment.yaml").read_text()
    assert "runAsNonRoot: true" in dep_text
    assert "readOnlyRootFilesystem: true" in dep_text
    assert "allowPrivilegeEscalation: false" in dep_text
    assert "privileged: false" in dep_text
    assert "- ALL" in dep_text
    assert "NodePort" not in dep_text
    assert "LoadBalancer" not in dep_text
    assert "ENROLLMENT_TOKEN" not in dep_text


def test_health_monitor_handles_unreachable_k8s_and_missing_certs(tmp_path: Path):
    cfg = load_config(
        _base_env(
            KUBE_INSIGHTAI_AGENT_CERT_PATH=str(tmp_path / "missing.crt"),
            KUBE_INSIGHTAI_AGENT_CA_PATH=str(tmp_path / "missing-ca.crt"),
        )
    )
    core_v1 = MagicMock()
    core_v1.list_namespace.side_effect = RuntimeError("api down")
    mgr = KubernetesClientManager(core_v1=core_v1)
    monitor = AgentHealthMonitor(cfg, mgr)

    health = monitor.evaluate()
    assert health.status == "unhealthy"
    assert health.certificate_valid is False
    assert health.kubernetes_api_reachable is False

    hb = monitor.build_heartbeat(health)
    assert hb.cluster_id == CLUSTER_ID
    assert hb.agent_id == AGENT_ID
    assert hb.health_status == "unhealthy"


# ---------------------------------------------------------------------------
# Installer & uninstaller shell syntax + safety checks
# ---------------------------------------------------------------------------

def test_installer_and_uninstaller_safety():
    install_script = REPO_ROOT / "scripts" / "install-agent.sh"
    uninstall_script = REPO_ROOT / "scripts" / "uninstall-agent.sh"

    assert subprocess.run(["bash", "-n", str(install_script)], check=False).returncode == 0
    assert subprocess.run(["bash", "-n", str(uninstall_script)], check=False).returncode == 0

    install_text = install_script.read_text()
    assert "--insecure-skip-tls-verify" not in install_text
    assert "cluster-admin" not in install_text
    assert "read -r -s" in install_text
    assert "trap cleanup EXIT" in install_text

    uninstall_text = uninstall_script.read_text()
    assert "does NOT revoke" in uninstall_text
    assert "POST /api/clusters/{cluster_id}/revoke" in uninstall_text
