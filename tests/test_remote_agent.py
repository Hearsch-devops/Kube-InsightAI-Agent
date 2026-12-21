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
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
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

    ca_pem = ca_cert.public_bytes(
        serialization.Encoding.PEM
    ).decode("utf-8")

    return ca_key, ca_cert, ca_pem


def _sign_csr(ca_key, ca_cert, csr_pem: str, *, ttl_hours: int = 24) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID

    csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    now = datetime.now(timezone.utc)

    not_valid_before = (
        now - timedelta(hours=2)
        if ttl_hours < 0
        else now - timedelta(minutes=5)
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_valid_before)
        .not_valid_after(now + timedelta(hours=ttl_hours))
    )

    for extension in csr.extensions:
        builder = builder.add_extension(
            extension.value,
            critical=extension.critical,
        )

    builder = (
        builder
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
    )

    cert = builder.sign(ca_key, hashes.SHA256())

    return cert.public_bytes(
        serialization.Encoding.PEM
    ).decode("utf-8")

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
    batch_v1 = MagicMock()
    autoscaling_v2 = MagicMock()
    discovery_v1 = MagicMock()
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
        batch_v1=batch_v1,
        autoscaling_v2=autoscaling_v2,
        discovery_v1=discovery_v1,
        custom_objects=custom_objects,
    )
    return OperationDispatcher(mgr, **kwargs)


def test_dispatcher_paginates_with_stable_page_size():
    dispatcher = _make_mock_dispatcher()
    list_method = MagicMock(side_effect=[
        SimpleNamespace(
            items=["item-1", "item-2"],
            metadata=SimpleNamespace(_continue="page-2"),
        ),
        SimpleNamespace(
            items=["item-3", "item-4"],
            metadata=SimpleNamespace(_continue=None),
        ),
    ])

    results = dispatcher._paginate(list_method, 4)

    assert results == ["item-1", "item-2", "item-3", "item-4"]
    assert list_method.call_count == 2

    first_call = list_method.call_args_list[0].kwargs
    second_call = list_method.call_args_list[1].kwargs

    assert first_call["limit"] == 4
    assert second_call["limit"] == 4
    assert "_continue" not in first_call
    assert second_call["_continue"] == "page-2"
    assert first_call["_request_timeout"] == 5
    assert second_call["_request_timeout"] == 5


def test_dispatcher_pagination_respects_result_limit():
    dispatcher = _make_mock_dispatcher()
    list_method = MagicMock(side_effect=[
        SimpleNamespace(
            items=["item-1", "item-2"],
            metadata=SimpleNamespace(_continue="page-2"),
        ),
        SimpleNamespace(
            items=["item-3", "item-4"],
            metadata=SimpleNamespace(_continue="page-3"),
        ),
    ])

    results = dispatcher._paginate(list_method, 3)

    assert results == ["item-1", "item-2", "item-3"]
    assert len(results) == 3
    assert list_method.call_count == 2


def test_dispatcher_pagination_rejects_repeated_token():
    dispatcher = _make_mock_dispatcher()
    list_method = MagicMock(side_effect=[
        SimpleNamespace(
            items=["item-1"],
            metadata=SimpleNamespace(_continue="repeated-token"),
        ),
        SimpleNamespace(
            items=["item-2"],
            metadata=SimpleNamespace(_continue="repeated-token"),
        ),
    ])

    with pytest.raises(RuntimeError, match="repeated continuation token"):
        dispatcher._paginate(list_method, 10)

    assert list_method.call_count == 2



def test_bounded_pagination_dispatch_bypasses_legacy_response_truncation():
    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.apps_v1.list_stateful_set_for_all_namespaces.return_value = (
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue=None))
    )
    dispatcher._enforce_response_size = MagicMock(
        side_effect=AssertionError("legacy truncation must not run")
    )

    response = dispatcher.dispatch(
        OperationRequest(operation="list_statefulsets")
    )

    assert response.success is True
    assert response.data["items"] == []
    dispatcher._enforce_response_size.assert_not_called()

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


def test_dispatcher_rejects_reversed_event_time_range():
    dispatcher = _make_mock_dispatcher()

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_events_by_time",
            params={
                "start_time": "2026-12-18T12:00:00Z",
                "end_time": "2026-12-18T10:00:00Z",
            },
        )
    )

    assert response.success is False
    assert response.error_code == "invalid_parameters"



def test_list_events_by_time_finds_matching_event_on_later_page():
    dispatcher = _make_mock_dispatcher()

    unrelated_event = SimpleNamespace(
        metadata=SimpleNamespace(name="old-event", namespace="default"),
        involved_object=SimpleNamespace(kind="Pod", name="old-pod"),
        type="Normal",
        reason="Scheduled",
        message="Old event",
        count=1,
        first_timestamp=datetime(2026, 12, 18, 8, 0, tzinfo=timezone.utc),
        last_timestamp=datetime(2026, 12, 18, 8, 0, tzinfo=timezone.utc),
        event_time=None,
        series=None,
    )
    matching_event = SimpleNamespace(
        metadata=SimpleNamespace(name="matching-event", namespace="default"),
        involved_object=SimpleNamespace(kind="Pod", name="target-pod"),
        type="Warning",
        reason="BackOff",
        message="Container restarting",
        count=2,
        first_timestamp=datetime(2026, 12, 18, 11, 0, tzinfo=timezone.utc),
        last_timestamp=datetime(2026, 12, 18, 11, 30, tzinfo=timezone.utc),
        event_time=None,
        series=None,
    )

    dispatcher._k8s.core_v1.list_namespaced_event.side_effect = [
        SimpleNamespace(
            items=[unrelated_event],
            metadata=SimpleNamespace(_continue="next-page"),
        ),
        SimpleNamespace(
            items=[matching_event],
            metadata=SimpleNamespace(_continue=None),
        ),
    ]

    results = dispatcher._list_events_by_time(
        {
            "namespace": "default",
            "start_time": "2026-12-18T10:00:00Z",
            "end_time": "2026-12-18T12:00:00Z",
            "limit": 1,
        }
    )

    assert len(results) == 1
    assert results[0]["name"] == "matching-event"
    assert results[0]["object"] == "target-pod"
    assert results[0]["reason"] == "BackOff"

    calls = dispatcher._k8s.core_v1.list_namespaced_event.call_args_list
    assert len(calls) == 2
    assert calls[1].kwargs["_continue"] == "next-page"


def test_get_pod_events_finds_matching_event_on_later_page():
    dispatcher = _make_mock_dispatcher()

    unrelated_event = SimpleNamespace(
        metadata=SimpleNamespace(name="other-event", namespace="default"),
        involved_object=SimpleNamespace(kind="Pod", name="other-pod"),
        type="Normal",
        reason="Scheduled",
        message="Other pod scheduled",
        count=1,
        first_timestamp=None,
        last_timestamp=None,
    )
    matching_event = SimpleNamespace(
        metadata=SimpleNamespace(name="target-event", namespace="default"),
        involved_object=SimpleNamespace(kind="Pod", name="target-pod"),
        type="Warning",
        reason="BackOff",
        message="Container restarting",
        count=2,
        first_timestamp=None,
        last_timestamp=None,
    )

    dispatcher._k8s.core_v1.list_namespaced_event.side_effect = [
        SimpleNamespace(
            items=[unrelated_event],
            metadata=SimpleNamespace(_continue="next-page"),
        ),
        SimpleNamespace(
            items=[matching_event],
            metadata=SimpleNamespace(_continue=None),
        ),
    ]

    results = dispatcher._get_pod_events(
        {"pod_name": "target-pod", "namespace": "default", "limit": 1}
    )

    assert len(results) == 1
    assert results[0]["name"] == "target-event"
    assert results[0]["object"] == "target-pod"
    assert results[0]["reason"] == "BackOff"

    calls = dispatcher._k8s.core_v1.list_namespaced_event.call_args_list
    assert len(calls) == 2
    assert calls[1].kwargs["_continue"] == "next-page"


def test_memory_quantity_supports_scientific_notation():
    from remote_agent.dispatcher import _memory_to_bytes

    assert _memory_to_bytes("1e6") == 1_000_000
    assert _memory_to_bytes("1.5e3") == 1_500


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

    # Batch 4: preserve Agent CA and Gateway CA as separate trust materials.
    assert '--from-file=ca.crt="${TEMP_DIR}/ca.crt"' in install_text
    assert '--from-file=gateway-ca.crt="${TEMP_DIR}/gateway-ca.crt"' in install_text
    assert 'GATEWAY_CA_BUNDLE="${KUBE_INSIGHTAI_GATEWAY_CA_BUNDLE:-}"' in install_text
    assert 'cp -- "${GATEWAY_CA_BUNDLE}" "${TEMP_DIR}/gateway-ca.crt"' in install_text
    assert 'KUBE_INSIGHTAI_GATEWAY_CA_BUNDLE is required when WebSocket URL is configured.' in install_text
    assert 'KUBE_INSIGHTAI_AGENT_SERVER_CA_PATH' in (
        REPO_ROOT / "kubernetes-manifests" / "remote-agent" / "configmap.yaml"
    ).read_text()

    # WebSocket URL is optional and must be explicitly supplied.
    assert 'WS_URL="${KUBE_INSIGHTAI_WS_URL:-}"' in install_text
    assert '"KUBE_INSIGHTAI_WS_URL": os.environ["WS_URL"]' in install_text

    uninstall_text = uninstall_script.read_text()
    assert "does NOT revoke" in uninstall_text
    assert "POST /api/clusters/{cluster_id}/revoke" in uninstall_text


def test_kubernetes_client_manager_exposes_batch_autoscaling_and_discovery(monkeypatch):
    from kubernetes import client

    core_v1 = MagicMock()
    core_v1.api_client = MagicMock()

    created = {}

    def make_api(name):
        def factory(*, api_client):
            created[name] = api_client
            return MagicMock(name=name)
        return factory

    monkeypatch.setattr(client, "BatchV1Api", make_api("batch_v1"))
    monkeypatch.setattr(client, "AutoscalingV2Api", make_api("autoscaling_v2"))
    monkeypatch.setattr(client, "DiscoveryV1Api", make_api("discovery_v1"))

    manager = KubernetesClientManager(core_v1=core_v1)

    assert manager.batch_v1 is not None
    assert manager.autoscaling_v2 is not None
    assert manager.discovery_v1 is not None

    assert created == {
        "batch_v1": core_v1.api_client,
        "autoscaling_v2": core_v1.api_client,
        "discovery_v1": core_v1.api_client,
    }


def test_remote_list_statefulsets_returns_bounded_page_envelope():
    dispatcher = _make_mock_dispatcher()
    statefulset = SimpleNamespace(
        metadata=SimpleNamespace(
            name="web",
            namespace="default",
            uid="uid-web",
        )
    )
    dispatcher._k8s.apps_v1.list_stateful_set_for_all_namespaces.return_value = (
        SimpleNamespace(
            items=[statefulset],
            metadata=SimpleNamespace(_continue="next-page"),
        )
    )

    dispatcher._k8s.apps_v1.list_stateful_set_for_all_namespaces.side_effect = [
        dispatcher._k8s.apps_v1.list_stateful_set_for_all_namespaces.return_value,
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue="")),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_statefulsets",
            request_id="phase6a-statefulsets",
            params={"page_limit": 25},
        )
    )

    assert response.success is True
    assert response.operation == "list_statefulsets"
    assert response.data["count"] == 1
    assert response.data["source"] == "remote"
    assert response.data["page_limit_used"] == 25
    assert response.data["continuable"] is False
    assert response.data["continue_token"] is None
    assert response.data["items"][0]["metadata"]["name"] == "web"

    call = (
        dispatcher._k8s.apps_v1
        .list_stateful_set_for_all_namespaces.call_args_list[0]
    )
    assert call.kwargs["limit"] == 25
    assert call.kwargs["_request_timeout"] == 5
    assert "_continue" not in call.kwargs



def test_remote_list_statefulsets_follows_multiple_pages_with_request_timeout():
    dispatcher = _make_mock_dispatcher()

    first_item = SimpleNamespace(
        metadata=SimpleNamespace(
            name="web-a", namespace="default", uid="uid-web-a"
        )
    )
    second_item = SimpleNamespace(
        metadata=SimpleNamespace(
            name="web-b", namespace="default", uid="uid-web-b"
        )
    )

    list_method = (
        dispatcher._k8s.apps_v1.list_stateful_set_for_all_namespaces
    )
    list_method.side_effect = [
        SimpleNamespace(
            items=[first_item],
            metadata=SimpleNamespace(_continue="cursor-page-2"),
        ),
        SimpleNamespace(
            items=[second_item],
            metadata=SimpleNamespace(_continue=""),
        ),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_statefulsets",
            request_id="phase6a-statefulsets-multipage",
            params={"page_limit": 1},
        )
    )

    assert response.success is True
    assert response.data["count"] == 2
    assert response.data["truncated"] is False
    assert response.data["continuable"] is False
    assert response.data["continue_token"] is None
    assert [
        item["metadata"]["name"] for item in response.data["items"]
    ] == ["web-a", "web-b"]

    assert list_method.call_count == 2
    first_call, second_call = list_method.call_args_list
    assert first_call.kwargs["limit"] == 1
    assert first_call.kwargs["_request_timeout"] == 5
    assert "_continue" not in first_call.kwargs
    assert second_call.kwargs["limit"] == 1
    assert second_call.kwargs["_continue"] == "cursor-page-2"
    assert second_call.kwargs["_request_timeout"] == 5

def test_remote_list_statefulsets_supports_namespace_scope():
    dispatcher = _make_mock_dispatcher()
    statefulset = SimpleNamespace(
        metadata=SimpleNamespace(
            name="web",
            namespace="production",
            uid="uid-web",
        )
    )
    dispatcher._k8s.apps_v1.list_namespaced_stateful_set.return_value = (
        SimpleNamespace(
            items=[statefulset],
            metadata=SimpleNamespace(_continue=""),
        )
    )

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_statefulsets",
            request_id="phase6a-statefulsets-ns",
            params={
                "namespace": "production",
                "page_limit": 10,
                "continue_token": "input-cursor",
            },
        )
    )

    assert response.success is True
    assert response.data["count"] == 1
    assert response.data["items"][0]["metadata"]["namespace"] == "production"
    assert response.data["continue_token"] is None
    assert response.data["source"] == "remote"

    call = dispatcher._k8s.apps_v1.list_namespaced_stateful_set.call_args
    assert call.kwargs == {
        "namespace": "production",
        "limit": 10,
        "_continue": "input-cursor",
        "_request_timeout": 5,
    }


def test_remote_list_daemonsets_returns_bounded_page_envelope():
    dispatcher = _make_mock_dispatcher()
    daemonset = SimpleNamespace(
        metadata=SimpleNamespace(
            name="node-agent",
            namespace="default",
            uid="uid-daemonset",
        )
    )
    dispatcher._k8s.apps_v1.list_daemon_set_for_all_namespaces.return_value = (
        SimpleNamespace(
            items=[daemonset],
            metadata=SimpleNamespace(_continue="next-daemonsets"),
        )
    )

    dispatcher._k8s.apps_v1.list_daemon_set_for_all_namespaces.side_effect = [
        dispatcher._k8s.apps_v1.list_daemon_set_for_all_namespaces.return_value,
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue="")),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_daemonsets",
            request_id="phase6a-daemonsets",
            params={"page_limit": 20},
        )
    )

    assert response.success is True
    assert response.data["count"] == 1
    assert response.data["api_version"] == "apps/v1"
    assert response.data["source"] == "remote"
    assert response.data["page_limit_used"] == 20
    assert response.data["continue_token"] is None
    assert response.data["items"][0]["metadata"]["name"] == "node-agent"


def test_remote_list_jobs_returns_bounded_page_envelope():
    dispatcher = _make_mock_dispatcher()
    job = SimpleNamespace(
        metadata=SimpleNamespace(
            name="nightly-report",
            namespace="default",
            uid="uid-job",
        )
    )
    dispatcher._k8s.batch_v1.list_job_for_all_namespaces.return_value = (
        SimpleNamespace(
            items=[job],
            metadata=SimpleNamespace(_continue="next-jobs"),
        )
    )

    dispatcher._k8s.batch_v1.list_job_for_all_namespaces.side_effect = [
        dispatcher._k8s.batch_v1.list_job_for_all_namespaces.return_value,
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue="")),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_jobs",
            request_id="phase6a-jobs",
            params={"page_limit": 20},
        )
    )

    assert response.success is True
    assert response.data["count"] == 1
    assert response.data["api_version"] == "batch/v1"
    assert response.data["source"] == "remote"
    assert response.data["page_limit_used"] == 20
    assert response.data["continue_token"] is None
    assert response.data["items"][0]["metadata"]["name"] == "nightly-report"


def test_remote_list_cronjobs_returns_bounded_page_envelope():
    dispatcher = _make_mock_dispatcher()
    cronjob = SimpleNamespace(
        metadata=SimpleNamespace(
            name="nightly-cleanup",
            namespace="default",
            uid="uid-cronjob",
        )
    )
    dispatcher._k8s.batch_v1.list_cron_job_for_all_namespaces.return_value = (
        SimpleNamespace(
            items=[cronjob],
            metadata=SimpleNamespace(_continue="next-cronjobs"),
        )
    )

    dispatcher._k8s.batch_v1.list_cron_job_for_all_namespaces.side_effect = [
        dispatcher._k8s.batch_v1.list_cron_job_for_all_namespaces.return_value,
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue="")),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_cronjobs",
            request_id="phase6a-cronjobs",
            params={"page_limit": 20},
        )
    )

    assert response.success is True
    assert response.data["count"] == 1
    assert response.data["api_version"] == "batch/v1"
    assert response.data["source"] == "remote"
    assert response.data["page_limit_used"] == 20
    assert response.data["continue_token"] is None
    assert response.data["items"][0]["metadata"]["name"] == "nightly-cleanup"


def test_remote_list_pvcs_returns_bounded_page_envelope():
    dispatcher = _make_mock_dispatcher()
    pvc = SimpleNamespace(
        metadata=SimpleNamespace(
            name="data-volume",
            namespace="default",
            uid="uid-pvc",
        )
    )
    dispatcher._k8s.core_v1.list_persistent_volume_claim_for_all_namespaces.return_value = (
        SimpleNamespace(
            items=[pvc],
            metadata=SimpleNamespace(_continue="next-pvcs"),
        )
    )

    dispatcher._k8s.core_v1.list_persistent_volume_claim_for_all_namespaces.side_effect = [
        dispatcher._k8s.core_v1.list_persistent_volume_claim_for_all_namespaces.return_value,
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue="")),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_pvcs",
            request_id="phase6a-pvcs",
            params={"page_limit": 20},
        )
    )

    assert response.success is True
    assert response.data["count"] == 1
    assert response.data["api_version"] == "v1"
    assert response.data["source"] == "remote"
    assert response.data["page_limit_used"] == 20
    assert response.data["continue_token"] is None
    assert response.data["items"][0]["metadata"]["name"] == "data-volume"


def test_remote_get_service_endpoints_returns_bounded_page_envelope():
    dispatcher = _make_mock_dispatcher()
    endpoint_slice = SimpleNamespace(
        metadata=SimpleNamespace(
            name="api-abc",
            namespace="default",
            uid="uid-endpoint-slice",
        )
    )
    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.return_value = (
        SimpleNamespace(
            items=[endpoint_slice],
            metadata=SimpleNamespace(_continue="next-endpoints"),
        )
    )

    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.side_effect = [
        dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.return_value,
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue="")),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="get_service_endpoints",
            request_id="phase6a-service-endpoints",
            params={"namespace": "default", "page_limit": 20},
        )
    )

    assert response.success is True
    assert response.data["count"] == 1
    assert response.data["api_version"] == "discovery.k8s.io/v1"
    assert response.data["source"] == "remote"
    assert response.data["page_limit_used"] == 20
    assert response.data["continue_token"] is None
    assert response.data["items"][0]["metadata"]["name"] == "api-abc"


def test_remote_get_service_endpoints_falls_back_on_endpoint_slice_404():
    from kubernetes.client.exceptions import ApiException

    dispatcher = _make_mock_dispatcher()
    endpoints = SimpleNamespace(
        metadata=SimpleNamespace(
            name="api",
            namespace="default",
            uid="uid-endpoints",
        )
    )
    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.side_effect = (
        ApiException(status=404, reason="Not Found")
    )
    dispatcher._k8s.core_v1.list_namespaced_endpoints.return_value = (
        SimpleNamespace(
            items=[endpoints],
            metadata=SimpleNamespace(_continue=""),
        )
    )

    response = dispatcher.dispatch(
        OperationRequest(
            operation="get_service_endpoints",
            request_id="phase6a-endpoints-fallback",
            params={"namespace": "default", "page_limit": 20},
        )
    )

    assert response.success is True
    assert response.data["api_version"] == "v1"
    assert response.data["count"] == 1
    assert response.data["items"][0]["metadata"]["name"] == "api"
    dispatcher._k8s.core_v1.list_namespaced_endpoints.assert_called_once()


def test_remote_get_service_endpoints_does_not_fallback_on_403():
    from kubernetes.client.exceptions import ApiException

    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.side_effect = (
        ApiException(status=403, reason="Forbidden")
    )

    response = dispatcher.dispatch(
        OperationRequest(
            operation="get_service_endpoints",
            request_id="phase6a-endpoints-forbidden",
            params={"namespace": "default"},
        )
    )

    assert response.success is False
    assert response.error_code == "kubernetes_error"
    dispatcher._k8s.core_v1.list_namespaced_endpoints.assert_not_called()


@pytest.mark.parametrize("status", [401, 500, 503])
def test_remote_get_service_endpoints_does_not_fallback_on_auth_or_server_errors(status):
    from kubernetes.client.exceptions import ApiException

    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.side_effect = (
        ApiException(status=status, reason="EndpointSlice request failed")
    )

    response = dispatcher.dispatch(
        OperationRequest(
            operation="get_service_endpoints",
            request_id=f"phase6a-endpoints-error-{status}",
            params={"namespace": "default"},
        )
    )

    assert response.success is False
    assert response.error_code == "kubernetes_error"
    dispatcher._k8s.core_v1.list_namespaced_endpoints.assert_not_called()


def test_remote_get_service_endpoints_does_not_fallback_when_endpoint_slices_empty():
    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.return_value = (
        SimpleNamespace(
            items=[],
            metadata=SimpleNamespace(_continue=""),
        )
    )

    response = dispatcher.dispatch(
        OperationRequest(
            operation="get_service_endpoints",
            request_id="phase6a-endpoints-empty",
            params={"namespace": "default"},
        )
    )

    assert response.success is True
    assert response.data["api_version"] == "discovery.k8s.io/v1"
    assert response.data["count"] == 0
    assert response.data["continue_token"] is None
    dispatcher._k8s.core_v1.list_namespaced_endpoints.assert_not_called()



@pytest.mark.parametrize("status", [400, 422])
def test_remote_get_service_endpoints_does_not_fallback_on_invalid_continue_token(status):
    from kubernetes.client.exceptions import ApiException

    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.side_effect = (
        ApiException(status=status, reason="Invalid continue token")
    )

    response = dispatcher.dispatch(
        OperationRequest(
            operation="get_service_endpoints",
            request_id=f"phase6a-invalid-endpoints-token-{status}",
            params={"namespace": "default", "continue_token": "invalid-token"},
        )
    )

    assert response.success is False
    dispatcher._k8s.core_v1.list_namespaced_endpoints.assert_not_called()

@pytest.mark.parametrize("status", [400, 422])
def test_remote_get_service_endpoints_falls_back_on_unsupported_api_version(status):
    from kubernetes.client.exceptions import ApiException

    dispatcher = _make_mock_dispatcher()
    endpoints = SimpleNamespace(
        metadata=SimpleNamespace(
            name="api",
            namespace="default",
            uid="uid-endpoints",
        )
    )
    dispatcher._k8s.discovery_v1.list_namespaced_endpoint_slice.side_effect = (
        ApiException(status=status, reason="Unsupported API group or version")
    )
    dispatcher._k8s.core_v1.list_namespaced_endpoints.return_value = (
        SimpleNamespace(
            items=[endpoints],
            metadata=SimpleNamespace(_continue=""),
        )
    )

    response = dispatcher.dispatch(
        OperationRequest(
            operation="get_service_endpoints",
            request_id=f"phase6a-endpoints-unsupported-{status}",
            params={"namespace": "default"},
        )
    )

    assert response.success is True
    assert response.data["api_version"] == "v1"
    assert response.data["items"][0]["metadata"]["name"] == "api"
    dispatcher._k8s.core_v1.list_namespaced_endpoints.assert_called_once()


def test_remote_list_hpas_returns_bounded_page_envelope():
    dispatcher = _make_mock_dispatcher()
    hpa = SimpleNamespace(
        metadata=SimpleNamespace(
            name="api-autoscaler",
            namespace="default",
            uid="uid-hpa",
        )
    )
    dispatcher._k8s.autoscaling_v2.list_horizontal_pod_autoscaler_for_all_namespaces.return_value = (
        SimpleNamespace(
            items=[hpa],
            metadata=SimpleNamespace(_continue="next-hpas"),
        )
    )

    dispatcher._k8s.autoscaling_v2.list_horizontal_pod_autoscaler_for_all_namespaces.side_effect = [
        dispatcher._k8s.autoscaling_v2.list_horizontal_pod_autoscaler_for_all_namespaces.return_value,
        SimpleNamespace(items=[], metadata=SimpleNamespace(_continue="")),
    ]

    response = dispatcher.dispatch(
        OperationRequest(
            operation="list_hpas",
            request_id="phase6a-hpas",
            params={"page_limit": 20},
        )
    )

    assert response.success is True
    assert response.data["count"] == 1
    assert response.data["api_version"] == "autoscaling/v2"
    assert response.data["source"] == "remote"
    assert response.data["page_limit_used"] == 20
    assert response.data["continue_token"] is None
    assert response.data["items"][0]["metadata"]["name"] == "api-autoscaler"


def test_pod_owner_reads_use_kubernetes_request_timeout():
    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.core_v1.read_namespaced_pod.return_value = SimpleNamespace(
        metadata=SimpleNamespace(
            owner_references=[
                SimpleNamespace(kind="ReplicaSet", name="app-rs")
            ]
        )
    )
    dispatcher._k8s.apps_v1.read_namespaced_replica_set.return_value = (
        SimpleNamespace(
            metadata=SimpleNamespace(
                owner_references=[
                    SimpleNamespace(kind="Deployment", name="app")
                ]
            )
        )
    )

    dispatcher._get_pod_owner({"pod_name": "app-pod"})

    pod_call = dispatcher._k8s.core_v1.read_namespaced_pod.call_args
    rs_call = dispatcher._k8s.apps_v1.read_namespaced_replica_set.call_args

    assert pod_call.kwargs["_request_timeout"] == 5
    assert "request_timeout_seconds" not in pod_call.kwargs
    assert rs_call.kwargs["_request_timeout"] == 5
    assert "request_timeout_seconds" not in rs_call.kwargs


def test_pod_logs_use_kubernetes_request_timeout():
    dispatcher = _make_mock_dispatcher()

    dispatcher._get_pod_logs({"pod_name": "app-pod"})

    call = dispatcher._k8s.core_v1.read_namespaced_pod_log.call_args
    assert call.kwargs["_request_timeout"] == 5
    assert "request_timeout_seconds" not in call.kwargs


def test_pod_logs_by_time_use_kubernetes_request_timeout():
    dispatcher = _make_mock_dispatcher()

    dispatcher._get_pod_logs_by_time({"pod_name": "app-pod"})

    call = dispatcher._k8s.core_v1.read_namespaced_pod_log.call_args
    assert call.kwargs["_request_timeout"] == 5
    assert "request_timeout_seconds" not in call.kwargs


def test_pod_scheduling_details_use_kubernetes_request_timeout():
    dispatcher = _make_mock_dispatcher()
    dispatcher._k8s.core_v1.read_namespaced_pod.return_value = SimpleNamespace(
        metadata=SimpleNamespace(name="app-pod", namespace="default"),
        status=SimpleNamespace(phase="Running"),
        spec=SimpleNamespace(
            node_name="worker-1",
            node_selector={},
            affinity=None,
            tolerations=[],
        ),
    )

    dispatcher._get_pod_scheduling_details({"pod_name": "app-pod"})

    call = dispatcher._k8s.core_v1.read_namespaced_pod.call_args
    assert call.kwargs["_request_timeout"] == 5
    assert "request_timeout_seconds" not in call.kwargs


def test_list_pods_response_includes_restart_observation_contract():
    dispatcher = _make_mock_dispatcher()

    container = SimpleNamespace(
        name="api",
        ready=False,
        restart_count=4,
        state=None,
        last_state=SimpleNamespace(
            terminated=SimpleNamespace(
                reason="Error",
                started_at=datetime(2026, 12, 20, tzinfo=timezone.utc),
                finished_at=datetime(2026, 12, 20, tzinfo=timezone.utc),
            )
        ),
    )

    pod = SimpleNamespace(
        metadata=SimpleNamespace(
            name="api-0",
            namespace="default",
            uid="pod-uid-123",
            creation_timestamp=datetime(2026, 12, 19, tzinfo=timezone.utc),
        ),
        status=SimpleNamespace(
            phase="Running",
            conditions=[],
            container_statuses=[container],
        ),
        spec=SimpleNamespace(node_name="worker-1"),
    )

    second_pod = SimpleNamespace(
        metadata=SimpleNamespace(
            name="api-1",
            namespace="default",
            uid="pod-uid-456",
        ),
        status=SimpleNamespace(
            phase="Running",
            conditions=[],
            container_statuses=[],
        ),
        spec=SimpleNamespace(node_name="worker-2"),
    )

    dispatcher._k8s.core_v1.list_namespaced_pod.return_value = SimpleNamespace(
        items=[pod, second_pod],
        metadata=SimpleNamespace(_continue=None),
    )

    result = dispatcher._list_pods({"namespace": "default"})

    assert len(result) == 2
    assert result[0]["uid"] == "pod-uid-123"
    assert result[1]["uid"] == "pod-uid-456"
    assert result[0]["observed_at_utc"] == result[1]["observed_at_utc"]
    assert result[0]["observed_at_utc"]
    observed_at = datetime.fromisoformat(
        result[0]["observed_at_utc"].replace("Z", "+00:00")
    )
    assert observed_at.utcoffset() == timezone.utc.utcoffset(observed_at)
    assert result[0]["containers"][0]["restart_count"] == 4
    assert result[0]["containers"][0]["last_state"] == {
        "reason": "Error",
        "message": None,
        "exit_code": None,
        "signal": None,
        "started_at": datetime(2026, 12, 20, tzinfo=timezone.utc).isoformat(),
        "finished_at": datetime(2026, 12, 20, tzinfo=timezone.utc).isoformat(),
    }
