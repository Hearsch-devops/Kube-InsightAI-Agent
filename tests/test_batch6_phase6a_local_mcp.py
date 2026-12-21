"""Phase 6A local MCP bounded-pagination registration tests."""

from __future__ import annotations

import asyncio

import pytest

from app.mcp import server as mcp_server


EXPECTED_EXISTING_TOOLS = {
    "get_cluster_metrics",
    "get_pod_metrics",
    "list_pods",
    "get_pod_owner",
    "get_pod_logs",
    "get_pod_logs_by_time",
    "list_deployments",
    "list_events_by_time",
    "list_events",
    "get_pod_events",
    "list_services",
    "list_ingresses",
    "list_namespaces",
    "get_pod_scheduling_details",
    "get_node_scheduling_details",
}

EXPECTED_BOUNDED_TOOLS = {
    "list_statefulsets",
    "list_daemonsets",
    "list_jobs",
    "list_cronjobs",
    "list_pvcs",
    "get_service_endpoints",
    "list_hpas",
}


def _registered_tools():
    return asyncio.run(mcp_server.server.list_tools())


def test_phase6a_local_mcp_registers_seven_bounded_operations():
    tools = _registered_tools()
    by_name = {tool.name: tool for tool in tools}

    assert len(tools) == 22
    assert EXPECTED_EXISTING_TOOLS <= set(by_name)
    assert EXPECTED_BOUNDED_TOOLS <= set(by_name)

    for name in EXPECTED_BOUNDED_TOOLS:
        properties = by_name[name].input_schema["properties"]
        assert {"namespace", "page_limit", "continue_token"} <= set(properties)


def test_local_bounded_page_uses_local_source_and_common_envelope():
    from app.services.k8s_pagination import fetch_bounded_page

    class Metadata:
        _continue = "next-cursor"

    class Item:
        def __init__(self, name):
            self.metadata = type(
                "ObjectMeta",
                (),
                {"namespace": "default", "name": name, "uid": f"uid-{name}"},
            )()

        def to_dict(self):
            return {
                "metadata": {
                    "namespace": self.metadata.namespace,
                    "name": self.metadata.name,
                    "uid": self.metadata.uid,
                }
            }

    class Response:
        metadata = Metadata()
        items = [Item("pod-b"), Item("pod-a")]

    calls = []

    def list_method(**kwargs):
        calls.append(kwargs)
        return Response()

    envelope = fetch_bounded_page(
        list_method,
        page_limit=10,
        continue_token="input-cursor",
        api_version="apps/v1",
        source="local",
    )

    assert calls == [{"limit": 10, "_continue": "input-cursor"}]
    assert envelope.source == "local"
    assert envelope.api_version == "apps/v1"
    assert envelope.count == 2
    assert [item["metadata"]["name"] for item in envelope.items] == [
        "pod-a",
        "pod-b",
    ]
    assert envelope.continue_token == "next-cursor"
    assert envelope.continuable is True


@pytest.mark.parametrize(
    "namespace",
    ["", "Invalid_Namespace", "a" * 64, "UPPERCASE"],
)
def test_local_bounded_handler_rejects_invalid_namespace(namespace):
    with pytest.raises(ValueError):
        mcp_server.list_statefulsets(namespace=namespace)


def test_local_statefulsets_uses_bounded_pagination(monkeypatch):
    calls = []

    class FakeAppsV1:
        def list_namespaced_stateful_set(self, namespace, **kwargs):
            calls.append((namespace, kwargs))
            token = "next-page" if len(calls) == 1 else None
            return type(
                "FakeResponse",
                (),
                {
                    "items": [],
                    "metadata": type("Metadata", (), {"_continue": token})(),
                },
            )()

    class FakeCoreV1:
        api_client = object()

    monkeypatch.setattr(mcp_server.config, "load_incluster_config", lambda: None)
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: FakeCoreV1())
    monkeypatch.setattr(mcp_server.client, "AppsV1Api", lambda api_client: FakeAppsV1())

    result = mcp_server.list_statefulsets(
        namespace="default",
        page_limit=10,
        continue_token="input-page",
    )

    assert calls == [
        ("default", {"limit": 10, "_continue": "input-page"}),
        ("default", {"limit": 10, "_continue": "next-page"}),
    ]
    assert result["source"] == "local"
    assert result["api_version"] == "apps/v1"
    assert result["count"] == 0
    assert result["continue_token"] is None
    assert result["continuable"] is False


def test_local_service_endpoints_does_not_fallback_on_forbidden(monkeypatch):
    from kubernetes.client.exceptions import ApiException

    calls = []

    class FakeCoreV1:
        api_client = object()

        def list_namespaced_endpoints(self, namespace, **kwargs):
            calls.append("core-endpoints")
            raise AssertionError("fallback must not run")

    class FakeDiscoveryV1:
        def list_namespaced_endpoint_slice(self, namespace, **kwargs):
            calls.append("endpoint-slices")
            raise ApiException(status=403, reason="Forbidden")

    core = FakeCoreV1()
    monkeypatch.setattr(mcp_server.config, "load_incluster_config", lambda: None)
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)
    monkeypatch.setattr(
        mcp_server.client,
        "DiscoveryV1Api",
        lambda api_client: FakeDiscoveryV1(),
    )

    with pytest.raises(ApiException) as exc_info:
        mcp_server.get_service_endpoints(
            namespace="default",
            page_limit=10,
        )

    assert exc_info.value.status == 403
    assert calls == ["endpoint-slices"]


@pytest.mark.parametrize(
    ("handler_name", "api_class", "method_name", "api_version"),
    [
        ("list_daemonsets", "AppsV1Api", "list_namespaced_daemon_set", "apps/v1"),
        ("list_jobs", "BatchV1Api", "list_namespaced_job", "batch/v1"),
        ("list_cronjobs", "BatchV1Api", "list_namespaced_cron_job", "batch/v1"),
        ("list_pvcs", None, "list_namespaced_persistent_volume_claim", "v1"),
        (
            "list_hpas",
            "AutoscalingV2Api",
            "list_namespaced_horizontal_pod_autoscaler",
            "autoscaling/v2",
        ),
    ],
)
def test_local_bounded_handlers_use_expected_namespaced_api(
    monkeypatch, handler_name, api_class, method_name, api_version
):
    calls = []

    class FakeResponse:
        items = []
        metadata = type("Metadata", (), {"_continue": None})()

    class FakeApi:
        def __getattr__(self, name):
            if name == method_name:
                return lambda namespace, **kwargs: (
                    calls.append((name, namespace, kwargs)) or FakeResponse()
                )
            raise AttributeError(name)

    class FakeCore:
        api_client = object()

        def list_namespaced_persistent_volume_claim(self, namespace, **kwargs):
            calls.append((method_name, namespace, kwargs))
            return FakeResponse()

    core = FakeCore()
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)

    if api_class:
        monkeypatch.setattr(
            mcp_server.client,
            api_class,
            lambda api_client: FakeApi(),
        )

    result = getattr(mcp_server, handler_name)(
        namespace="default",
        page_limit=7,
    )

    assert calls == [(method_name, "default", {"limit": 7})]
    assert result["source"] == "local"
    assert result["api_version"] == api_version


@pytest.mark.parametrize(
    ("handler_name", "api_class", "method_name", "api_version"),
    [
        ("list_daemonsets", "AppsV1Api", "list_daemon_set_for_all_namespaces", "apps/v1"),
        ("list_jobs", "BatchV1Api", "list_job_for_all_namespaces", "batch/v1"),
        ("list_cronjobs", "BatchV1Api", "list_cron_job_for_all_namespaces", "batch/v1"),
        ("list_pvcs", None, "list_persistent_volume_claim_for_all_namespaces", "v1"),
        (
            "list_hpas",
            "AutoscalingV2Api",
            "list_horizontal_pod_autoscaler_for_all_namespaces",
            "autoscaling/v2",
        ),
    ],
)
def test_local_bounded_handlers_use_all_namespaces_api(
    monkeypatch, handler_name, api_class, method_name, api_version
):
    calls = []

    class FakeResponse:
        items = []
        metadata = type("Metadata", (), {"_continue": None})()

    class FakeApi:
        def __getattr__(self, name):
            if name == method_name:
                return lambda **kwargs: (
                    calls.append((name, kwargs)) or FakeResponse()
                )
            raise AttributeError(name)

    class FakeCore:
        api_client = object()

        def __getattr__(self, name):
            if name == method_name:
                return lambda **kwargs: (
                    calls.append((name, kwargs)) or FakeResponse()
                )
            raise AttributeError(name)

    core = FakeCore()
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)

    if api_class:
        monkeypatch.setattr(
            mcp_server.client, api_class, lambda api_client: FakeApi()
        )

    result = getattr(mcp_server, handler_name)(page_limit=9)

    assert calls == [(method_name, {"limit": 9})]
    assert result["source"] == "local"
    assert result["api_version"] == api_version


def test_local_service_endpoints_falls_back_on_endpoint_slice_404(monkeypatch):
    from kubernetes.client.exceptions import ApiException

    calls = []

    class FakeCoreV1:
        api_client = object()

        def list_namespaced_endpoints(self, namespace, **kwargs):
            calls.append(("core-endpoints", namespace, kwargs))
            token = "core-next" if len(calls) == 2 else None
            return type(
                "FakeResponse",
                (),
                {
                    "items": [],
                    "metadata": type("Metadata", (), {"_continue": token})(),
                },
            )()

    class FakeDiscoveryV1:
        def list_namespaced_endpoint_slice(self, namespace, **kwargs):
            calls.append(("endpoint-slices", namespace, kwargs))
            raise ApiException(status=404, reason="Not Found")

    core = FakeCoreV1()
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)
    monkeypatch.setattr(
        mcp_server.client,
        "DiscoveryV1Api",
        lambda api_client: FakeDiscoveryV1(),
    )

    result = mcp_server.get_service_endpoints(
        namespace="default",
        page_limit=10,
        continue_token="input-cursor",
    )

    assert calls == [
        ("endpoint-slices", "default", {"limit": 10, "_continue": "input-cursor"}),
        ("core-endpoints", "default", {"limit": 10, "_continue": "input-cursor"}),
        ("core-endpoints", "default", {"limit": 10, "_continue": "core-next"}),
    ]
    assert result["source"] == "local"
    assert result["api_version"] == "v1"
    assert result["continue_token"] is None
    assert result["count"] == 0
    assert result["continuable"] is False


@pytest.mark.parametrize(
    ("status", "reason", "body", "should_fallback"),
    [
        (400, "Bad Request", "Unsupported API group or version", True),
        (422, "Invalid", "unsupported api group or version", True),
        (400, "Bad Request", "Invalid continue token", False),
        (422, "Invalid", "Invalid continue token", False),
    ],
)
def test_local_service_endpoints_fallback_only_for_unsupported_api(
    monkeypatch, status, reason, body, should_fallback
):
    from kubernetes.client.exceptions import ApiException

    calls = []

    class FakeResponse:
        items = []
        metadata = type("Metadata", (), {"_continue": None})()

    class FakeCoreV1:
        api_client = object()

        def list_namespaced_endpoints(self, namespace, **kwargs):
            calls.append("core-endpoints")
            return FakeResponse()

    class FakeDiscoveryV1:
        def list_namespaced_endpoint_slice(self, namespace, **kwargs):
            calls.append("endpoint-slices")
            exc = ApiException(status=status, reason=reason)
            exc.body = body
            raise exc

    core = FakeCoreV1()
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)
    monkeypatch.setattr(
        mcp_server.client,
        "DiscoveryV1Api",
        lambda api_client: FakeDiscoveryV1(),
    )

    if should_fallback:
        result = mcp_server.get_service_endpoints(namespace="default")
        assert result["api_version"] == "v1"
        assert calls == ["endpoint-slices", "core-endpoints"]
    else:
        with pytest.raises(ApiException):
            mcp_server.get_service_endpoints(namespace="default")
        assert calls == ["endpoint-slices"]


def test_local_service_endpoints_does_not_fallback_when_endpoint_slices_empty(
    monkeypatch,
):
    calls = []

    class FakeResponse:
        items = []
        metadata = type("Metadata", (), {"_continue": None})()

    class FakeCoreV1:
        api_client = object()

        def list_namespaced_endpoints(self, namespace, **kwargs):
            calls.append("core-endpoints")
            raise AssertionError("empty EndpointSlice response must not fallback")

    class FakeDiscoveryV1:
        def list_namespaced_endpoint_slice(self, namespace, **kwargs):
            calls.append("endpoint-slices")
            return FakeResponse()

    core = FakeCoreV1()
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)
    monkeypatch.setattr(
        mcp_server.client,
        "DiscoveryV1Api",
        lambda api_client: FakeDiscoveryV1(),
    )

    result = mcp_server.get_service_endpoints(namespace="default")

    assert calls == ["endpoint-slices"]
    assert result["api_version"] == "discovery.k8s.io/v1"
    assert result["items"] == []
    assert result["count"] == 0


@pytest.mark.parametrize("status", [401, 500, 503])
def test_local_service_endpoints_does_not_fallback_on_auth_or_server_errors(
    monkeypatch, status
):
    from kubernetes.client.exceptions import ApiException

    calls = []

    class FakeCoreV1:
        api_client = object()

        def list_namespaced_endpoints(self, namespace, **kwargs):
            calls.append("core-endpoints")
            raise AssertionError("fallback must not run")

    class FakeDiscoveryV1:
        def list_namespaced_endpoint_slice(self, namespace, **kwargs):
            calls.append("endpoint-slices")
            raise ApiException(status=status, reason="API failure")

    core = FakeCoreV1()
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)
    monkeypatch.setattr(
        mcp_server.client,
        "DiscoveryV1Api",
        lambda api_client: FakeDiscoveryV1(),
    )

    with pytest.raises(ApiException) as exc_info:
        mcp_server.get_service_endpoints(namespace="default")

    assert exc_info.value.status == status
    assert calls == ["endpoint-slices"]


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("EndpointSlice request timed out"),
        ConnectionError("EndpointSlice connection failed"),
    ],
)
def test_local_service_endpoints_does_not_fallback_on_transport_errors(
    monkeypatch, error
):
    calls = []

    class FakeCoreV1:
        api_client = object()

        def list_namespaced_endpoints(self, namespace, **kwargs):
            calls.append("core-endpoints")
            raise AssertionError("fallback must not run")

    class FakeDiscoveryV1:
        def list_namespaced_endpoint_slice(self, namespace, **kwargs):
            calls.append("endpoint-slices")
            raise error

    core = FakeCoreV1()
    monkeypatch.setattr(mcp_server, "get_kubernetes_client", lambda: core)
    monkeypatch.setattr(
        mcp_server.client,
        "DiscoveryV1Api",
        lambda api_client: FakeDiscoveryV1(),
    )

    with pytest.raises(type(error)):
        mcp_server.get_service_endpoints(namespace="default")

    assert calls == ["endpoint-slices"]


def test_phase6a_operations_are_allowed_by_shared_agent_protocol():
    import uuid

    from app.services.agent_protocol import (
        ALLOWED_OPERATIONS,
        OperationRequestMessage,
    )

    expected = {
        "list_statefulsets",
        "list_daemonsets",
        "list_jobs",
        "list_cronjobs",
        "list_pvcs",
        "get_service_endpoints",
        "list_hpas",
    }

    assert expected <= ALLOWED_OPERATIONS

    for operation in expected:
        message = OperationRequestMessage(
            request_id=str(uuid.uuid4()),
            operation=operation,
            parameters={"namespace": "default", "page_limit": 10},
        )
        assert message.operation == operation


@pytest.mark.parametrize(
    ("manifest_path", "role_name"),
    [
        (
            "kubernetes-manifests/kube-insightai-rbac.yaml",
            "kube-insightai-read-only",
        ),
        (
            "kubernetes-manifests/remote-agent/rbac.yaml",
            "kube-insightai-agent-readonly",
        ),
    ],
)
def test_phase6a_rbac_grants_read_access_to_all_bounded_resources(
    manifest_path, role_name
):
    import yaml
    from pathlib import Path

    documents = [
        document
        for document in yaml.safe_load_all(Path(manifest_path).read_text())
        if isinstance(document, dict)
    ]
    role = next(
        document
        for document in documents
        if document.get("kind") == "ClusterRole"
        and document.get("metadata", {}).get("name") == role_name
    )

    expected_resources = {
        ("apps", "statefulsets"),
        ("apps", "daemonsets"),
        ("batch", "jobs"),
        ("batch", "cronjobs"),
        ("", "persistentvolumeclaims"),
        ("", "endpoints"),
        ("discovery.k8s.io", "endpointslices"),
        ("autoscaling", "horizontalpodautoscalers"),
    }

    granted_resources = set()
    for rule in role.get("rules", []):
        api_groups = set(rule.get("apiGroups", []))
        resources = set(rule.get("resources", []))
        verbs = set(rule.get("verbs", []))

        for api_group in api_groups:
            for resource in resources:
                if resource in {
                    "statefulsets",
                    "daemonsets",
                    "jobs",
                    "cronjobs",
                    "persistentvolumeclaims",
                    "endpoints",
                    "endpointslices",
                    "horizontalpodautoscalers",
                }:
                    assert {"get", "list"} <= verbs, (
                        f"{api_group}/{resource} lacks get/list"
                    )
                    assert not verbs.intersection(
                        {"create", "update", "patch", "delete"}
                    ), f"{api_group}/{resource} has mutation verbs"
                    granted_resources.add((api_group, resource))

    assert expected_resources <= granted_resources


def test_local_bounded_page_uses_bounded_invocation(monkeypatch):
    from app.services import k8s_pagination

    captured = {}

    def fake_invocation(list_method, **kwargs):
        captured["list_method"] = list_method
        captured.update(kwargs)
        return k8s_pagination.BoundedPageEnvelope(
            items=[],
            count=0,
            truncated=False,
            size_truncated=False,
            continuable=False,
            continue_token=None,
            api_version="apps/v1",
            source="local",
            page_limit_used=25,
        )

    monkeypatch.setattr(
        mcp_server,
        "fetch_bounded_invocation",
        fake_invocation,
        raising=False,
    )

    def list_method(**kwargs):
        raise AssertionError("The fake invocation should handle this call")

    result = mcp_server._local_bounded_page(
        list_method,
        page_limit=25,
        continue_token="local-input-cursor",
        api_version="apps/v1",
    )

    assert captured == {
        "list_method": list_method,
        "page_limit": 25,
        "continue_token": "local-input-cursor",
        "api_version": "apps/v1",
        "source": "local",
    }
    assert result["source"] == "local"
    assert result["page_limit_used"] == 25


def test_local_list_pods_exposes_restart_observation_contract(monkeypatch):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    terminated = SimpleNamespace(
        reason="Error",
        message=None,
        exit_code=None,
        signal=None,
        started_at=None,
        finished_at=None,
    )
    container = SimpleNamespace(
        name="api",
        ready=False,
        restart_count=4,
        state=None,
        last_state=SimpleNamespace(terminated=terminated),
    )
    pod = SimpleNamespace(
        metadata=SimpleNamespace(
            name="api-0",
            namespace="default",
            uid="pod-uid-123",
        ),
        status=SimpleNamespace(
            conditions=[],
            phase="Running",
            container_statuses=[container],
        ),
        spec=SimpleNamespace(
            node_name="worker-1",
            containers=[SimpleNamespace(
                name="api",
                image="example/api:latest",
                command=None,
                args=None,
            )],
        ),
    )

    class FakeCoreV1:
        def list_namespaced_pod(self, namespace):
            return SimpleNamespace(items=[pod])

    monkeypatch.setattr(mcp_server, "get_kubernetes_client", FakeCoreV1)

    result = mcp_server.list_pods(namespace="default")

    assert len(result) == 1
    assert result[0]["uid"] == "pod-uid-123"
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
        "started_at": None,
        "finished_at": None,
    }
