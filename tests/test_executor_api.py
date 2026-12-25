
"""API tests for the standalone Kubernetes executor."""

from types import SimpleNamespace
import uuid

import pytest
from fastapi.testclient import TestClient
from kubernetes.client.exceptions import ApiException

from app.auth import create_access_token
from app.database import AuditEvent, Cluster, User
from app.executor import main


LOCAL_CLUSTER_ID = uuid.uuid4()


class FakeQuery:
    def __init__(self, result):
        self.result = result

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return self.result


class FakeDB:
    def __init__(self, user=None, proposal=None, cluster=None):
        self.user = user
        self.proposal = proposal
        self.cluster = cluster
        self.added = []
        self.commits = 0

    def query(self, model):
        if model is User:
            return FakeQuery(self.user)
        if model is AuditEvent:
            return FakeQuery(None)
        raise AssertionError(f"Unexpected query model: {model}")

    def get(self, model, record_id):
        if model is User:
            if self.user and self.user.id == record_id:
                return self.user

        if model is main.RemediationProposal and self.proposal:
            if self.proposal.id == record_id:
                return self.proposal

        if model is Cluster:
            if self.cluster and self.cluster.id == record_id:
                return self.cluster

        return None

    def add(self, item):
        self.added.append(item)

    def scalar(self, _stmt):
        if self.user and self.cluster and self.user.role in ("admin", "approver"):
            return SimpleNamespace(
                user_id=self.user.id,
                cluster_id=self.cluster.id,
                role=self.user.role,
            )
        return None

    def scalars(self, _stmt):
        return SimpleNamespace(all=lambda: [])

    def commit(self):
        self.commits += 1

    def close(self):
        pass

    def execute(self, statement):
        self.execution_statement = statement
        return SimpleNamespace(rowcount=1)


def make_user(role="admin", is_active=True):
    return SimpleNamespace(
        id=1,
        username="test-operator",
        role=role,
        is_active=is_active,
    )


def make_proposal(status="approved", namespace="testing-files"):
    return SimpleNamespace(
        id=17,
        cluster_id=LOCAL_CLUSTER_ID,
        status=status,
        action="delete_all_pods",
        resource_kind="Pod",
        resource_name="*",
        namespace=namespace,
        label_selector=None,
        execution_enabled=False,
    )


def make_single_pod_proposal(
    status="approved",
    namespace="testing-files",
    resource_name="scenario-3-crashloopbackoff",
):
    return SimpleNamespace(
        id=17,
        cluster_id=LOCAL_CLUSTER_ID,
        status=status,
        action="delete_pod",
        resource_kind="Pod",
        resource_name=resource_name,
        namespace=namespace,
        label_selector=None,
        execution_enabled=False,
    )


def make_deployment_proposal(
    status="approved",
    namespace="testing-files",
    resource_name="executor-deployment-test",
):
    return SimpleNamespace(
        id=17,
        cluster_id=LOCAL_CLUSTER_ID,
        status=status,
        action="delete_deployment",
        resource_kind="Deployment",
        resource_name=resource_name,
        deployment=resource_name,
        namespace=namespace,
        label_selector=None,
        execution_enabled=False,
    )


@pytest.fixture
def client_and_db(monkeypatch):
    monkeypatch.setattr(main, "EXECUTOR_TOKEN", "test-executor-token")
    monkeypatch.setenv(
        "AUTH_SECRET_KEY",
        "test-secret-key-for-executor-api-tests-123456",
    )

    local_cluster = SimpleNamespace(
        id=LOCAL_CLUSTER_ID,
        name="Local Cluster",
        connection_method="local",
        status="connected",
        revoked_at=None,
    )
    db = FakeDB(
        user=make_user(),
        proposal=make_proposal(),
        cluster=local_cluster,
    )
    main.app.dependency_overrides[main.get_db] = lambda: db

    with TestClient(main.app) as test_client:
        yield test_client, db

    main.app.dependency_overrides.clear()


def request_execution(test_client, token="test-executor-token", **overrides):
    payload = {
        "proposal_id": 17,
        "confirmed": True,
    }
    payload.update(overrides)

    user_token = create_access_token(make_user())

    headers = {
        "X-Authenticated-User-Token": user_token,
    }

    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    return test_client.post(
        "/execute/pod-deletion",
        json=payload,
        headers=headers,
    )


def request_deployment_execution(
    test_client,
    token="test-executor-token",
    **overrides,
):
    payload = {
        "proposal_id": 17,
        "confirmed": True,
    }
    payload.update(overrides)

    user_token = create_access_token(make_user())

    headers = {
        "X-Authenticated-User-Token": user_token,
    }

    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    return test_client.post(
        "/execute/deployment-deletion",
        json=payload,
        headers=headers,
    )


def test_missing_executor_token_is_rejected(client_and_db):
    test_client, _ = client_and_db

    response = request_execution(test_client, token=None)

    assert response.status_code == 401


def test_invalid_executor_token_is_rejected(client_and_db):
    test_client, _ = client_and_db

    response = request_execution(test_client, token="wrong-token")

    assert response.status_code == 401


@pytest.mark.parametrize(
    ("role", "is_active"),
    [
        ("user", True),
        ("admin", False),
        ("approver", False),
    ],
)
def test_ineligible_user_is_rejected(client_and_db, role, is_active):
    test_client, db = client_and_db
    db.user = make_user(role=role, is_active=is_active)

    response = request_execution(test_client)

    assert response.status_code == 403


def test_unapproved_proposal_is_rejected(client_and_db):
    test_client, db = client_and_db
    db.proposal = make_proposal(status="proposed")

    response = request_execution(test_client)

    assert response.status_code == 400
    assert "approved" in response.json()["detail"].lower()


def test_execution_without_confirmation_is_rejected(client_and_db):
    test_client, _ = client_and_db

    response = request_execution(test_client, confirmed=False)

    assert response.status_code == 400
    assert "confirmation" in response.json()["detail"].lower()


def test_approved_proposal_deletes_all_pods_in_testing_namespace(
    client_and_db,
    monkeypatch,
):
    test_client, _ = client_and_db
    pod_names = ["executor-delete-test-1", "executor-delete-test-2"]

    class FakeCoreV1Api:
        def __init__(self):
            self.list_call = None
            self.deleted = []

        def list_namespaced_pod(self, namespace, label_selector):
            self.list_call = (namespace, label_selector)
            assert label_selector is None

            return SimpleNamespace(
                items=[
                    SimpleNamespace(metadata=SimpleNamespace(name=name))
                    for name in pod_names
                ]
            )

        def delete_namespaced_pod(self, name, namespace, body):
            self.deleted.append((name, namespace))

    fake_core = FakeCoreV1Api()
    monkeypatch.setattr(main, "load_kubernetes_client", lambda: fake_core)

    response = request_execution(test_client)

    assert response.status_code == 200
    assert response.json()["deleted_count"] == 2
    assert fake_core.list_call == ("testing-files", None)
    assert fake_core.deleted == [
        ("executor-delete-test-1", "testing-files"),
        ("executor-delete-test-2", "testing-files"),
    ]


def test_approved_single_pod_proposal_deletes_only_named_pod(
    client_and_db,
    monkeypatch,
):
    test_client, db = client_and_db
    db.proposal = make_single_pod_proposal()

    class FakeCoreV1Api:
        def __init__(self):
            self.deleted = []
            self.list_called = False

        def list_namespaced_pod(self, *args, **kwargs):
            self.list_called = True
            raise AssertionError(
                "Single-Pod deletion must not list Pods."
            )

        def delete_namespaced_pod(self, name, namespace, body):
            self.deleted.append((name, namespace))

    fake_core = FakeCoreV1Api()
    monkeypatch.setattr(
        main,
        "load_kubernetes_client",
        lambda: fake_core,
    )

    response = request_execution(test_client)

    assert response.status_code == 200
    assert response.json()["action"] == "delete_pod"
    assert response.json()["resource_name"] == (
        "scenario-3-crashloopbackoff"
    )
    assert response.json()["deleted_count"] == 1
    assert response.json()["deleted_pods"] == [
        "scenario-3-crashloopbackoff"
    ]

    assert fake_core.deleted == [
        ("scenario-3-crashloopbackoff", "testing-files")
    ]
    assert fake_core.list_called is False

    audit_events = [
        item for item in db.added if isinstance(item, AuditEvent)
    ]
    assert [event.event_type for event in audit_events] == [
        "execution_started",
        "execution_succeeded",
    ]


def test_approved_proposal_in_default_namespace_is_executed(
    client_and_db,
    monkeypatch,
):
    test_client, db = client_and_db
    db.proposal = make_proposal(namespace="default")

    class FakeCoreV1:
        def __init__(self):
            self.list_call = None
            self.deleted = []

        def list_namespaced_pod(self, namespace, label_selector=None):
            self.list_call = (namespace, label_selector)

            class Pod:
                class Metadata:
                    name = "test-pod"

                metadata = Metadata()

            class PodList:
                items = [Pod()]

            return PodList()

        def delete_namespaced_pod(self, name, namespace, body):
            self.deleted.append((name, namespace))

    fake_core = FakeCoreV1()

    monkeypatch.setattr(
        main,
        "load_kubernetes_client",
        lambda: fake_core,
    )

    response = request_execution(test_client)

    assert response.status_code == 200
    assert response.json()["deleted_count"] == 1
    assert response.json()["deleted_pods"] == ["test-pod"]

    assert fake_core.list_call == ("default", None)
    assert fake_core.deleted == [
        ("test-pod", "default")
    ]

    audit_events = [
        item for item in db.added if isinstance(item, AuditEvent)
    ]
    assert [event.event_type for event in audit_events] == [
        "execution_started",
        "execution_succeeded",
    ]


def test_kubernetes_deletion_failure_is_audited(
    client_and_db,
    monkeypatch,
):
    test_client, db = client_and_db

    class FailingCoreV1Api:
        def list_namespaced_pod(self, namespace, label_selector):
            return SimpleNamespace(
                items=[
                    SimpleNamespace(
                        metadata=SimpleNamespace(
                            name="executor-delete-test-1"
                        )
                    )
                ]
            )

        def delete_namespaced_pod(self, name, namespace, body):
            raise ApiException(
                status=500,
                reason="simulated deletion failure",
            )

    monkeypatch.setattr(
        main,
        "load_kubernetes_client",
        lambda: FailingCoreV1Api(),
    )

    response = request_execution(test_client)

    assert response.status_code == 502

    audit_events = [
        item for item in db.added if isinstance(item, AuditEvent)
    ]
    assert [event.event_type for event in audit_events] == [
        "execution_started",
        "execution_failed",
    ]
    assert audit_events[-1].details["outcome"] == "failed"


def test_approved_deployment_proposal_deletes_only_named_deployment(
    client_and_db,
    monkeypatch,
):
    test_client, db = client_and_db
    db.proposal = make_deployment_proposal(namespace="default")

    class FakeAppsV1Api:
        def __init__(self):
            self.deleted = []

        def delete_namespaced_deployment(
            self, name, namespace, body
        ):
            self.deleted.append((name, namespace))

    fake_apps = FakeAppsV1Api()

    monkeypatch.setattr(
        main,
        "load_kubernetes_apps_client",
        lambda: fake_apps,
    )

    response = request_deployment_execution(test_client)

    assert response.status_code == 200
    assert response.json()["action"] == "delete_deployment"
    assert response.json()["deleted_deployment"] == (
        "executor-deployment-test"
    )
    assert fake_apps.deleted == [
        ("executor-deployment-test", "default")
    ]

    audit_events = [
        item for item in db.added if isinstance(item, AuditEvent)
    ]
    assert [event.event_type for event in audit_events] == [
        "execution_started",
        "execution_succeeded",
    ]
