"""API tests for the standalone Kubernetes executor."""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.database import AuditEvent, User
from app.executor import main


class FakeQuery:
    def __init__(self, result):
        self.result = result

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return self.result


class FakeDB:
    def __init__(self, user=None, proposal=None):
        self.user = user
        self.proposal = proposal
        self.added = []
        self.commits = 0

    def query(self, model):
        if model is User:
            return FakeQuery(self.user)
        if model is AuditEvent:
            return FakeQuery(None)
        raise AssertionError(f"Unexpected query model: {model}")

    def get(self, model, proposal_id):
        if model is main.RemediationProposal and self.proposal:
            if self.proposal.id == proposal_id:
                return self.proposal
        return None

    def add(self, item):
        self.added.append(item)

    def commit(self):
        self.commits += 1

    def close(self):
        pass


def make_user(role="admin", is_active=True):
    return SimpleNamespace(
        username="test-operator",
        role=role,
        is_active=is_active,
    )


def make_proposal(status="approved"):
    return SimpleNamespace(
        id=17,
        status=status,
        action="delete_all_pods",
        resource_kind="Pod",
        resource_name="*",
        namespace="testing-files",
        label_selector="purpose=executor-deletion-test",
        execution_enabled=False,
    )


@pytest.fixture
def client_and_db(monkeypatch):
    monkeypatch.setattr(main, "EXECUTOR_TOKEN", "test-executor-token")
    db = FakeDB(user=make_user(), proposal=make_proposal())
    main.app.dependency_overrides[main.get_db] = lambda: db

    with TestClient(main.app) as test_client:
        yield test_client, db

    main.app.dependency_overrides.clear()


def request_execution(test_client, token="test-executor-token", **overrides):
    payload = {
        "proposal_id": 17,
        "confirmed": True,
        "requested_by": "test-operator",
    }
    payload.update(overrides)
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return test_client.post(
        "/execute/pod-deletion",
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


def test_approved_proposal_deletes_only_matching_test_pods(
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
    assert fake_core.list_call == (
        "testing-files",
        "purpose=executor-deletion-test",
    )
    assert fake_core.deleted == [
        ("executor-delete-test-1", "testing-files"),
        ("executor-delete-test-2", "testing-files"),
    ]
