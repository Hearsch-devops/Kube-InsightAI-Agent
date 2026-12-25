
from datetime import datetime, timezone

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import httpx

from app.database import (
    Base,
    ApprovalDecision,
    AuditEvent,
    Cluster,
    RemediationProposal,
    User,
    UserClusterBinding,
)
from app.services.cluster_registry import ensure_local_cluster
from app.api.remediation_routes import (
    DecisionRequest,
    decide_proposal,
    proposal_response,
)

from types import SimpleNamespace

from app.api.remediation_routes import (
    DecisionRequest,
    ExecutionRequest,
    decide_proposal,
    execute_proposal,
    proposal_response,
)

@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    with TestingSession() as session:
        ensure_local_cluster(session)
        yield session

    Base.metadata.drop_all(engine)
    engine.dispose()


def _local_cluster_id(db):
    cluster_id = db.scalar(
        select(Cluster.id).where(Cluster.connection_method == "local")
    )
    assert cluster_id is not None, "Test Local Cluster was not initialized."
    return cluster_id



def _make_bound_approver(db):
    user = User(
        username="test-approver",
        role="approver",
        is_active=True,
        password_hash="not-used-in-this-test",
    )
    db.add(user)
    db.flush()
    db.add(
        UserClusterBinding(
            user_id=user.id,
            cluster_id=_local_cluster_id(db),
            role="approver",
        )
    )
    db.commit()
    db.refresh(user)
    return user


def add_proposal(db, resource_kind, resource_name):
    proposal = RemediationProposal(
        cluster_id=_local_cluster_id(db),
        action=(
            "restart_deployment"
            if resource_kind == "Deployment"
            else "review_pod_scheduling"
        ),
        namespace="test-namespace",
        deployment=(
            resource_name if resource_kind == "Deployment" else ""
        ),
        resource_kind=resource_kind,
        resource_name=resource_name,
        reason="Automated test proposal",
        status="proposed",
        execution_enabled=False,
        requested_by="test-admin",
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal


@pytest.mark.parametrize(
    ("kind", "name", "expected_deployment"),
    [
        ("Deployment", "demo-agent", "demo-agent"),
        ("Pod", "demo-pod", None),
    ],
)
def test_proposal_response_resource_fields(
    db, kind, name, expected_deployment
):
    proposal = add_proposal(db, kind, name)

    response = proposal_response(proposal)

    assert response["resource_kind"] == kind
    assert response["resource_name"] == name
    assert response["deployment"] == expected_deployment
    assert response["execution_enabled"] is False


@pytest.mark.parametrize(
    ("decision", "expected_status", "expected_event"),
    [
        ("approve", "approved", "proposal_approved"),
        ("reject", "rejected", "proposal_rejected"),
    ],
)
@pytest.mark.parametrize(
    ("kind", "name"),
    [
        ("Deployment", "demo-agent"),
        ("Pod", "demo-pod"),
    ],
)
def test_decision_records_audit_without_execution(
    db, decision, expected_status, expected_event, kind, name
):
    proposal = add_proposal(db, kind, name)
    user = _make_bound_approver(db)

    if kind == "Deployment" and decision == "approve":
        # Phase 4 requires mandatory target_uid and two distinct same-cluster approvals.
        proposal.target_uid = "uid-demo-agent-1"
        db.commit()

        stage1 = decide_proposal(
            proposal.id,
            decision,
            DecisionRequest(comment="API behavior test"),
            db,
            user,
        )
        assert stage1["status"] == "awaiting_second_approval"
        assert stage1["execution_enabled"] is False

        second_user = User(
            username="test-approver-2",
            role="approver",
            is_active=True,
            password_hash="not-used-in-this-test",
        )
        db.add(second_user)
        db.flush()
        db.add(
            UserClusterBinding(
                user_id=second_user.id,
                cluster_id=_local_cluster_id(db),
                role="approver",
            )
        )
        db.commit()
        db.refresh(second_user)

        response = decide_proposal(
            proposal.id,
            decision,
            DecisionRequest(comment="Second approval"),
            db,
            second_user,
        )
        expected_decisions = 2
    else:
        response = decide_proposal(
            proposal.id,
            decision,
            DecisionRequest(comment="API behavior test"),
            db,
            user,
        )
        expected_decisions = 1

    assert response["status"] == expected_status
    assert response["resource_kind"] == kind
    assert response["resource_name"] == name
    assert response["execution_enabled"] is False

    saved = db.get(RemediationProposal, proposal.id)
    assert saved.status == expected_status
    assert saved.execution_enabled is False

    decisions = db.scalars(
        select(ApprovalDecision).where(
            ApprovalDecision.proposal_id == proposal.id
        )
    ).all()
    assert len(decisions) == expected_decisions
    assert decisions[0].decision == decision
    assert decisions[0].comment == "API behavior test"

    events = db.scalars(
        select(AuditEvent).where(
            AuditEvent.proposal_id == proposal.id
        )
    ).all()
    decision_events = [
        event for event in events
        if event.event_type == expected_event
    ]
    assert len(decision_events) == 1

    details = decision_events[0].details
    assert details["resource_kind"] == kind
    assert details["resource_name"] == name
    assert details["execution_enabled"] is False


def test_cannot_decide_proposal_twice(db):
    proposal = add_proposal(db, "Pod", "demo-pod")
    user = _make_bound_approver(db)

    decide_proposal(
        proposal.id, "approve", DecisionRequest(), db, user
    )

    with pytest.raises(HTTPException) as exc:
        decide_proposal(
            proposal.id, "reject", DecisionRequest(), db, user
        )

    assert exc.value.status_code == 409

def add_deletion_proposal(db, status="approved"):
    proposal = RemediationProposal(
        cluster_id=_local_cluster_id(db),
        action="delete_all_pods",
        namespace="testing-files",
        deployment="",
        resource_kind="Pod",
        resource_name="*",
        label_selector="purpose=executor-deletion-test",
        reason="Test deletion proposal",
        status=status,
        execution_enabled=False,
        requested_by="test-approver",
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal

def add_single_pod_deletion_proposal(db, status="approved"):
    proposal = RemediationProposal(
        cluster_id=_local_cluster_id(db),
        action="delete_pod",
        namespace="testing-files",
        deployment="",
        resource_kind="Pod",
        resource_name="scenario-3-crashloopbackoff",
        label_selector=None,
        reason="Test single-Pod deletion proposal",
        status=status,
        execution_enabled=False,
        requested_by="test-approver",
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal

def add_deployment_deletion_proposal(db, status="approved"):
    proposal = RemediationProposal(
        cluster_id=_local_cluster_id(db),
        action="delete_deployment",
        namespace="testing-files",
        deployment="executor-deployment-test",
        resource_kind="Deployment",
        resource_name="executor-deployment-test",
        label_selector=None,
        reason="Test Deployment deletion proposal",
        status=status,
        execution_enabled=False,
        requested_by="test-approver",
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal

def test_execution_requires_approved_proposal(db):
    proposal = add_deletion_proposal(db, status="proposed")

    user = _make_bound_approver(db)

    with pytest.raises(HTTPException) as exc:
        execute_proposal(
            proposal.id,
            ExecutionRequest(confirmed=True),
            db,
            user,
            "test-user-jwt",
        )

    assert exc.value.status_code == 409


def test_execution_requires_confirmation(db):
    proposal = add_deletion_proposal(db)

    user = _make_bound_approver(db)

    with pytest.raises(HTTPException) as exc:
        execute_proposal(
            proposal.id,
            ExecutionRequest(confirmed=False),
            db,
            user,
            "test-user-jwt",
        )

    assert exc.value.status_code == 400


def test_execution_rejects_unsupported_action(db):
    proposal = add_proposal(db, "Deployment", "demo-agent")
    proposal.action = "unsupported_legacy_action"
    proposal.status = "approved"
    db.commit()

    user = _make_bound_approver(db)

    with pytest.raises(HTTPException) as exc:
        execute_proposal(
            proposal.id,
            ExecutionRequest(confirmed=True),
            db,
            user,
            "test-user-jwt",
        )

    assert exc.value.status_code == 400

# Agent-to-Executor forwarding
def test_execution_forwards_request_to_executor(db, monkeypatch):
    proposal = add_deletion_proposal(db)

    user = _make_bound_approver(db)

    monkeypatch.setenv(
        "EXECUTOR_URL",
        "http://kube-insightaiv2-executor:8001",
    )
    monkeypatch.setenv("EXECUTOR_TOKEN", "test-executor-token")

    captured = {}

    def fake_post(url, headers, json, timeout):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        captured["timeout"] = timeout

        return SimpleNamespace(
            is_error=False,
            json=lambda: {
                "status": "succeeded",
                "proposal_id": proposal.id,
                "deleted_count": 2,
                "deleted_pods": ["pod-a", "pod-b"],
            },
        )

    monkeypatch.setattr(
        "app.api.remediation_routes.httpx.post",
        fake_post,
    )

    result = execute_proposal(
        proposal.id,
        ExecutionRequest(confirmed=True),
        db,
        user,
        "original-user-jwt",
    )

    assert result["status"] == "succeeded"
    assert result["deleted_count"] == 2

    assert captured["url"] == (
        "http://kube-insightaiv2-executor:8001/execute/pod-deletion"
    )
    assert captured["headers"]["Authorization"] == (
        "Bearer test-executor-token"
    )
    assert captured["headers"]["X-Authenticated-User-Token"] == (
        "original-user-jwt"
    )
    assert captured["json"] == {
        "proposal_id": proposal.id,
        "confirmed": True,
    }

def test_single_pod_execution_forwards_request_to_executor(
    db, monkeypatch
):
    proposal = add_single_pod_deletion_proposal(db)

    user = _make_bound_approver(db)

    monkeypatch.setenv("EXECUTOR_URL", "http://executor:8001")
    monkeypatch.setenv("EXECUTOR_TOKEN", "test-executor-token")

    captured = {}

    def fake_post(url, headers, json, timeout):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json

        return SimpleNamespace(
            is_error=False,
            json=lambda: {
                "status": "succeeded",
                "proposal_id": proposal.id,
                "action": "delete_pod",
                "namespace": "testing-files",
                "resource_name": "scenario-3-crashloopbackoff",
                "deleted_count": 1,
                "deleted_pods": ["scenario-3-crashloopbackoff"],
            },
        )

    monkeypatch.setattr(
        "app.api.remediation_routes.httpx.post",
        fake_post,
    )

    result = execute_proposal(
        proposal.id,
        ExecutionRequest(confirmed=True),
        db,
        user,
        "original-user-jwt",
    )

    assert result["status"] == "succeeded"
    assert result["action"] == "delete_pod"
    assert result["deleted_count"] == 1

    assert captured["url"] == (
        "http://executor:8001/execute/pod-deletion"
    )
    assert captured["json"] == {
        "proposal_id": proposal.id,
        "confirmed": True,
    }
    assert captured["headers"]["X-Authenticated-User-Token"] == (
        "original-user-jwt"
    )

def test_deployment_execution_forwards_request_to_executor(
    db, monkeypatch
):
    proposal = add_deployment_deletion_proposal(db)

    user = _make_bound_approver(db)

    monkeypatch.setenv("EXECUTOR_URL", "http://executor:8001")
    monkeypatch.setenv("EXECUTOR_TOKEN", "test-executor-token")

    captured = {}

    def fake_post(url, headers, json, timeout):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json

        return SimpleNamespace(
            is_error=False,
            json=lambda: {
                "status": "succeeded",
                "proposal_id": proposal.id,
                "action": "delete_deployment",
                "namespace": "testing-files",
                "resource_name": "executor-deployment-test",
                "deleted_deployment": "executor-deployment-test",
            },
        )

    monkeypatch.setattr(
        "app.api.remediation_routes.httpx.post",
        fake_post,
    )

    result = execute_proposal(
        proposal.id,
        ExecutionRequest(confirmed=True),
        db,
        user,
        "original-user-jwt",
    )

    assert result["status"] == "succeeded"
    assert result["action"] == "delete_deployment"
    assert result["deleted_deployment"] == "executor-deployment-test"

    assert captured["url"] == (
        "http://executor:8001/execute/deployment-deletion"
    )
    assert captured["json"] == {
        "proposal_id": proposal.id,
        "confirmed": True,
    }
    assert captured["headers"]["Authorization"] == (
        "Bearer test-executor-token"
    )
    assert captured["headers"]["X-Authenticated-User-Token"] == (
        "original-user-jwt"
    )

# Missing Executor configuration
def test_execution_fails_when_executor_config_missing(db, monkeypatch):
    proposal = add_deletion_proposal(db)
    user = _make_bound_approver(db)

    monkeypatch.delenv("EXECUTOR_URL", raising=False)
    monkeypatch.delenv("EXECUTOR_TOKEN", raising=False)

    with pytest.raises(HTTPException) as exc:
        execute_proposal(
            proposal.id,
            ExecutionRequest(confirmed=True),
            db,
            user,
            "original-user-jwt",
        )

    assert exc.value.status_code == 503

# Executor service unavailable
def test_execution_handles_executor_unavailable(db, monkeypatch):
    proposal = add_deletion_proposal(db)
    user = _make_bound_approver(db)

    monkeypatch.setenv("EXECUTOR_URL", "http://executor:8001")
    monkeypatch.setenv("EXECUTOR_TOKEN", "test-token")

    def failed_post(*args, **kwargs):
        raise httpx.ConnectError("Connection refused")

    monkeypatch.setattr(
        "app.api.remediation_routes.httpx.post",
        failed_post,
    )

    with pytest.raises(HTTPException) as exc:
        execute_proposal(
            proposal.id,
            ExecutionRequest(confirmed=True),
            db,
            user,
            "original-user-jwt",
        )

    assert exc.value.status_code == 503

# Executor rejects the request
def test_execution_propagates_executor_rejection(db, monkeypatch):
    proposal = add_deletion_proposal(db)
    user = _make_bound_approver(db)

    monkeypatch.setenv("EXECUTOR_URL", "http://executor:8001")
    monkeypatch.setenv("EXECUTOR_TOKEN", "test-token")

    def rejected_post(*args, **kwargs):
        return SimpleNamespace(
            is_error=True,
            status_code=409,
            json=lambda: {
                "detail": "Proposal has already been claimed."
            },
        )

    monkeypatch.setattr(
        "app.api.remediation_routes.httpx.post",
        rejected_post,
    )

    with pytest.raises(HTTPException) as exc:
        execute_proposal(
            proposal.id,
            ExecutionRequest(confirmed=True),
            db,
            user,
            "original-user-jwt",
        )

    assert exc.value.status_code == 409
    assert exc.value.detail == "Proposal has already been claimed."

