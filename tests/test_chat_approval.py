
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import get_current_user, oauth2_scheme
from app.database import (
    Base,
    User,
    RemediationProposal,
    ApprovalDecision,
    AuditEvent,
    Cluster,
    UserClusterBinding,
)
from app.services.cluster_registry import ensure_local_cluster
from sqlalchemy import select
from app.main import app
from app.api.routes import SessionLocal


@pytest.fixture
def chat_client(monkeypatch):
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

    db = TestingSession()
    ensure_local_cluster(db)
    local_cluster_id = db.scalar(
        select(Cluster.id).where(Cluster.connection_method == "local")
    )
    if local_cluster_id is None:
        raise RuntimeError("Test Local Cluster was not initialized.")

    approver = User(
        username="test-approver",
        password_hash="test-hash",
        role="approver",
    )
    db.add(approver)
    db.flush()
    db.add(
        UserClusterBinding(
            user_id=approver.id,
            cluster_id=local_cluster_id,
            role="approver",
        )
    )
    db.commit()
    db.refresh(approver)

    app.dependency_overrides[get_current_user] = lambda: approver
    app.dependency_overrides[oauth2_scheme] = lambda: "test-token"
    monkeypatch.setattr(
        "app.api.routes.SessionLocal",
        TestingSession,
    )

    with TestClient(app) as client:
        yield client, db, approver, local_cluster_id

    app.dependency_overrides.clear()
    db.close()
    Base.metadata.drop_all(engine)
    engine.dispose()


def add_pending_proposal(
    db,
    cluster_id,
    requested_by="another-user",
):
    proposal = RemediationProposal(
        cluster_id=cluster_id,
        action="delete_pod",
        namespace="testing-files",
        deployment="",
        resource_kind="Pod",
        resource_name="scenario-3-crashloopbackoff",
        label_selector=None,
        reason="Test proposal",
        status="proposed",
        execution_enabled=False,
        requested_by=requested_by,
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return proposal


def test_approver_can_approve_another_users_proposal(chat_client):
    client, db, approver, local_cluster_id = chat_client
    proposal = add_pending_proposal(db, local_cluster_id)

    response = client.post(
        "/api/chat",
        json={"message": "approve"},
    )

    assert response.status_code == 200
    assert response.json()["route"] == "approval"
    assert str(proposal.id) in response.json()["response"]
    assert "Execution has not started" in response.json()["response"]

    db.refresh(proposal)
    assert proposal.status == "approved"
    assert proposal.execution_enabled is False

    decision = db.query(ApprovalDecision).one()
    assert decision.proposal_id == proposal.id
    assert decision.decided_by == approver.username
    assert decision.decision == "approve"

    audit = db.query(AuditEvent).one()
    assert audit.event_type == "proposal_approved"
    assert audit.actor == approver.username


def test_approve_requires_approver_role(chat_client):
    client, db, approver, local_cluster_id = chat_client
    approver.role = "user"
    db.commit()

    add_pending_proposal(db, local_cluster_id)

    response = client.post(
        "/api/chat",
        json={"message": "approve"},
    )

    assert response.status_code == 403


def test_approve_reports_no_pending_proposals(chat_client):
    client, _, _, _ = chat_client

    response = client.post(
        "/api/chat",
        json={"message": "approve"},
    )

    assert response.status_code == 200
    assert response.json()["route"] == "approval"
    assert "no matching pending" in response.json()["response"].lower()


def test_approve_requires_id_when_multiple_proposals_are_pending(chat_client):
    client, db, _, local_cluster_id = chat_client

    first = add_pending_proposal(db, local_cluster_id)
    second = add_pending_proposal(db, local_cluster_id)

    response = client.post(
        "/api/chat",
        json={"message": "approve"},
    )

    assert response.status_code == 200
    assert response.json()["route"] == "approval"
    assert str(first.id) in response.json()["response"]
    assert str(second.id) in response.json()["response"]

    db.refresh(first)
    db.refresh(second)
    assert first.status == "proposed"
    assert second.status == "proposed"


def test_approve_by_id_selects_requested_proposal(chat_client):
    client, db, _, local_cluster_id = chat_client

    first = add_pending_proposal(db, local_cluster_id)
    second = add_pending_proposal(db, local_cluster_id)

    response = client.post(
        "/api/chat",
        json={"message": f"approve {second.id}"},
    )

    assert response.status_code == 200
    assert str(second.id) in response.json()["response"]

    db.refresh(first)
    db.refresh(second)
    assert first.status == "proposed"
    assert second.status == "approved"
    assert second.execution_enabled is False
