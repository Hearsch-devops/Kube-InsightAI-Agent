"""Unit tests for token_version revocation (#3) and blast-radius controls (#4)."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.auth import create_access_token, get_current_user
from app.database import Base, RemediationProposal, User
from app.services.blast_radius import (
    enforce_approval_ttl,
    enforce_deletion_rate_limit,
    verify_target_uid,
)


def _make_db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def test_token_version_invalidates_old_jwt(monkeypatch):
    monkeypatch.setenv("AUTH_SECRET_KEY", "x" * 40)
    db = _make_db()
    user = User(username="alice", password_hash="h", role="user", is_active=True, token_version=1)
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(user)
    assert get_current_user(token=token, db=db).id == user.id

    # Simulate password reset / role change / logout bumping token_version
    user.token_version = 2
    db.commit()

    with pytest.raises(HTTPException) as exc:
        get_current_user(token=token, db=db)
    assert exc.value.status_code == 401


def test_approval_ttl_blocks_stale_proposal(monkeypatch):
    monkeypatch.setenv("APPROVAL_TTL_MINUTES", "15")
    now = datetime.now(timezone.utc)
    stale = SimpleNamespace(
        first_approved_at=now - timedelta(minutes=20),
        second_approved_at=None,
    )
    with pytest.raises(HTTPException) as exc:
        enforce_approval_ttl(stale, now=now)
    assert exc.value.status_code == 409

    fresh = SimpleNamespace(
        first_approved_at=now - timedelta(minutes=5),
        second_approved_at=None,
    )
    enforce_approval_ttl(fresh, now=now)


def test_deletion_rate_limit_blocks_burst(monkeypatch):
    monkeypatch.setenv("DELETION_RATE_LIMIT_MAX", "2")
    monkeypatch.setenv("DELETION_RATE_LIMIT_WINDOW_MINUTES", "10")
    db = _make_db()
    now = datetime.now(timezone.utc)
    cid = uuid.uuid4()

    for i in range(2):
        db.add(
            RemediationProposal(
                cluster_id=cid,
                action="delete_pod",
                namespace="payments",
                resource_kind="Pod",
                resource_name=f"pod-{i}",
                reason="test",
                status="approved",
                execution_status="succeeded",
                first_approved_at=now - timedelta(minutes=2),
                created_at=now - timedelta(minutes=2),
            )
        )
    target = RemediationProposal(
        cluster_id=cid,
        action="delete_pod",
        namespace="payments",
        resource_kind="Pod",
        resource_name="pod-3",
        reason="test",
        status="approved",
        execution_status="not_started",
        first_approved_at=now,
        created_at=now,
    )
    db.add(target)
    db.commit()
    db.refresh(target)

    with pytest.raises(HTTPException) as exc:
        enforce_deletion_rate_limit(db, target, now=now)
    assert exc.value.status_code == 429


def test_verify_target_uid_blocks_mismatch():
    prop = SimpleNamespace(target_uid="uid-old")
    verify_target_uid(prop, "uid-old")
    with pytest.raises(HTTPException) as exc:
        verify_target_uid(prop, "uid-new")
    assert exc.value.status_code == 409
