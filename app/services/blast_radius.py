"""Shared approval TTL, deletion rate-limit, and target-UID controls."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import RemediationProposal

DELETION_ACTIONS = ("delete_all_pods", "delete_pod", "delete_deployment")


def _positive_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return val if val > 0 else default


def get_approval_ttl_minutes() -> int:
    return _positive_int_env("APPROVAL_TTL_MINUTES", 15)


def get_deletion_rate_limit_max() -> int:
    return _positive_int_env("DELETION_RATE_LIMIT_MAX", 3)


def get_deletion_rate_limit_window_minutes() -> int:
    return _positive_int_env("DELETION_RATE_LIMIT_WINDOW_MINUTES", 10)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_proposal_approved_at(proposal: RemediationProposal) -> datetime | None:
    """Return the final approval timestamp for a proposal, if present."""
    return _as_utc(
        getattr(proposal, "second_approved_at", None)
        or getattr(proposal, "first_approved_at", None)
    )


def enforce_approval_ttl(
    proposal: RemediationProposal,
    now: datetime | None = None,
) -> None:
    """Reject stale approved proposals before execution dispatch."""
    approved_at = get_proposal_approved_at(proposal)
    if approved_at is None:
        return  # Legacy rows approved before timestamp tracking.

    ttl_minutes = get_approval_ttl_minutes()
    current = _as_utc(now) or datetime.now(timezone.utc)
    age = current - approved_at
    if age > timedelta(minutes=ttl_minutes):
        raise HTTPException(
            status_code=409,
            detail=(
                f"Approval expired after {ttl_minutes} minutes. "
                "Please create and approve a new proposal."
            ),
        )


def enforce_deletion_rate_limit(
    db: Session,
    proposal: RemediationProposal,
    now: datetime | None = None,
) -> None:
    """Limit destructive deletions per cluster and namespace in a rolling window."""
    if proposal.action not in DELETION_ACTIONS:
        return

    max_deletions = get_deletion_rate_limit_max()
    window_minutes = get_deletion_rate_limit_window_minutes()
    current = _as_utc(now) or datetime.now(timezone.utc)
    cutoff = current - timedelta(minutes=window_minutes)

    stmt = select(RemediationProposal.id).where(
        RemediationProposal.namespace == proposal.namespace,
        RemediationProposal.action.in_(DELETION_ACTIONS),
        RemediationProposal.execution_status.in_(("running", "succeeded")),
        RemediationProposal.id != proposal.id,
        or_(
            RemediationProposal.second_approved_at >= cutoff,
            RemediationProposal.first_approved_at >= cutoff,
            RemediationProposal.created_at >= cutoff,
        ),
    )
    if proposal.cluster_id is not None:
        stmt = stmt.where(RemediationProposal.cluster_id == proposal.cluster_id)
    else:
        stmt = stmt.where(RemediationProposal.cluster_id.is_(None))

    recent_count = len(db.scalars(stmt).all())
    if recent_count >= max_deletions:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Deletion rate limit reached for namespace '{proposal.namespace}' "
                f"({max_deletions} per {window_minutes} minutes). Try again later."
            ),
        )


def verify_target_uid(
    proposal: RemediationProposal,
    live_uid: str | None,
) -> None:
    """Abort deletion if the live Kubernetes object UID differs from proposal."""
    expected = (getattr(proposal, "target_uid", None) or "").strip()
    if not expected:
        return
    actual = (live_uid or "").strip()
    if actual != expected:
        raise HTTPException(
            status_code=409,
            detail=(
                "Target resource UID changed since proposal creation. "
                "Aborting deletion to prevent removing a recreated resource."
            ),
        )
