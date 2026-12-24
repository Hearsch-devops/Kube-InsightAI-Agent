"""Deterministic incident knowledge promotion and lifecycle service (Batch 5 Phase 5E).

Key invariants:
- Remediation execution success alone NEVER makes an incident eligible for
  `verified_outcome` or positive recommendation reuse.
- `llm_classified` hypotheses alone NEVER become `verified_outcome`.
- Retracted incidents are never eligible for promotion.
- Active promotion requires explicit `approver` or `admin` role AND same-cluster
  authorization via `get_cluster()`.
- Every state mutation emits a transactional `AuditEvent` with `cluster_id`.
- Partial unique index `uq_inc_kn_active_promoted` ensures at most one active
  `promoted` record per `(cluster_id, incident_id, policy_version)`.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import (
    AuditEvent,
    Incident,
    IncidentKnowledgeRecord,
    IncidentRemediation,
    ResolutionVerification,
    User,
)
from app.langgraph.incident_memory import redact_text
from app.monitoring.incident_metrics import KNOWLEDGE_TRANSITIONS_TOTAL
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    get_cluster,
    get_user_cluster_role,
)

logger = logging.getLogger(__name__)

POLICY_VERSION = "kp_v1"
KNOWLEDGE_TIERS = (
    "historical_only",
    "provisional",
    "evidence_supported",
    "verified_outcome",
)
KNOWLEDGE_STATUSES = (
    "not_eligible",
    "eligible",
    "promoted",
    "stale",
    "superseded",
    "retracted",
)
DEFAULT_METADATA_TTL_DAYS = 90
MIN_CLEAN_STREAK_FOR_VERIFIED = 2


class KnowledgeError(Exception):
    """Base error for incident knowledge lifecycle operations."""


class KnowledgeNotFoundError(KnowledgeError):
    """Raised when an incident or knowledge record does not exist in the cluster."""


class KnowledgePermissionError(KnowledgeError):
    """Raised when the caller lacks required governance role or cluster access."""


class KnowledgeEligibilityError(KnowledgeError):
    """Raised when an incident does not meet deterministic promotion rules."""


class KnowledgeConflictError(KnowledgeError):
    """Raised on concurrent promotion or invalid state transition."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_uuid(value: uuid.UUID | str, *, label: str = "id") -> uuid.UUID:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise KnowledgeNotFoundError(f"Invalid {label}.") from exc


def _require_governance_role(user: User, db: Session, cluster_id: uuid.UUID | str):
    try:
        cluster = get_cluster(db, str(cluster_id), user)
    except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
        raise KnowledgePermissionError("Cluster access denied.") from exc
    if get_user_cluster_role(db, user, cluster.id) not in ("approver", "admin"):
        raise KnowledgePermissionError(
            "Only approvers and admins assigned to this cluster can perform incident knowledge governance actions."
        )
    return cluster


def _require_read_cluster(user: User, db: Session, cluster_id: uuid.UUID | str):
    try:
        return get_cluster(db, str(cluster_id), user)
    except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
        raise KnowledgeNotFoundError("Incident not found.") from exc


def _serialize_knowledge_record(rec: IncidentKnowledgeRecord) -> dict[str, Any]:
    return {
        "id": str(rec.id),
        "cluster_id": str(rec.cluster_id),
        "incident_id": str(rec.incident_id),
        "source_investigation_id": (
            str(rec.source_investigation_id) if rec.source_investigation_id else None
        ),
        "remediation_proposal_id": rec.remediation_proposal_id,
        "verification_ids": list(rec.verification_ids_json or []),
        "knowledge_tier": rec.knowledge_tier,
        "knowledge_status": rec.knowledge_status,
        "rca_provenance": rec.rca_provenance,
        "outcome_classification": rec.outcome_classification,
        "fingerprint_version": rec.fingerprint_version,
        "fingerprint": rec.fingerprint,
        "policy_version": rec.policy_version,
        "kubernetes_version": rec.kubernetes_version,
        "summary_redacted": rec.summary_redacted,
        "evidence_refs": list(rec.evidence_refs_json or []),
        "warning_notes": list(rec.warning_notes or []),
        "positive_recommendation_allowed": bool(rec.positive_recommendation_allowed),
        "promoted_by": rec.promoted_by,
        "superseded_by_id": str(rec.superseded_by_id) if rec.superseded_by_id else None,
        "retracted_by": rec.retracted_by,
        "retraction_reason": rec.retraction_reason,
        "metadata_expires_at": (
            rec.metadata_expires_at.isoformat() if rec.metadata_expires_at else None
        ),
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
        "promoted_at": rec.promoted_at.isoformat() if rec.promoted_at else None,
    }


def evaluate_knowledge_eligibility(
    db: Session,
    *,
    incident_id: uuid.UUID | str,
    cluster_id: uuid.UUID | str,
    policy_version: str = POLICY_VERSION,
) -> dict[str, Any]:
    """Deterministically evaluate whether an incident qualifies for knowledge promotion.

    Returns a pure evaluation dict without mutating database state.
    """
    inc_uuid = _as_uuid(incident_id, label="incident_id")
    cid_uuid = _as_uuid(cluster_id, label="cluster_id")

    incident = (
        db.query(Incident)
        .filter(Incident.id == inc_uuid, Incident.cluster_id == cid_uuid)
        .first()
    )
    if incident is None:
        raise KnowledgeNotFoundError("Incident not found.")

    verifications = (
        db.query(ResolutionVerification)
        .filter(
            ResolutionVerification.incident_id == inc_uuid,
            ResolutionVerification.cluster_id == cid_uuid,
        )
        .order_by(ResolutionVerification.completed_at.desc())
        .all()
    )
    remediations = (
        db.query(IncidentRemediation)
        .filter(
            IncidentRemediation.incident_id == inc_uuid,
            IncidentRemediation.cluster_id == cid_uuid,
        )
        .all()
    )

    eligibility_reasons: list[str] = []
    blocking_reasons: list[str] = []
    warning_notes: list[str] = []
    verification_ids: list[str] = []
    evidence_refs: list[str] = []

    for v in verifications:
        verification_ids.append(str(v.id))
        for chk in (v.checks_json or []):
            if isinstance(chk, dict):
                ref = chk.get("evidence_ref")
                if isinstance(ref, str) and ref and ref not in evidence_refs:
                    evidence_refs.append(ref)

    if incident.retracted_at is not None:
        blocking_reasons.append("Incident is retracted and cannot be promoted.")
        return {
            "incident_id": str(inc_uuid),
            "cluster_id": str(cid_uuid),
            "policy_version": policy_version,
            "eligible": False,
            "knowledge_tier": "historical_only",
            "knowledge_status": "retracted",
            "outcome_classification": "retracted",
            "positive_recommendation_allowed": False,
            "rca_provenance": incident.rca_provenance,
            "verification_status": incident.verification_status,
            "clean_run_streak": incident.clean_run_streak,
            "verification_ids": verification_ids,
            "evidence_refs": evidence_refs,
            "eligibility_reasons": eligibility_reasons,
            "blocking_reasons": blocking_reasons,
            "warning_notes": warning_notes,
        }

    # Evaluate independent verification outcome.
    recovered_verifications = [
        v for v in verifications if v.run_status == "recovered"
    ]
    failed_or_unresolved = [
        v for v in verifications if v.run_status in ("unresolved", "partially_recovered")
    ]

    if failed_or_unresolved and not recovered_verifications:
        warning_notes.append(
            "Prior verification recorded unresolved or partially recovered symptoms."
        )

    if incident.lifecycle_status == "reopened":
        warning_notes.append(
            "Incident was reopened after an earlier resolution attempt."
        )

    has_proven_recovery = (
        incident.verification_status == "recovered"
        and incident.clean_run_streak >= MIN_CLEAN_STREAK_FOR_VERIFIED
        and len(recovered_verifications) >= 1
    )
    has_operator_confirmation = (
        incident.rca_provenance == "operator_confirmed"
        or incident.operator_confirmed_at is not None
    )
    has_reference_validation = incident.rca_provenance in (
        "reference_validated",
        "operator_confirmed",
        "semantically_verified",
    )

    if has_proven_recovery and has_operator_confirmation:
        tier = "verified_outcome"
        status = "eligible"
        outcome = "verified_recovered"
        positive_allowed = True
        eligibility_reasons.append(
            f"Independent verification achieved clean_run_streak={incident.clean_run_streak} "
            f"with recovered status and operator confirmation."
        )
    elif has_proven_recovery and has_reference_validation:
        tier = "evidence_supported"
        status = "eligible"
        outcome = "evidence_supported_recovery"
        positive_allowed = False
        eligibility_reasons.append(
            f"Independent verification achieved clean_run_streak={incident.clean_run_streak} "
            "with reference-validated RCA; operator confirmation required for verified_outcome."
        )
        warning_notes.append(
            "Operator confirmation is missing; positive recommendation reuse remains disabled."
        )
    elif verifications or has_reference_validation:
        tier = "provisional"
        status = "not_eligible"
        outcome = "provisional_unverified"
        positive_allowed = False
        if not has_proven_recovery:
            blocking_reasons.append(
                f"Independent verification has not reached recovered with "
                f"clean_run_streak >= {MIN_CLEAN_STREAK_FOR_VERIFIED} "
                f"(current: status={incident.verification_status}, streak={incident.clean_run_streak})."
            )
        if not has_reference_validation:
            blocking_reasons.append(
                f"RCA provenance '{incident.rca_provenance}' is insufficient for promotion."
            )
    else:
        tier = "historical_only"
        status = "not_eligible"
        outcome = "unverified_history"
        positive_allowed = False
        blocking_reasons.append(
            "No independent verification runs or validated RCA provenance recorded."
        )

    if remediations and not has_proven_recovery:
        warning_notes.append(
            "Remediation linkage exists, but execution success never qualifies as recovery proof."
        )

    return {
        "incident_id": str(inc_uuid),
        "cluster_id": str(cid_uuid),
        "policy_version": policy_version,
        "eligible": status == "eligible",
        "knowledge_tier": tier,
        "knowledge_status": status,
        "outcome_classification": outcome,
        "positive_recommendation_allowed": positive_allowed,
        "rca_provenance": incident.rca_provenance,
        "verification_status": incident.verification_status,
        "clean_run_streak": incident.clean_run_streak,
        "verification_ids": verification_ids,
        "evidence_refs": evidence_refs,
        "eligibility_reasons": eligibility_reasons,
        "blocking_reasons": blocking_reasons,
        "warning_notes": warning_notes,
    }


def promote_knowledge(
    db: Session,
    *,
    incident_id: uuid.UUID | str,
    cluster_id: uuid.UUID | str,
    current_user: User,
    summary_override: str | None = None,
    source_investigation_id: uuid.UUID | str | None = None,
    remediation_proposal_id: int | None = None,
    policy_version: str = POLICY_VERSION,
    metadata_ttl_days: int = DEFAULT_METADATA_TTL_DAYS,
) -> dict[str, Any]:
    """Promote an eligible incident into an auditable knowledge record."""
    cluster = _require_governance_role(current_user, db, cluster_id)
    inc_uuid = _as_uuid(incident_id, label="incident_id")
    src_inv_uuid = (
        _as_uuid(source_investigation_id, label="source_investigation_id")
        if source_investigation_id
        else None
    )

    incident = (
        db.query(Incident)
        .filter(Incident.id == inc_uuid, Incident.cluster_id == cluster.id)
        .with_for_update()
        .first()
    )
    if incident is None:
        raise KnowledgeNotFoundError("Incident not found.")

    eval_result = evaluate_knowledge_eligibility(
        db,
        incident_id=inc_uuid,
        cluster_id=cluster.id,
        policy_version=policy_version,
    )
    if not eval_result["eligible"]:
        reasons = "; ".join(eval_result["blocking_reasons"]) or "Not eligible for promotion."
        raise KnowledgeEligibilityError(reasons)

    # Check if an active promoted record already exists for this (cluster, incident, policy).
    existing_active = (
        db.query(IncidentKnowledgeRecord)
        .filter(
            IncidentKnowledgeRecord.cluster_id == cluster.id,
            IncidentKnowledgeRecord.incident_id == inc_uuid,
            IncidentKnowledgeRecord.policy_version == policy_version,
            IncidentKnowledgeRecord.knowledge_status == "promoted",
        )
        .with_for_update()
        .first()
    )
    if existing_active is not None:
        raise KnowledgeConflictError(
            "An active promoted knowledge record already exists for this incident and policy version. "
            "Use supersede to replace it."
        )

    now = _utc_now()
    summary_text = redact_text(
        summary_override if summary_override is not None else incident.summary_redacted
    )
    record = IncidentKnowledgeRecord(
        cluster_id=cluster.id,
        incident_id=inc_uuid,
        source_investigation_id=src_inv_uuid,
        remediation_proposal_id=remediation_proposal_id,
        verification_ids_json=eval_result["verification_ids"],
        knowledge_tier=eval_result["knowledge_tier"],
        knowledge_status="promoted",
        rca_provenance=incident.rca_provenance,
        outcome_classification=eval_result["outcome_classification"],
        fingerprint_version=incident.fingerprint_version,
        fingerprint=incident.dedup_fingerprint,
        policy_version=policy_version,
        kubernetes_version=incident.kubernetes_version,
        summary_redacted=summary_text,
        evidence_refs_json=eval_result["evidence_refs"],
        warning_notes=eval_result["warning_notes"],
        positive_recommendation_allowed=eval_result["positive_recommendation_allowed"],
        promoted_by=current_user.id,
        metadata_expires_at=now + timedelta(days=max(1, metadata_ttl_days)),
        promoted_at=now,
    )
    db.add(record)

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise KnowledgeConflictError(
            "Concurrent knowledge promotion conflict detected."
        ) from exc

    db.add(
        AuditEvent(
            cluster_id=cluster.id,
            event_type="incident_knowledge_promoted",
            actor=current_user.username,
            details={
                "incident_id": str(inc_uuid),
                "knowledge_record_id": str(record.id),
                "knowledge_tier": record.knowledge_tier,
                "policy_version": policy_version,
                "positive_recommendation_allowed": record.positive_recommendation_allowed,
            },
        )
    )
    db.commit()
    db.refresh(record)
    KNOWLEDGE_TRANSITIONS_TOTAL.labels(transition="promoted").inc()
    return _serialize_knowledge_record(record)


def mark_knowledge_stale(
    db: Session,
    *,
    record_id: uuid.UUID | str,
    cluster_id: uuid.UUID | str,
    current_user: User,
    reason: str = "Marked stale due to cluster or workload drift.",
) -> dict[str, Any]:
    """Mark an existing knowledge record stale without deleting audit history."""
    cluster = _require_governance_role(current_user, db, cluster_id)
    rec_uuid = _as_uuid(record_id, label="record_id")

    record = (
        db.query(IncidentKnowledgeRecord)
        .filter(
            IncidentKnowledgeRecord.id == rec_uuid,
            IncidentKnowledgeRecord.cluster_id == cluster.id,
        )
        .with_for_update()
        .first()
    )
    if record is None:
        raise KnowledgeNotFoundError("Knowledge record not found.")
    if record.knowledge_status in ("retracted", "superseded"):
        raise KnowledgeConflictError(
            f"Cannot mark a '{record.knowledge_status}' knowledge record stale."
        )

    record.knowledge_status = "stale"
    record.positive_recommendation_allowed = False
    warnings = list(record.warning_notes or [])
    clean_reason = redact_text(reason)[:400]
    warnings.append(f"Stale: {clean_reason}")
    record.warning_notes = warnings

    db.add(
        AuditEvent(
            cluster_id=cluster.id,
            event_type="incident_knowledge_stale",
            actor=current_user.username,
            details={
                "incident_id": str(record.incident_id),
                "knowledge_record_id": str(record.id),
                "reason": clean_reason,
            },
        )
    )
    db.commit()
    db.refresh(record)
    return _serialize_knowledge_record(record)


def supersede_knowledge(
    db: Session,
    *,
    record_id: uuid.UUID | str,
    cluster_id: uuid.UUID | str,
    current_user: User,
    summary_override: str | None = None,
    metadata_ttl_days: int = DEFAULT_METADATA_TTL_DAYS,
) -> dict[str, Any]:
    """Atomically supersede an active promoted record with a newly evaluated promotion."""
    cluster = _require_governance_role(current_user, db, cluster_id)
    rec_uuid = _as_uuid(record_id, label="record_id")

    old_rec = (
        db.query(IncidentKnowledgeRecord)
        .filter(
            IncidentKnowledgeRecord.id == rec_uuid,
            IncidentKnowledgeRecord.cluster_id == cluster.id,
        )
        .with_for_update()
        .first()
    )
    if old_rec is None:
        raise KnowledgeNotFoundError("Knowledge record not found.")
    if old_rec.knowledge_status == "retracted":
        raise KnowledgeConflictError("Cannot supersede a retracted knowledge record.")

    incident = (
        db.query(Incident)
        .filter(
            Incident.id == old_rec.incident_id,
            Incident.cluster_id == cluster.id,
        )
        .with_for_update()
        .first()
    )
    if incident is None:
        raise KnowledgeNotFoundError("Incident not found.")

    eval_result = evaluate_knowledge_eligibility(
        db,
        incident_id=incident.id,
        cluster_id=cluster.id,
        policy_version=old_rec.policy_version,
    )
    if not eval_result["eligible"]:
        reasons = "; ".join(eval_result["blocking_reasons"]) or "Not eligible for promotion."
        raise KnowledgeEligibilityError(reasons)

    # Demote the old record first so the partial unique index stays satisfied.
    old_rec.knowledge_status = "superseded"
    old_rec.positive_recommendation_allowed = False
    db.flush()

    now = _utc_now()
    summary_text = redact_text(
        summary_override if summary_override is not None else incident.summary_redacted
    )
    new_rec = IncidentKnowledgeRecord(
        cluster_id=cluster.id,
        incident_id=incident.id,
        source_investigation_id=old_rec.source_investigation_id,
        remediation_proposal_id=old_rec.remediation_proposal_id,
        verification_ids_json=eval_result["verification_ids"],
        knowledge_tier=eval_result["knowledge_tier"],
        knowledge_status="promoted",
        rca_provenance=incident.rca_provenance,
        outcome_classification=eval_result["outcome_classification"],
        fingerprint_version=incident.fingerprint_version,
        fingerprint=incident.dedup_fingerprint,
        policy_version=old_rec.policy_version,
        kubernetes_version=incident.kubernetes_version,
        summary_redacted=summary_text,
        evidence_refs_json=eval_result["evidence_refs"],
        warning_notes=eval_result["warning_notes"],
        positive_recommendation_allowed=eval_result["positive_recommendation_allowed"],
        promoted_by=current_user.id,
        metadata_expires_at=now + timedelta(days=max(1, metadata_ttl_days)),
        promoted_at=now,
    )
    db.add(new_rec)
    db.flush()

    old_rec.superseded_by_id = new_rec.id
    db.add(
        AuditEvent(
            cluster_id=cluster.id,
            event_type="incident_knowledge_superseded",
            actor=current_user.username,
            details={
                "incident_id": str(incident.id),
                "superseded_record_id": str(old_rec.id),
                "new_record_id": str(new_rec.id),
                "knowledge_tier": new_rec.knowledge_tier,
            },
        )
    )
    db.commit()
    db.refresh(new_rec)
    KNOWLEDGE_TRANSITIONS_TOTAL.labels(transition="superseded").inc()
    return _serialize_knowledge_record(new_rec)


def retract_knowledge(
    db: Session,
    *,
    record_id: uuid.UUID | str,
    cluster_id: uuid.UUID | str,
    current_user: User,
    reason: str,
) -> dict[str, Any]:
    """Retract a knowledge record so it is never reused as trusted guidance."""
    cluster = _require_governance_role(current_user, db, cluster_id)
    rec_uuid = _as_uuid(record_id, label="record_id")
    clean_reason = redact_text((reason or "").strip())[:500]
    if not clean_reason:
        raise KnowledgeEligibilityError("Retraction reason is required.")

    record = (
        db.query(IncidentKnowledgeRecord)
        .filter(
            IncidentKnowledgeRecord.id == rec_uuid,
            IncidentKnowledgeRecord.cluster_id == cluster.id,
        )
        .with_for_update()
        .first()
    )
    if record is None:
        raise KnowledgeNotFoundError("Knowledge record not found.")

    record.knowledge_status = "retracted"
    record.positive_recommendation_allowed = False
    record.retracted_by = current_user.id
    record.retraction_reason = clean_reason

    db.add(
        AuditEvent(
            cluster_id=cluster.id,
            event_type="incident_knowledge_retracted",
            actor=current_user.username,
            details={
                "incident_id": str(record.incident_id),
                "knowledge_record_id": str(record.id),
                "reason": clean_reason,
            },
        )
    )
    db.commit()
    db.refresh(record)
    KNOWLEDGE_TRANSITIONS_TOTAL.labels(transition="retracted").inc()
    return _serialize_knowledge_record(record)


def get_promotion_history(
    db: Session,
    *,
    incident_id: uuid.UUID | str,
    cluster_id: uuid.UUID | str,
    current_user: User,
) -> list[dict[str, Any]]:
    """Return same-cluster promotion history for an incident."""
    cluster = _require_read_cluster(current_user, db, cluster_id)
    inc_uuid = _as_uuid(incident_id, label="incident_id")

    records = (
        db.query(IncidentKnowledgeRecord)
        .filter(
            IncidentKnowledgeRecord.incident_id == inc_uuid,
            IncidentKnowledgeRecord.cluster_id == cluster.id,
        )
        .order_by(IncidentKnowledgeRecord.created_at.desc())
        .all()
    )
    return [_serialize_knowledge_record(r) for r in records]
