"""Cluster-scoped deterministic incident domain and persistence service (Phase 5B)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import (
    AuditEvent,
    Cluster,
    Incident,
    IncidentInvestigation,
    IncidentLink,
    IncidentRemediation,
    InvestigationHistory,
    RemediationProposal,
    User,
    utc_now,
)
from app.langgraph.incident_memory import redact_structure, redact_text
from app.monitoring.incident_metrics import (
    INCIDENT_AUTH_DENIALS_TOTAL,
    INCIDENT_CREATED_TOTAL,
    OPERATOR_CONFIRMATIONS_TOTAL,
)
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    get_cluster,
    get_user_cluster_role,
)

INCIDENT_LIFECYCLE_STATES = frozenset(
    {"open", "investigating", "mitigating", "resolved", "closed", "reopened"}
)
RCA_PROVENANCE_STATES = frozenset(
    {"llm_classified", "reference_validated", "operator_confirmed", "semantically_verified"}
)
VERIFICATION_STATES = frozenset(
    {"pending", "recovered", "partially_recovered", "unresolved", "inconclusive"}
)

ALLOWED_LIFECYCLE_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"investigating", "mitigating", "closed"}),
    "investigating": frozenset({"mitigating", "open", "closed"}),
    "mitigating": frozenset({"investigating", "resolved", "open", "closed"}),
    "resolved": frozenset({"closed", "reopened"}),
    "closed": frozenset({"reopened"}),
    "reopened": frozenset({"investigating", "mitigating", "closed"}),
}

DEFAULT_SNAPSHOT_RETENTION_DAYS = 90
DEFAULT_METADATA_RETENTION_DAYS = 365


class IncidentServiceError(RuntimeError):
    """Base error for incident service operations."""


class IncidentNotFoundError(IncidentServiceError):
    """Raised when an incident does not exist or is not accessible in the caller's cluster."""


class IncidentConflictError(IncidentServiceError):
    """Raised on invalid state transitions or conflicting updates."""


class IncidentAuthorizationError(IncidentServiceError):
    """Raised when the caller lacks permission for an incident operation."""


def _as_uuid(value: str | uuid.UUID) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


def authorize_cluster(
    db: Session,
    cluster_id: str | uuid.UUID,
    current_user: User,
    *,
    surface: str = "incident",
) -> Cluster:
    """Resolve and authorize a cluster strictly server-side."""
    try:
        return get_cluster(db, cluster_id, current_user)
    except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface=surface).inc()
        raise IncidentNotFoundError("Incident resource not found.") from exc


def get_authorized_incident(
    db: Session,
    incident_id: str | uuid.UUID,
    current_user: User,
    *,
    cluster_id: str | uuid.UUID | None = None,
    for_update: bool = False,
    surface: str = "incident_get",
) -> Incident:
    """Fetch an incident and verify same-cluster authorization; uniform not-found on mismatch."""
    iid = _as_uuid(incident_id)
    stmt = select(Incident).where(Incident.id == iid)
    if for_update:
        stmt = stmt.with_for_update()
    incident = db.scalar(stmt)
    if incident is None:
        raise IncidentNotFoundError("Incident not found.")

    if cluster_id is not None and incident.cluster_id != _as_uuid(cluster_id):
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface=surface).inc()
        raise IncidentNotFoundError("Incident not found.")

    authorize_cluster(db, incident.cluster_id, current_user, surface=surface)
    return incident


def list_incidents(
    db: Session,
    current_user: User,
    *,
    cluster_id: str | uuid.UUID,
    namespace: str | None = None,
    lifecycle_status: str | None = None,
    include_retracted: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> list[Incident]:
    """List incidents strictly within one authorized cluster."""
    cluster = authorize_cluster(db, cluster_id, current_user, surface="incident_list")
    bounded_limit = max(1, min(int(limit), 100))
    bounded_offset = max(0, int(offset))

    stmt = select(Incident).where(Incident.cluster_id == cluster.id)
    if namespace:
        stmt = stmt.where(Incident.namespace == namespace.strip().lower())
    if lifecycle_status:
        if lifecycle_status not in INCIDENT_LIFECYCLE_STATES:
            raise IncidentConflictError(f"Invalid lifecycle_status '{lifecycle_status}'.")
        stmt = stmt.where(Incident.lifecycle_status == lifecycle_status)
    if not include_retracted:
        stmt = stmt.where(Incident.is_active.is_(True))

    stmt = stmt.order_by(Incident.created_at.desc()).limit(bounded_limit).offset(bounded_offset)
    return list(db.scalars(stmt).all())


def create_or_dedup_incident(
    db: Session,
    current_user: User,
    *,
    cluster_id: str | uuid.UUID,
    title: str,
    dedup_fingerprint: str,
    fingerprint_version: str = "fp_v1",
    fingerprint_is_complete: bool = True,
    namespace: str | None = None,
    resource_kind: str | None = None,
    resource_name: str | None = None,
    workload_name: str | None = None,
    symptom_codes: list[str] | None = None,
    summary: str = "",
    kubernetes_version: str | None = None,
) -> tuple[Incident, bool]:
    """Create a new incident or reuse an active same-cluster match on complete fingerprint.

    Never silently merges incomplete fingerprints or resolved/closed incidents.
    Returns (incident, created_bool).
    """
    cluster = authorize_cluster(db, cluster_id, current_user, surface="incident_create")
    clean_title = redact_text(title, max_chars=255) or "Untitled Kubernetes incident"
    clean_summary = redact_text(summary, max_chars=1500)
    clean_symptoms = sorted({str(s).strip() for s in (symptom_codes or []) if str(s).strip()})
    ns = namespace.strip().lower() if namespace else None
    kind = resource_kind.strip() if resource_kind else None
    rname = resource_name.strip().lower() if resource_name else None
    wl = workload_name.strip().lower() if workload_name else rname

    # Check existing active match ONLY when fingerprint is complete.
    if fingerprint_is_complete:
        existing = db.scalar(
            select(Incident).where(
                Incident.cluster_id == cluster.id,
                Incident.dedup_fingerprint == dedup_fingerprint,
                Incident.is_active.is_(True),
                Incident.lifecycle_status.notin_(("resolved", "closed")),
            )
        )
        if existing is not None:
            INCIDENT_CREATED_TOTAL.labels(outcome="deduplicated").inc()
            return existing, False

    # Detect prior resolved/closed incident with matching complete fingerprint for recurrence link.
    prior_resolved: Incident | None = None
    if fingerprint_is_complete:
        prior_resolved = db.scalar(
            select(Incident)
            .where(
                Incident.cluster_id == cluster.id,
                Incident.dedup_fingerprint == dedup_fingerprint,
                Incident.is_active.is_(True),
                Incident.lifecycle_status.in_(("resolved", "closed")),
            )
            .order_by(Incident.created_at.desc())
            .limit(1)
        )

    now = utc_now()
    # Avoid unique index collision when creating a recurrence of a resolved/closed active incident.
    stored_fp = dedup_fingerprint
    if prior_resolved is not None:
        stored_fp = f"{dedup_fingerprint}:r:{uuid.uuid4().hex[:8]}"

    incident = Incident(
        id=uuid.uuid4(),
        cluster_id=cluster.id,
        owner_user_id=current_user.id,
        namespace=ns,
        resource_kind=kind,
        resource_name=rname,
        workload_name=wl,
        title=clean_title,
        summary_redacted=clean_summary,
        fingerprint_version=fingerprint_version,
        dedup_fingerprint=stored_fp,
        symptom_codes=clean_symptoms,
        lifecycle_status="open",
        rca_provenance="llm_classified",
        verification_status="pending",
        clean_run_streak=0,
        recurrence_of_id=prior_resolved.id if prior_resolved is not None else None,
        kubernetes_version=kubernetes_version or cluster.kubernetes_version,
        is_active=True,
        created_at=now,
        updated_at=now,
    )

    try:
        db.add(incident)
        db.flush()
        if prior_resolved is not None:
            db.add(
                IncidentLink(
                    id=uuid.uuid4(),
                    source_incident_id=incident.id,
                    target_incident_id=prior_resolved.id,
                    cluster_id=cluster.id,
                    link_type="recurrence_of",
                    similarity_score=1.0,
                    match_reasons=["Exact fp_v1 match after prior resolved/closed incident"],
                    created_by=current_user.id,
                    created_at=now,
                )
            )
        db.add(
            AuditEvent(
                cluster_id=cluster.id,
                actor=current_user.username,
                event_type="incident_created",
                details={
                    "incident_id": str(incident.id),
                    "fingerprint_version": fingerprint_version,
                    "recurrence_of_id": str(prior_resolved.id) if prior_resolved else None,
                },
                created_at=now,
            )
        )
        db.commit()
        db.refresh(incident)
        INCIDENT_CREATED_TOTAL.labels(outcome="recurrence" if prior_resolved else "created").inc()
        return incident, True
    except IntegrityError:
        db.rollback()
        winner = db.scalar(
            select(Incident).where(
                Incident.cluster_id == cluster.id,
                Incident.dedup_fingerprint == dedup_fingerprint,
                Incident.is_active.is_(True),
            )
        )
        if winner is not None:
            INCIDENT_CREATED_TOTAL.labels(outcome="deduplicated").inc()
            return winner, False
        raise


def link_investigation(
    db: Session,
    current_user: User,
    *,
    incident_id: str | uuid.UUID,
    investigation_history_id: int | None = None,
    ephemeral_investigation_id: str | uuid.UUID | None = None,
    intent_json: dict | None = None,
    plan_json: dict | None = None,
    timeline_json: dict | None = None,
    evidence_explorer_json: dict | None = None,
    explainable_rca_json: dict | None = None,
    trace_json: dict | None = None,
    evidence_refs: list[str] | None = None,
    symptom_codes: list[str] | None = None,
    snapshot_retention_days: int = DEFAULT_SNAPSHOT_RETENTION_DAYS,
) -> IncidentInvestigation:
    """Associate an investigation snapshot with an authorized same-cluster incident (idempotent)."""
    incident = get_authorized_incident(db, incident_id, current_user, surface="incident_link_investigation")
    eph_uuid = _as_uuid(ephemeral_investigation_id) if ephemeral_investigation_id else None

    if investigation_history_id is not None:
        hist = db.get(InvestigationHistory, investigation_history_id)
        if hist is None or hist.cluster_id != incident.cluster_id:
            raise IncidentNotFoundError("Investigation history record not found in this cluster.")
        existing = db.scalar(
            select(IncidentInvestigation).where(
                IncidentInvestigation.incident_id == incident.id,
                IncidentInvestigation.investigation_history_id == investigation_history_id,
            )
        )
        if existing is not None:
            return existing

    if eph_uuid is not None:
        existing_eph = db.scalar(
            select(IncidentInvestigation).where(
                IncidentInvestigation.incident_id == incident.id,
                IncidentInvestigation.ephemeral_investigation_id == eph_uuid,
            )
        )
        if existing_eph is not None:
            return existing_eph

    now = utc_now()
    row = IncidentInvestigation(
        id=uuid.uuid4(),
        incident_id=incident.id,
        cluster_id=incident.cluster_id,
        investigation_history_id=investigation_history_id,
        ephemeral_investigation_id=eph_uuid,
        intent_json=redact_structure(intent_json) if intent_json is not None else None,
        plan_json=redact_structure(plan_json) if plan_json is not None else None,
        timeline_json=redact_structure(timeline_json) if timeline_json is not None else None,
        evidence_explorer_json=redact_structure(evidence_explorer_json) if evidence_explorer_json is not None else None,
        explainable_rca_json=redact_structure(explainable_rca_json) if explainable_rca_json is not None else None,
        trace_json=redact_structure(trace_json) if trace_json is not None else None,
        evidence_refs_json=list(evidence_refs or [])[:50],
        symptom_codes=sorted({str(s) for s in (symptom_codes or []) if str(s)}),
        snapshot_expires_at=now + timedelta(days=max(1, int(snapshot_retention_days))),
        snapshot_available=True,
        created_at=now,
    )
    db.add(row)
    db.add(
        AuditEvent(
            cluster_id=incident.cluster_id,
            actor=current_user.username,
            event_type="incident_investigation_linked",
            details={
                "incident_id": str(incident.id),
                "investigation_history_id": investigation_history_id,
                "ephemeral_investigation_id": str(eph_uuid) if eph_uuid else None,
            },
            created_at=now,
        )
    )
    db.commit()
    db.refresh(row)
    return row


def link_remediation_proposal(
    db: Session,
    current_user: User,
    *,
    incident_id: str | uuid.UUID,
    proposal_id: int,
) -> IncidentRemediation:
    """Link a same-cluster remediation proposal to an incident (never authorizes execution)."""
    incident = get_authorized_incident(db, incident_id, current_user, surface="incident_link_proposal")
    proposal = db.get(RemediationProposal, proposal_id)
    if proposal is None or proposal.cluster_id != incident.cluster_id:
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="incident_link_proposal_cross_cluster").inc()
        raise IncidentNotFoundError("Remediation proposal not found in this cluster.")

    existing = db.scalar(
        select(IncidentRemediation).where(
            IncidentRemediation.incident_id == incident.id,
            IncidentRemediation.proposal_id == proposal.id,
        )
    )
    if existing is not None:
        return existing

    now = utc_now()
    link = IncidentRemediation(
        id=uuid.uuid4(),
        incident_id=incident.id,
        proposal_id=proposal.id,
        cluster_id=incident.cluster_id,
        linked_by=current_user.id,
        created_at=now,
    )
    db.add(link)
    db.add(
        AuditEvent(
            cluster_id=incident.cluster_id,
            proposal_id=proposal.id,
            actor=current_user.username,
            event_type="incident_remediation_linked",
            details={"incident_id": str(incident.id), "proposal_id": proposal.id},
            created_at=now,
        )
    )
    db.commit()
    db.refresh(link)
    return link


def update_incident_lifecycle(
    db: Session,
    current_user: User,
    *,
    incident_id: str | uuid.UUID,
    new_status: str,
    reason: str | None = None,
) -> Incident:
    """Deterministically transition incident lifecycle status (rejects invalid transitions)."""
    if new_status not in INCIDENT_LIFECYCLE_STATES:
        raise IncidentConflictError(f"Invalid lifecycle status '{new_status}'.")
    if new_status == "resolved":
        raise IncidentConflictError(
            "Direct lifecycle transition to 'resolved' requires confirm_incident_resolution()."
        )

    incident = get_authorized_incident(db, incident_id, current_user, for_update=True, surface="incident_lifecycle")
    if incident.lifecycle_status == new_status:
        return incident

    allowed = ALLOWED_LIFECYCLE_TRANSITIONS.get(incident.lifecycle_status, frozenset())
    if new_status not in allowed:
        raise IncidentConflictError(
            f"Transition from '{incident.lifecycle_status}' to '{new_status}' is not allowed."
        )

    now = utc_now()
    old_status = incident.lifecycle_status
    incident.lifecycle_status = new_status
    incident.updated_at = now
    if new_status == "closed":
        incident.closed_at = now
    elif new_status == "reopened":
        incident.reopened_at = now
        # Reopening never deletes prior verification rows.

    db.add(
        AuditEvent(
            cluster_id=incident.cluster_id,
            actor=current_user.username,
            event_type="incident_lifecycle_updated",
            details={
                "incident_id": str(incident.id),
                "from_status": old_status,
                "to_status": new_status,
                "reason": redact_text(reason, max_chars=300) if reason else None,
            },
            created_at=now,
        )
    )
    db.commit()
    db.refresh(incident)
    return incident


def confirm_incident_resolution(
    db: Session,
    current_user: User,
    *,
    incident_id: str | uuid.UUID,
    note: str | None = None,
) -> Incident:
    """Authorize operator confirmation of incident resolution.

    Requires role in {'approver', 'admin'} AND same-cluster authorization AND
    aggregate verification_status == 'recovered' (2 clean runs).
    """
    incident = get_authorized_incident(db, incident_id, current_user, for_update=True, surface="incident_confirm")
    if get_user_cluster_role(db, current_user, incident.cluster_id) not in ("approver", "admin"):
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="incident_confirm_resolution").inc()
        raise IncidentAuthorizationError(
            "Only authorized approvers or administrators on this cluster may confirm incident resolution."
        )
    if incident.verification_status != "recovered" or incident.clean_run_streak < 2:
        raise IncidentConflictError(
            "Incident resolution requires aggregate verification_status='recovered' "
            "with at least 2 consecutive eligible clean verification runs."
        )
    if incident.lifecycle_status == "resolved" and incident.operator_confirmed_at is not None:
        return incident

    now = utc_now()
    old_status = incident.lifecycle_status
    incident.lifecycle_status = "resolved"
    incident.operator_confirmed_at = now
    incident.operator_confirmed_by = current_user.id
    incident.resolved_at = now
    incident.updated_at = now

    db.add(
        AuditEvent(
            cluster_id=incident.cluster_id,
            actor=current_user.username,
            event_type="incident_resolution_confirmed",
            details={
                "incident_id": str(incident.id),
                "from_status": old_status,
                "clean_run_streak": incident.clean_run_streak,
                "note": redact_text(note, max_chars=500) if note else None,
                "causality_note": "Confirmed workload recovery; does not prove RCA causality.",
            },
            created_at=now,
        )
    )
    db.commit()
    db.refresh(incident)
    OPERATOR_CONFIRMATIONS_TOTAL.inc()
    return incident


def update_rca_provenance(
    db: Session,
    current_user: User,
    *,
    incident_id: str | uuid.UUID,
    new_provenance: str,
) -> Incident:
    """Update RCA provenance while blocking unauthorized machine semantic claims."""
    if new_provenance not in RCA_PROVENANCE_STATES:
        raise IncidentConflictError(f"Invalid rca_provenance '{new_provenance}'.")
    if new_provenance == "semantically_verified":
        raise IncidentConflictError(
            "semantically_verified is reserved for an independent semantic verification mechanism "
            "and cannot be set directly in Batch 5."
        )
    incident = get_authorized_incident(db, incident_id, current_user, for_update=True, surface="incident_rca_prov")
    if new_provenance == "operator_confirmed" and get_user_cluster_role(db, current_user, incident.cluster_id) not in ("approver", "admin"):
        raise IncidentAuthorizationError("Only approvers or administrators on this cluster can confirm RCA provenance.")
    now = utc_now()
    old_prov = incident.rca_provenance
    incident.rca_provenance = new_provenance
    incident.updated_at = now
    db.add(
        AuditEvent(
            cluster_id=incident.cluster_id,
            actor=current_user.username,
            event_type="incident_rca_provenance_updated",
            details={
                "incident_id": str(incident.id),
                "from_provenance": old_prov,
                "to_provenance": new_provenance,
            },
            created_at=now,
        )
    )
    db.commit()
    db.refresh(incident)
    return incident


def retract_incident(
    db: Session,
    current_user: User,
    *,
    incident_id: str | uuid.UUID,
    reason: str,
) -> Incident:
    """Soft-retract an incident while preserving all audit and verification history."""
    cleaned_reason = (reason or "").strip()
    if not cleaned_reason:
        raise IncidentConflictError("A non-empty retraction reason is required.")

    incident = get_authorized_incident(db, incident_id, current_user, for_update=True, surface="incident_retract")
    if get_user_cluster_role(db, current_user, incident.cluster_id) not in ("approver", "admin"):
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="incident_retract").inc()
        raise IncidentAuthorizationError("Only approvers or administrators on this cluster may retract incidents.")
    if not incident.is_active and incident.retracted_at is not None:
        return incident

    now = utc_now()
    incident.is_active = False
    incident.retracted_at = now
    incident.retracted_by = current_user.id
    incident.retraction_reason = redact_text(cleaned_reason, max_chars=500)
    incident.updated_at = now
    db.add(
        AuditEvent(
            cluster_id=incident.cluster_id,
            actor=current_user.username,
            event_type="incident_retracted",
            details={
                "incident_id": str(incident.id),
                "reason": incident.retraction_reason,
            },
            created_at=now,
        )
    )
    db.commit()
    db.refresh(incident)
    return incident
