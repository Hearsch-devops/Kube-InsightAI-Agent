"""FastAPI routes for Batch 5 Incident Memory, Resolution Verification & Knowledge Lifecycle.

Security invariants:
- Returns HTTP 503 when the Batch 5 database migration has not been applied.
- Enforces same-cluster isolation via `get_cluster()` on every endpoint (even for admins).
- Returns uniform HTTP 404 for missing or cross-cluster incident/record IDs.
- Governance mutations (confirm, retract, promote, stale, supersede, retract knowledge)
  require `role in ("approver", "admin")` AND same-cluster access.
- Manual resolution verification is strictly read-only via `route_mcp_operation()`.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.auth import get_current_user
from app.database import (
    Incident,
    IncidentInvestigation,
    IncidentKnowledgeRecord,
    IncidentRemediation,
    ResolutionVerification,
    SessionLocal,
    User,
    _incident_memory_schema_ready,
)
from app.langgraph.incident_memory import build_incident_fingerprint
from app.monitoring.incident_metrics import (
    INCIDENT_AUTH_DENIALS_TOTAL,
    INCIDENT_SCHEMA_UNAVAILABLE_TOTAL,
)
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    get_cluster,
)
from app.services.incident_knowledge import (
    KnowledgeConflictError,
    KnowledgeEligibilityError,
    KnowledgeNotFoundError,
    KnowledgePermissionError,
    POLICY_VERSION,
    evaluate_knowledge_eligibility,
    get_promotion_history,
    mark_knowledge_stale,
    promote_knowledge,
    retract_knowledge,
    supersede_knowledge,
)
from app.services.incident_retrieval import retrieve_related_incidents
from app.services.incident_service import (
    IncidentAuthorizationError,
    IncidentConflictError,
    IncidentNotFoundError,
    confirm_incident_resolution,
    create_or_dedup_incident,
    get_authorized_incident,
    list_incidents,
    retract_incident,
    update_incident_lifecycle,
)
from app.services.resolution_verification import run_resolution_verification

logger = logging.getLogger(__name__)
router = APIRouter()


class CreateIncidentRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    namespace: str | None = Field(default=None, max_length=63)
    resource_kind: str | None = Field(default=None, max_length=63)
    resource_name: str | None = Field(default=None, max_length=253)
    workload_name: str | None = Field(default=None, max_length=253)
    title: str = Field(..., min_length=1, max_length=255)
    summary: str = Field(default="", max_length=4000)
    symptom_codes: list[str] = Field(default_factory=list)
    kubernetes_version: str | None = Field(default=None, max_length=50)


class ConfirmIncidentRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    note: str = Field(default="", max_length=500)


class RetractIncidentRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1, max_length=500)


class LifecycleTransitionRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    lifecycle_status: str = Field(..., min_length=1, max_length=32)
    reason: str | None = Field(default=None, max_length=300)


class VerifyIncidentRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    remediation_proposal_id: int | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)


class PromoteKnowledgeRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    summary_override: str | None = Field(default=None, max_length=4000)
    source_investigation_id: str | None = None
    remediation_proposal_id: int | None = None
    policy_version: str = Field(default=POLICY_VERSION, max_length=20)


class StaleKnowledgeRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    reason: str = Field(default="Marked stale due to cluster drift.", max_length=400)


class SupersedeKnowledgeRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    summary_override: str | None = Field(default=None, max_length=4000)


class RetractKnowledgeRequest(BaseModel):
    cluster_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1, max_length=500)


def _require_schema(db) -> None:
    if not _incident_memory_schema_ready(db.get_bind()):
        INCIDENT_SCHEMA_UNAVAILABLE_TOTAL.inc()
        raise HTTPException(
            status_code=503,
            detail="Incident memory schema is not migrated yet.",
        )


def _require_cluster(db, cluster_id: str, user: User):
    try:
        return get_cluster(db, cluster_id, user)
    except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="incident_api").inc()
        raise HTTPException(status_code=404, detail="Cluster or incident not found.") from exc


def _serialize_incident(inc: Incident) -> dict[str, Any]:
    return {
        "id": str(inc.id),
        "cluster_id": str(inc.cluster_id),
        "namespace": inc.namespace,
        "resource_kind": inc.resource_kind,
        "resource_name": inc.resource_name,
        "workload_name": inc.workload_name,
        "title": inc.title,
        "summary_redacted": inc.summary_redacted,
        "fingerprint_version": inc.fingerprint_version,
        "dedup_fingerprint": inc.dedup_fingerprint,
        "symptom_codes": list(inc.symptom_codes or []),
        "lifecycle_status": inc.lifecycle_status,
        "rca_provenance": inc.rca_provenance,
        "verification_status": inc.verification_status,
        "clean_run_streak": inc.clean_run_streak,
        "recurrence_of_id": str(inc.recurrence_of_id) if inc.recurrence_of_id else None,
        "kubernetes_version": inc.kubernetes_version,
        "is_active": bool(inc.is_active),
        "operator_confirmed_at": (
            inc.operator_confirmed_at.isoformat() if inc.operator_confirmed_at else None
        ),
        "operator_confirmed_by": inc.operator_confirmed_by,
        "retracted_at": inc.retracted_at.isoformat() if inc.retracted_at else None,
        "retraction_reason": inc.retraction_reason,
        "created_at": inc.created_at.isoformat() if inc.created_at else None,
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
        "closed_at": inc.closed_at.isoformat() if inc.closed_at else None,
        "reopened_at": inc.reopened_at.isoformat() if inc.reopened_at else None,
        "last_verified_at": (
            inc.last_verified_at.isoformat() if inc.last_verified_at else None
        ),
    }


def _serialize_verification(v: ResolutionVerification) -> dict[str, Any]:
    return {
        "id": str(v.id),
        "incident_id": str(v.incident_id),
        "cluster_id": str(v.cluster_id),
        "proposal_id": v.proposal_id,
        "run_sequence": v.run_sequence,
        "run_status": v.run_status,
        "aggregate_status_after": v.aggregate_status_after,
        "clean_run_streak_after": v.clean_run_streak_after,
        "eligible_for_streak": bool(v.eligible_for_streak),
        "too_soon": bool(v.too_soon),
        "window_seconds": v.window_seconds,
        "idempotency_key": v.idempotency_key,
        "policy_version": v.policy_version,
        "checks": list(v.checks_json or []),
        "evidence_refs": list(v.evidence_refs_json or []),
        "failure_reasons": list(v.failure_reasons_json or []),
        "notes": v.notes,
        "started_at": v.started_at.isoformat() if v.started_at else None,
        "completed_at": v.completed_at.isoformat() if v.completed_at else None,
    }


@router.get("/incidents")
async def api_list_incidents(
    cluster_id: str = Query(..., min_length=1),
    namespace: str | None = Query(default=None),
    lifecycle_status: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, cluster_id, current_user)
        try:
            items = list_incidents(
                db,
                cluster_id=cluster.id,
                current_user=current_user,
                namespace=namespace,
                lifecycle_status=lifecycle_status,
                limit=limit,
                offset=offset,
            )
        except (IncidentAuthorizationError, IncidentNotFoundError) as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc
        return {
            "incidents": [_serialize_incident(i) for i in items],
            "count": len(items),
            "limit": limit,
            "offset": offset,
            "cluster_id": str(cluster.id),
        }


@router.get("/incidents/summary")
async def api_incident_summary(
    cluster_id: str = Query(..., min_length=1),
    current_user: User = Depends(get_current_user),
):
    counts = {
        "open": 0,
        "investigating": 0,
        "mitigating": 0,
        "resolved": 0,
        "closed": 0,
        "reopened": 0,
    }
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, cluster_id, current_user)
        rows = db.execute(
            select(Incident.lifecycle_status, func.count(Incident.id))
            .where(
                Incident.cluster_id == cluster.id,
                Incident.is_active.is_(True),
            )
            .group_by(Incident.lifecycle_status)
        ).all()
        for status, cnt in rows:
            if status in counts:
                counts[status] = int(cnt)
        return {
            "cluster_id": str(cluster.id),
            "total": sum(counts.values()),
            "by_lifecycle_status": counts,
        }


@router.post("/incidents")
async def api_create_incident(
    payload: CreateIncidentRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            fp = build_incident_fingerprint(
                cluster_id=str(cluster.id),
                namespace=payload.namespace,
                resource_kind=payload.resource_kind,
                workload_name=payload.workload_name,
                symptom_codes=payload.symptom_codes,
            )
            incident, created = create_or_dedup_incident(
                db,
                current_user,
                cluster_id=cluster.id,
                title=payload.title,
                dedup_fingerprint=fp["fingerprint"],
                fingerprint_version=fp.get("version", "fp_v1"),
                fingerprint_is_complete=bool(fp.get("is_complete", True)),
                namespace=payload.namespace,
                resource_kind=payload.resource_kind,
                resource_name=payload.resource_name,
                workload_name=payload.workload_name,
                symptom_codes=payload.symptom_codes,
                summary=payload.summary,
                kubernetes_version=payload.kubernetes_version,
            )
        except IncidentAuthorizationError as exc:
            raise HTTPException(status_code=404, detail="Cluster not found.") from exc
        except IncidentConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "created": created,
            "incident": _serialize_incident(incident),
        }


@router.get("/incidents/{incident_id}")
async def api_get_incident(
    incident_id: str,
    cluster_id: str = Query(..., min_length=1),
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, cluster_id, current_user)
        try:
            incident = get_authorized_incident(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
            )
        except (IncidentNotFoundError, IncidentAuthorizationError, ValueError) as exc:
            INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="incident_detail").inc()
            raise HTTPException(status_code=404, detail="Incident not found.") from exc

        investigations = (
            db.query(IncidentInvestigation)
            .filter(
                IncidentInvestigation.incident_id == incident.id,
                IncidentInvestigation.cluster_id == cluster.id,
            )
            .order_by(IncidentInvestigation.created_at.desc())
            .all()
        )
        remediations = (
            db.query(IncidentRemediation)
            .filter(
                IncidentRemediation.incident_id == incident.id,
                IncidentRemediation.cluster_id == cluster.id,
            )
            .order_by(IncidentRemediation.created_at.desc())
            .all()
        )
        verifications = (
            db.query(ResolutionVerification)
            .filter(
                ResolutionVerification.incident_id == incident.id,
                ResolutionVerification.cluster_id == cluster.id,
            )
            .order_by(ResolutionVerification.completed_at.desc())
            .limit(50)
            .all()
        )
        knowledge_history = get_promotion_history(
            db,
            incident_id=incident.id,
            cluster_id=cluster.id,
            current_user=current_user,
        )
        return {
            "incident": _serialize_incident(incident),
            "investigations": [
                {
                    "id": str(inv.id),
                    "investigation_history_id": inv.investigation_history_id,
                    "ephemeral_investigation_id": inv.ephemeral_investigation_id,
                    "snapshot_available": bool(inv.snapshot_available),
                    "created_at": inv.created_at.isoformat() if inv.created_at else None,
                }
                for inv in investigations
            ],
            "remediations": [
                {
                    "id": str(rem.id),
                    "proposal_id": rem.proposal_id,
                    "linked_by": rem.linked_by,
                    "created_at": rem.created_at.isoformat() if rem.created_at else None,
                }
                for rem in remediations
            ],
            "verifications": [_serialize_verification(v) for v in verifications],
            "knowledge_history": knowledge_history,
        }


@router.post("/incidents/{incident_id}/verify")
async def api_verify_incident(
    incident_id: str,
    payload: VerifyIncidentRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            get_authorized_incident(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
            )
        except (IncidentNotFoundError, IncidentAuthorizationError, ValueError) as exc:
            INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="incident_verify").inc()
            raise HTTPException(status_code=404, detail="Incident not found.") from exc

        result = await run_resolution_verification(
            db,
            current_user=current_user,
            incident_id=uuid.UUID(str(incident_id)),
            proposal_id=payload.remediation_proposal_id,
            idempotency_key=payload.idempotency_key,
        )
        return {"verification": _serialize_verification(result)}


@router.post("/incidents/{incident_id}/confirm")
async def api_confirm_incident(
    incident_id: str,
    payload: ConfirmIncidentRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            get_authorized_incident(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
                surface="incident_confirm",
            )
            incident = confirm_incident_resolution(
                db,
                current_user,
                incident_id=incident_id,
                note=payload.note,
            )
        except IncidentAuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (IncidentNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc
        except IncidentConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"incident": _serialize_incident(incident)}


@router.post("/incidents/{incident_id}/retract")
async def api_retract_incident(
    incident_id: str,
    payload: RetractIncidentRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            get_authorized_incident(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
                surface="incident_retract",
            )
            incident = retract_incident(
                db,
                current_user,
                incident_id=incident_id,
                reason=payload.reason,
            )
        except IncidentAuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (IncidentNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc
        except IncidentConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"incident": _serialize_incident(incident)}


@router.post("/incidents/{incident_id}/lifecycle")
async def api_update_incident_lifecycle(
    incident_id: str,
    payload: LifecycleTransitionRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            get_authorized_incident(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
                surface="incident_lifecycle",
            )
            incident = update_incident_lifecycle(
                db,
                current_user,
                incident_id=incident_id,
                new_status=payload.lifecycle_status.strip().lower(),
                reason=payload.reason,
            )
        except IncidentAuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (IncidentNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc
        except IncidentConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"incident": _serialize_incident(incident)}


@router.get("/incidents/{incident_id}/related")
async def api_related_incidents(
    incident_id: str,
    cluster_id: str = Query(..., min_length=1),
    limit: int = Query(default=5, ge=1, le=20),
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, cluster_id, current_user)
        try:
            inc = get_authorized_incident(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
                surface="incident_related",
            )
        except (IncidentAuthorizationError, IncidentNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc
        items, retrieval_status = retrieve_related_incidents(
            db,
            cluster_id=cluster.id,
            namespace=inc.namespace,
            resource_kind=inc.resource_kind,
            workload_name=inc.workload_name,
            symptom_codes=list(inc.symptom_codes or []),
            current_kubernetes_version=inc.kubernetes_version,
            limit=limit + 1,
        )
        filtered = [
            item for item in items
            if str(item.get("incident_id") or item.get("id") or "") != str(inc.id)
        ][:limit]
        return {
            "incident_id": str(inc.id),
            "cluster_id": str(cluster.id),
            "retrieval_status": retrieval_status,
            "related": filtered,
        }


@router.get("/incidents/{incident_id}/knowledge/eligibility")
async def api_knowledge_eligibility(
    incident_id: str,
    cluster_id: str = Query(..., min_length=1),
    policy_version: str = Query(default=POLICY_VERSION, max_length=20),
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, cluster_id, current_user)
        try:
            return evaluate_knowledge_eligibility(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                policy_version=policy_version,
            )
        except KnowledgeNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc


@router.post("/incidents/{incident_id}/knowledge/promote")
async def api_promote_knowledge(
    incident_id: str,
    payload: PromoteKnowledgeRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            record = promote_knowledge(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
                summary_override=payload.summary_override,
                source_investigation_id=payload.source_investigation_id,
                remediation_proposal_id=payload.remediation_proposal_id,
                policy_version=payload.policy_version,
            )
        except KnowledgePermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KnowledgeNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc
        except KnowledgeEligibilityError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except KnowledgeConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"knowledge_record": record}


@router.get("/incidents/{incident_id}/knowledge/history")
async def api_knowledge_history(
    incident_id: str,
    cluster_id: str = Query(..., min_length=1),
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, cluster_id, current_user)
        try:
            history = get_promotion_history(
                db,
                incident_id=incident_id,
                cluster_id=cluster.id,
                current_user=current_user,
            )
        except KnowledgeNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Incident not found.") from exc
        return {"history": history, "count": len(history)}


@router.post("/incident-knowledge/{record_id}/stale")
async def api_mark_knowledge_stale(
    record_id: str,
    payload: StaleKnowledgeRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            rec = mark_knowledge_stale(
                db,
                record_id=record_id,
                cluster_id=cluster.id,
                current_user=current_user,
                reason=payload.reason,
            )
        except KnowledgePermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KnowledgeNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Knowledge record not found.") from exc
        except KnowledgeConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"knowledge_record": rec}


@router.post("/incident-knowledge/{record_id}/supersede")
async def api_supersede_knowledge(
    record_id: str,
    payload: SupersedeKnowledgeRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            rec = supersede_knowledge(
                db,
                record_id=record_id,
                cluster_id=cluster.id,
                current_user=current_user,
                summary_override=payload.summary_override,
            )
        except KnowledgePermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KnowledgeNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Knowledge record not found.") from exc
        except (KnowledgeEligibilityError, KnowledgeConflictError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"knowledge_record": rec}


@router.post("/incident-knowledge/{record_id}/retract")
async def api_retract_knowledge(
    record_id: str,
    payload: RetractKnowledgeRequest,
    current_user: User = Depends(get_current_user),
):
    with SessionLocal() as db:
        _require_schema(db)
        cluster = _require_cluster(db, payload.cluster_id, current_user)
        try:
            rec = retract_knowledge(
                db,
                record_id=record_id,
                cluster_id=cluster.id,
                current_user=current_user,
                reason=payload.reason,
            )
        except KnowledgePermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except KnowledgeNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Knowledge record not found.") from exc
        except KnowledgeEligibilityError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"knowledge_record": rec}
