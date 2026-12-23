"""PostgreSQL-backed historical incident retrieval using actual Batch 5 models.

Strictly scoped to authorized_cluster_ids and target_cluster_id.
Uses `Incident` and `ResolutionVerification` from `app.database`.
Never accepts or blends client-supplied fabricated incident records.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Sequence

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.ai_evolution.historical.intelligence import HistoricalIncidentRecord
from app.database import (
    Incident,
    ResolutionVerification,
    _incident_memory_schema_ready,
)


def _as_uuid(value: str | uuid.UUID) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value).strip())


def retrieve_authorized_historical_records(
    db: Session,
    *,
    authorized_cluster_ids: frozenset[str],
    target_cluster_id: str,
    lookback_days: int = 90,
    max_rows: int = 100,
) -> tuple[list[HistoricalIncidentRecord], str]:
    """Load real Batch 5 Incident + latest ResolutionVerification rows scoped by cluster.

    Returns (records, status) where status is one of:
      'ok' | 'empty' | 'schema_unready' | 'unauthorized'.
    """
    if not authorized_cluster_ids or target_cluster_id not in authorized_cluster_ids:
        return [], "unauthorized"

    bind = db.get_bind()
    if not _incident_memory_schema_ready(bind):
        return [], "schema_unready"

    target_uuid = _as_uuid(target_cluster_id)
    allowed_uuids = [_as_uuid(cid) for cid in authorized_cluster_ids if cid]
    if target_uuid not in allowed_uuids:
        return [], "unauthorized"

    bounded_limit = max(1, min(int(max_rows), 200))
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, min(int(lookback_days), 365)))

    stmt = (
        select(Incident)
        .where(
            Incident.cluster_id.in_(allowed_uuids),
            Incident.cluster_id == target_uuid,
            Incident.created_at >= cutoff,
            Incident.retracted_at.is_(None),
        )
        .order_by(desc(Incident.created_at))
        .limit(bounded_limit)
    )
    incidents: Sequence[Incident] = db.scalars(stmt).all()
    if not incidents:
        return [], "empty"

    incident_ids = [inc.id for inc in incidents]
    ver_stmt = (
        select(ResolutionVerification)
        .where(
            ResolutionVerification.cluster_id == target_uuid,
            ResolutionVerification.incident_id.in_(incident_ids),
            ResolutionVerification.completed_at.is_not(None),
        )
        .order_by(desc(ResolutionVerification.completed_at).nulls_last())
    )
    latest_ver_by_incident: dict[uuid.UUID, str] = {}
    for ver in db.scalars(ver_stmt).all():
        if ver.incident_id not in latest_ver_by_incident:
            latest_ver_by_incident[ver.incident_id] = str(ver.aggregate_status_after or "")

    records: list[HistoricalIncidentRecord] = []
    for inc in incidents:
        # Derive verification status strictly from authoritative ResolutionVerification rows
        # (falling back to Incident.verification_status only when schema agrees; never invent success).
        ver_status = latest_ver_by_incident.get(inc.id, "")
        symptoms = tuple(str(s) for s in (inc.symptom_codes or []))
        records.append(
            HistoricalIncidentRecord(
                incident_id=str(inc.id),
                cluster_id=str(inc.cluster_id),
                namespace=str(inc.namespace or ""),
                resource_kind=str(inc.resource_kind or ""),
                workload_name=str(inc.workload_name or ""),
                category=str(inc.lifecycle_status or "unknown"),
                symptom_codes=symptoms,
                error_patterns=(),
                root_cause_summary=str(inc.summary_redacted or inc.title or ""),
                supporting_evidence_refs=(f"incident:{inc.id}",),
                approved_actions=(),
                executed_actions=(),
                authoritative_verification_status=ver_status,
                recurred=inc.recurrence_of_id is not None,
                created_at=inc.created_at.isoformat().replace("+00:00", "Z") if inc.created_at else "",
            )
        )
    return records, "ok"
