"""PostgreSQL-first same-cluster historical incident retrieval service (Phase 5C).

Mandatory cluster_id enforcement. Zero ChromaDB dependency. Zero cross-cluster retrieval.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import (
    Incident,
    IncidentInvestigation,
    IncidentKnowledgeRecord,
    _incident_memory_schema_ready,
)
from app.langgraph.incident_memory import (
    MAX_HISTORICAL_ITEMS,
    build_incident_fingerprint,
    classify_match,
    redact_text,
)
from app.monitoring.incident_metrics import (
    INCIDENT_RETRIEVAL_DURATION,
    INCIDENT_RETRIEVAL_FAILURES_TOTAL,
)

DEFAULT_LOOKBACK_DAYS = 90
DEFAULT_STALE_DAYS = 90


def _match_rank(classification: str) -> int:
    return {
        "exact_fingerprint": 3,
        "same_workload_same_symptom": 2,
        "related_symptom_pattern": 1,
        "no_match": 0,
    }.get(classification, 0)


def retrieve_related_incidents(
    db: Session,
    *,
    cluster_id: str | uuid.UUID | None,
    namespace: str | None = None,
    resource_kind: str | None = None,
    workload_name: str | None = None,
    symptom_codes: list[str] | None = None,
    current_kubernetes_version: str | None = None,
    lookback_days: int = DEFAULT_LOOKBACK_DAYS,
    limit: int = MAX_HISTORICAL_ITEMS,
) -> tuple[list[dict[str, Any]], str]:
    """Retrieve bounded same-cluster historical incident references from PostgreSQL.

    Returns (items, retrieval_status) where retrieval_status is one of:
      'ok', 'empty', 'schema_unready', 'unavailable', 'failed'.
    """
    if not cluster_id:
        INCIDENT_RETRIEVAL_FAILURES_TOTAL.labels(reason="missing_cluster_id").inc()
        return [], "unavailable"

    try:
        active_cid = cluster_id if isinstance(cluster_id, uuid.UUID) else uuid.UUID(str(cluster_id))
    except ValueError:
        INCIDENT_RETRIEVAL_FAILURES_TOTAL.labels(reason="invalid_cluster_id").inc()
        return [], "unavailable"

    bind = db.get_bind()
    if not _incident_memory_schema_ready(bind):
        INCIDENT_RETRIEVAL_FAILURES_TOTAL.labels(reason="schema_unready").inc()
        return [], "schema_unready"

    start = time.monotonic()
    bounded_limit = max(1, min(int(limit), MAX_HISTORICAL_ITEMS))
    cur_symptoms = sorted({str(c).strip() for c in (symptom_codes or []) if str(c).strip()})
    fp_info = build_incident_fingerprint(
        cluster_id=str(active_cid),
        namespace=namespace,
        resource_kind=resource_kind,
        workload_name=workload_name,
        symptom_codes=cur_symptoms,
    )

    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, int(lookback_days)))
        candidates = list(
            db.scalars(
                select(Incident)
                .where(
                    Incident.cluster_id == active_cid,
                    Incident.is_active.is_(True),
                    Incident.created_at >= cutoff,
                )
                .order_by(Incident.created_at.desc())
                .limit(50)
            ).all()
        )
        if not candidates:
            return [], "empty"

        stale_cutoff = datetime.now(timezone.utc) - timedelta(days=DEFAULT_STALE_DAYS)
        scored: list[tuple[int, datetime, dict[str, Any]]] = []

        for inc in candidates:
            # Re-verify cluster ownership defensively
            if inc.cluster_id != active_cid or not inc.is_active:
                continue

            match_class, reasons = classify_match(
                current_fp=fp_info["fingerprint"],
                current_complete=fp_info["is_complete"],
                current_workload=workload_name,
                current_namespace=namespace,
                current_symptoms=cur_symptoms,
                candidate_fp=inc.dedup_fingerprint,
                candidate_workload=inc.workload_name,
                candidate_namespace=inc.namespace,
                candidate_symptoms=list(inc.symptom_codes or []),
            )
            if match_class == "no_match":
                continue

            # Latest promoted/eligible knowledge record (excluding retracted)
            knowledge = db.scalar(
                select(IncidentKnowledgeRecord)
                .where(
                    IncidentKnowledgeRecord.cluster_id == active_cid,
                    IncidentKnowledgeRecord.incident_id == inc.id,
                    IncidentKnowledgeRecord.knowledge_status.notin_(("retracted",)),
                )
                .order_by(IncidentKnowledgeRecord.created_at.desc())
                .limit(1)
            )
            latest_inv = db.scalar(
                select(IncidentInvestigation)
                .where(
                    IncidentInvestigation.cluster_id == active_cid,
                    IncidentInvestigation.incident_id == inc.id,
                )
                .order_by(IncidentInvestigation.created_at.desc())
                .limit(1)
            )

            created_dt = inc.created_at
            if created_dt.tzinfo is None:
                created_dt = created_dt.replace(tzinfo=timezone.utc)
            is_stale = created_dt < stale_cutoff
            if (
                current_kubernetes_version
                and inc.kubernetes_version
                and current_kubernetes_version != inc.kubernetes_version
            ):
                is_stale = True
                reasons.append("Kubernetes version mismatch with current cluster")

            warning = None
            if knowledge is not None and knowledge.knowledge_status == "superseded":
                warning = "Superseded historical record; reference only."
            elif knowledge is not None and knowledge.knowledge_tier == "historical_only":
                warning = "Historical negative/incomplete signal; never treat as a proven fix."
            elif inc.verification_status in ("unresolved", "inconclusive", "partially_recovered"):
                warning = f"Prior verification status was {inc.verification_status}; not confirmed recovered."
            elif inc.rca_provenance in ("llm_classified", "reference_validated"):
                warning = "Historical RCA hypothesis only; not semantically verified."
            elif is_stale:
                warning = "Stale historical record; reverification required."

            item = {
                "incident_id": str(inc.id),
                "cluster_id": str(inc.cluster_id),
                "title": redact_text(inc.title, max_chars=200),
                "summary": redact_text(inc.summary_redacted, max_chars=300),
                "namespace": inc.namespace,
                "resource_kind": inc.resource_kind,
                "workload_name": inc.workload_name,
                "match_classification": match_class,
                "match_reasons": reasons,
                "lifecycle_status": inc.lifecycle_status,
                "rca_provenance": inc.rca_provenance,
                "verification_status": inc.verification_status,
                "knowledge_tier": knowledge.knowledge_tier if knowledge else "provisional",
                "knowledge_status": knowledge.knowledge_status if knowledge else "not_eligible",
                "positive_recommendation_allowed": (
                    bool(knowledge.positive_recommendation_allowed) if knowledge else False
                ),
                "snapshot_available": bool(latest_inv.snapshot_available) if latest_inv else False,
                "is_stale": is_stale,
                "is_retracted": False,
                "warning": warning,
                "created_at": created_dt.isoformat(),
            }
            scored.append((_match_rank(match_class), created_dt, item))

        if not scored:
            return [], "empty"

        scored.sort(key=lambda row: (row[0], row[1]), reverse=True)
        return [row[2] for row in scored[:bounded_limit]], "ok"
    except Exception:
        INCIDENT_RETRIEVAL_FAILURES_TOTAL.labels(reason="query_error").inc()
        return [], "failed"
    finally:
        INCIDENT_RETRIEVAL_DURATION.observe(time.monotonic() - start)
