"""Production-wired FastAPI router for AI Evolution capabilities (Phase A, B, C).

Security & RBAC:
- Authenticates callers strictly via `app.auth.get_current_user` and `app.auth.get_db`.
- Explicitly catches `ClusterValidationError` -> HTTP 400.
- Aligns `ClusterNotFoundError`, `ClusterAccessDeniedError`, and `ClusterRevokedError`
  to a uniform HTTP 404 (`"Cluster resource not found."`) matching
  `app.services.incident_service.authorize_cluster` to prevent UUID enumeration.
- `/historical/match` queries real Batch 5 `incidents` and `resolution_verifications`
  rows strictly scoped to authorized clusters. Client-supplied candidate records
  are NOT accepted.
- Mounted in `app/main.py` with `prefix="/api"` -> `/api/v1/ai-evolution/...`.
- All feature flags default to `False` (503 when disabled).
"""

from __future__ import annotations

from dataclasses import asdict
from enum import Enum
from typing import Annotated, Any

import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.ai_evolution.adapters import build_composite_readonly_adapter, build_readonly_mcp_adapter
from app.ai_evolution.config import AIEvolutionConfig
from app.ai_evolution.historical import HistoricalIncidentMatcher
from app.ai_evolution.historical.db_repository import (
    retrieve_authorized_historical_records,
)
from app.ai_evolution.multi_agent import (
    ConfigAndChangeSpecialist,
    InvestigationOrchestrator,
    InvestigationRequest,
    KubernetesWorkloadSpecialist,
    LogsAndEventsSpecialist,
    MetricsPerformanceSpecialist,
    NetworkDependencySpecialist,
)
from app.ai_evolution.multi_agent.orchestrator import (
    InvestigationConcurrencyLimitError,
)
from app.ai_evolution.predictive import (
    MetricSeriesInput,
    PredictionCategory,
    PredictiveIntelligenceEngine,
)
from app.ai_evolution.predictive.engine import (
    BATCH6_COMPATIBILITY_STATUS,
    BATCH6_DEFERRED_ITEMS,
)
from app.auth import get_current_user, get_db
from app.database import (
    AuditEvent,
    IncidentInvestigation,
    SessionLocal,
    User,
    _incident_memory_schema_ready,
)
from app.services.incident_service import (
    IncidentAuthorizationError,
    IncidentNotFoundError,
    get_authorized_incident,
)
from app.services.cluster_mcp_router import route_mcp_operation
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    ClusterValidationError,
    get_cluster,
    list_clusters,
)

router = APIRouter(prefix="/v1/ai-evolution", tags=["ai-evolution"])

_UNIFORM_CLUSTER_NOT_FOUND = "Cluster resource not found."


def _serialize(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if hasattr(obj, "__dataclass_fields__"):
        return {k: _serialize(v) for k, v in asdict(obj).items()}
    if isinstance(obj, (list, tuple)):
        return [_serialize(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    return obj


def _get_config() -> AIEvolutionConfig:
    return AIEvolutionConfig.from_env()


def get_authorized_cluster_ids(
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
) -> frozenset[str]:
    """Resolve caller-authorized active cluster IDs strictly from DB RBAC/registry."""
    try:
        clusters = list_clusters(db, current_user)
    except ClusterAccessDeniedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to list clusters.",
        ) from exc

    cluster_ids = frozenset(
        str(c.id)
        for c in clusters
        if getattr(c, "status", None) != "revoked" and getattr(c, "revoked_at", None) is None
    )
    if not cluster_ids:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_UNIFORM_CLUSTER_NOT_FOUND,
        )
    return cluster_ids


def _require_cluster_access(
    db: Session,
    cluster_id: str,
    current_user: User,
) -> str:
    """Authorize a cluster server-side with uniform not-found behavior."""
    if not cluster_id or not cluster_id.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="cluster_id is required; silent fallback to local cluster is prohibited.",
        )
    try:
        cluster = get_cluster(db, cluster_id.strip(), current_user)
    except ClusterValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid cluster identifier format.",
        ) from exc
    except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
        # Uniform 404 prevents cluster UUID enumeration / existence disclosure.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_UNIFORM_CLUSTER_NOT_FOUND,
        ) from exc
    return str(cluster.id)


# ---- Request Schemas ----


class MultiAgentInvestigationBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cluster_id: str = Field(..., min_length=1, max_length=128)
    namespace: str = Field(..., min_length=1, max_length=128)
    workload: str = Field(..., min_length=1, max_length=256)
    incident_type: str = Field(default="general", max_length=64)
    symptom_codes: list[str] = Field(default_factory=list, max_length=50)
    requested_specialists: list[str] | None = Field(default=None, max_length=5)
    context: dict[str, Any] = Field(default_factory=dict)
    incident_id: str | None = Field(default=None, max_length=64)


class PredictiveEvaluateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cluster_id: str = Field(..., min_length=1, max_length=128)
    resource_identity: str = Field(..., min_length=1, max_length=384)
    metric_name: str = Field(..., min_length=1, max_length=128)
    category: PredictionCategory = PredictionCategory.RESOURCE_EXHAUSTION
    samples: list[tuple[float, float]] = Field(..., max_length=1000)
    limit_value: float | None = None
    unit: str = Field(default="ratio", max_length=32)
    scrape_coverage_ratio: float = Field(default=1.0, ge=0.0, le=1.0)
    prediction_horizon_seconds: int = Field(default=3600, ge=60, le=86400)


class HistoricalMatchBody(BaseModel):
    """Search criteria only — client-supplied historical incident records are forbidden."""

    model_config = ConfigDict(extra="forbid")

    target_cluster_id: str = Field(..., min_length=1, max_length=128)
    target_namespace: str = Field(..., min_length=1, max_length=128)
    target_resource_kind: str = Field(..., min_length=1, max_length=64)
    target_workload: str = Field(..., min_length=1, max_length=256)
    target_category: str = Field(..., min_length=1, max_length=64)
    target_symptoms: list[str] = Field(default_factory=list, max_length=50)
    target_error_patterns: list[str] = Field(default_factory=list, max_length=50)
    lookback_days: int = Field(default=90, ge=1, le=365)


# ---- Endpoints ----


@router.get("/status")
def get_ai_evolution_status(
    current_user: Annotated[User, Depends(get_current_user)],
    config: AIEvolutionConfig = Depends(_get_config),
) -> dict[str, Any]:
    """Expose active feature flags, bounded operational budgets, and Batch 6 parity status."""
    _ = current_user
    return {
        "feature_flags": {
            "multi_agent_enabled": config.multi_agent_enabled,
            "predictive_enabled": config.predictive_enabled,
            "historical_enabled": config.historical_enabled,
        },
        "budgets": {
            "max_specialist_concurrency": config.max_specialist_concurrency,
            "specialist_timeout_seconds": config.specialist_timeout_seconds,
            "max_investigation_seconds": config.max_investigation_seconds,
            "max_specialist_retries": config.max_specialist_retries,
            "max_llm_calls": config.max_llm_calls,
            "max_evidence_items": config.max_evidence_items,
            "max_samples_per_metric": config.max_samples_per_metric,
            "max_window_seconds": config.max_window_seconds,
            "max_historical_results": config.max_historical_results,
        },
        "batch6_compatibility_status": BATCH6_COMPATIBILITY_STATUS,
        "batch6_deferred_items": list(BATCH6_DEFERRED_ITEMS),
    }



def _persist_multi_agent_run(
    db: Session,
    *,
    actor: str,
    cluster_id: str,
    authorized_incident: Any,
    request_body: MultiAgentInvestigationBody,
    result: Any,
    serialized: dict[str, Any],
) -> str | None:
    """Write AuditEvent for every run and optional IncidentInvestigation row (no auto-resolve)."""
    logger = logging.getLogger(__name__)
    persisted_id: str | None = None
    cluster_uuid = uuid.UUID(str(cluster_id))
    evidence_refs = list(
        dict.fromkeys(
            ref
            for f in result.findings
            for ref in (f.supporting_evidence_refs or ())
        )
    )[:100]

    if authorized_incident is not None:
        inv_row = IncidentInvestigation(
            incident_id=authorized_incident.id,
            cluster_id=cluster_uuid,
            ephemeral_investigation_id=uuid.UUID(str(result.correlation_id)),
            intent_json={
                "source": "multi_agent_specialists",
                "namespace": request_body.namespace,
                "workload": request_body.workload,
                "incident_type": request_body.incident_type,
            },
            trace_json={
                "correlation_id": result.correlation_id,
                "specialist_executions": serialized.get("specialist_executions", []),
                "conflicts": serialized.get("conflicts", []),
                "incomplete_evidence": bool(result.incomplete_evidence),
                "missing_evidence": list(result.missing_evidence),
                "duration_ms": int(result.duration_ms),
            },
            evidence_explorer_json={
                "findings": serialized.get("findings", [])[:50],
            },
            explainable_rca_json={
                "probable_root_cause": result.probable_root_cause,
                "probable_root_cause_kind": result.probable_root_cause_kind.value,
                "confidence": result.confidence,
                "confidence_justification": result.confidence_justification,
                "alternative_hypotheses": list(result.alternative_hypotheses),
                "human_verification_required": True,
                "rca_provenance": "llm_classified",
            },
            evidence_refs_json=evidence_refs,
            symptom_codes=list(result.confirmed_symptoms),
            snapshot_available=True,
        )
        db.add(inv_row)
        db.flush()
        persisted_id = str(inv_row.id)

    db.add(
        AuditEvent(
            cluster_id=cluster_uuid,
            actor=actor,
            event_type="multi_agent_investigation_run",
            details={
                "correlation_id": result.correlation_id,
                "incident_id": str(authorized_incident.id) if authorized_incident is not None else None,
                "investigation_id": persisted_id,
                "namespace": request_body.namespace,
                "workload": request_body.workload,
                "specialist_statuses": {
                    e.specialist_id: e.status.value for e in result.specialist_executions
                },
                "conflict_count": len(result.conflicts),
                "incomplete_evidence": bool(result.incomplete_evidence),
                "duration_ms": int(result.duration_ms),
            },
        )
    )
    try:
        db.commit()
    except Exception as exc:  # noqa: BLE001 — preserve result if audit/DB commit fails transiently
        db.rollback()
        logger.warning("Failed to commit multi-agent audit/investigation record: %s", exc)
        return None
    return persisted_id


@router.post("/investigations/multi-agent")
def run_multi_agent_investigation(
    body: MultiAgentInvestigationBody,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    config: AIEvolutionConfig = Depends(_get_config),
) -> dict[str, Any]:
    if not config.multi_agent_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Multi-agent investigation is disabled (AI_EVOLUTION_MULTI_AGENT_ENABLED=false).",
        )
    authorized_cluster_id = _require_cluster_access(db, body.cluster_id, current_user)
    timeout_s = max(1, int(config.specialist_timeout_seconds))

    orchestrator = InvestigationOrchestrator(
        [
            KubernetesWorkloadSpecialist(
                build_readonly_mcp_adapter(
                    operation="list_pods",
                    source_name="mcp:workload",
                    route_fn=route_mcp_operation,
                    session_factory=SessionLocal,
                    current_user=current_user,
                    timeout_seconds=timeout_s,
                )
            ),
            LogsAndEventsSpecialist(
                build_composite_readonly_adapter(
                    [
                        build_readonly_mcp_adapter(
                            operation="list_events",
                            source_name="mcp:logs_events",
                            route_fn=route_mcp_operation,
                            session_factory=SessionLocal,
                            current_user=current_user,
                            timeout_seconds=timeout_s,
                        ),
                        build_readonly_mcp_adapter(
                            operation="get_pod_logs",
                            source_name="mcp:logs_events",
                            route_fn=route_mcp_operation,
                            session_factory=SessionLocal,
                            current_user=current_user,
                            timeout_seconds=timeout_s,
                        ),
                    ]
                )
            ),
            MetricsPerformanceSpecialist(
                build_readonly_mcp_adapter(
                    operation="get_pod_metrics",
                    source_name="mcp:metrics",
                    route_fn=route_mcp_operation,
                    session_factory=SessionLocal,
                    current_user=current_user,
                    timeout_seconds=timeout_s,
                )
            ),
            NetworkDependencySpecialist(
                build_composite_readonly_adapter(
                    [
                        build_readonly_mcp_adapter(
                            operation="list_services",
                            source_name="mcp:network",
                            route_fn=route_mcp_operation,
                            session_factory=SessionLocal,
                            current_user=current_user,
                            timeout_seconds=timeout_s,
                        ),
                        build_readonly_mcp_adapter(
                            operation="list_ingresses",
                            source_name="mcp:network",
                            route_fn=route_mcp_operation,
                            session_factory=SessionLocal,
                            current_user=current_user,
                            timeout_seconds=timeout_s,
                        ),
                    ]
                )
            ),
            ConfigAndChangeSpecialist(
                build_readonly_mcp_adapter(
                    operation="list_deployments",
                    source_name="mcp:config",
                    route_fn=route_mcp_operation,
                    session_factory=SessionLocal,
                    current_user=current_user,
                    timeout_seconds=timeout_s,
                )
            ),
        ],
        config=config,
    )
    req = InvestigationRequest(
        cluster_id=authorized_cluster_id,
        namespace=body.namespace,
        workload=body.workload,
        incident_type=body.incident_type,
        symptom_codes=tuple(body.symptom_codes),
        requested_specialists=tuple(body.requested_specialists) if body.requested_specialists is not None else None,
        context=body.context,
    )
    authorized_incident = None
    if body.incident_id:
        if not _incident_memory_schema_ready(db.get_bind()):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Incident memory schema is not migrated yet.",
            )
        try:
            authorized_incident = get_authorized_incident(
                db,
                body.incident_id,
                current_user,
                cluster_id=authorized_cluster_id,
                surface="multi_agent_investigation",
            )
        except (IncidentAuthorizationError, IncidentNotFoundError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Incident not found.",
            ) from exc

    try:
        result = orchestrator.investigate(req)
    except InvestigationConcurrencyLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc

    serialized = _serialize(result)
    persisted_investigation_id = _persist_multi_agent_run(
        db,
        actor=current_user.username,
        cluster_id=authorized_cluster_id,
        authorized_incident=authorized_incident,
        request_body=body,
        result=result,
        serialized=serialized,
    )
    if persisted_investigation_id:
        serialized["persisted_investigation_id"] = persisted_investigation_id
    return serialized


@router.post("/predictive/evaluate")
def evaluate_predictive_risk(
    body: PredictiveEvaluateBody,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    config: AIEvolutionConfig = Depends(_get_config),
) -> dict[str, Any]:
    if not config.predictive_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Predictive intelligence is disabled (AI_EVOLUTION_PREDICTIVE_ENABLED=false).",
        )
    authorized_cluster_id = _require_cluster_access(db, body.cluster_id, current_user)

    engine = PredictiveIntelligenceEngine(config=config)
    series = MetricSeriesInput(
        cluster_id=authorized_cluster_id,
        resource_identity=body.resource_identity,
        metric_name=body.metric_name,
        category=body.category,
        samples=tuple(body.samples),
        limit_value=body.limit_value,
        unit=body.unit,
        scrape_coverage_ratio=body.scrape_coverage_ratio,
    )
    record = engine.evaluate_series(
        series,
        expected_cluster_id=authorized_cluster_id,
        horizon_seconds=body.prediction_horizon_seconds,
    )
    payload = _serialize(record)
    payload["batch6_compatibility_status"] = BATCH6_COMPATIBILITY_STATUS
    payload["batch6_deferred_items"] = list(BATCH6_DEFERRED_ITEMS)
    return payload


@router.post("/historical/match")
def match_historical_incidents(
    body: HistoricalMatchBody,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    authorized: frozenset[str] = Depends(get_authorized_cluster_ids),
    config: AIEvolutionConfig = Depends(_get_config),
) -> dict[str, Any]:
    if not config.historical_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Historical incident intelligence is disabled (AI_EVOLUTION_HISTORICAL_ENABLED=false).",
        )
    authorized_target_id = _require_cluster_access(db, body.target_cluster_id, current_user)

    candidates, retrieval_status = retrieve_authorized_historical_records(
        db,
        authorized_cluster_ids=authorized,
        target_cluster_id=authorized_target_id,
        lookback_days=min(body.lookback_days, config.historical_lookback_days),
        max_rows=100,
    )
    if retrieval_status in {"unauthorized"}:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_UNIFORM_CLUSTER_NOT_FOUND,
        )

    matcher = HistoricalIncidentMatcher(config=config)
    try:
        matches = matcher.find_similar(
            authorized_cluster_ids=authorized,
            target_cluster_id=authorized_target_id,
            target_namespace=body.target_namespace,
            target_resource_kind=body.target_resource_kind,
            target_workload=body.target_workload,
            target_category=body.target_category,
            target_symptoms=body.target_symptoms,
            target_error_patterns=body.target_error_patterns,
            candidates=candidates,
        )
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_UNIFORM_CLUSTER_NOT_FOUND,
        ) from exc

    return {
        "target_cluster_id": authorized_target_id,
        "retrieval_status": retrieval_status,
        "match_count": len(matches),
        "matches": _serialize(matches),
    }
