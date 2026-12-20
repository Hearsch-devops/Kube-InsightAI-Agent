"""Deterministic, read-only, manual post-remediation resolution verification (Phase 5D).

Routes all Kubernetes reads exclusively through route_mcp_operation() using the
existing 15 read-only MCP operations. Zero write operations, zero LLM calls,
zero background schedulers.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import (
    AuditEvent,
    Incident,
    RemediationProposal,
    ResolutionVerification,
    User,
    utc_now,
)
from app.langgraph.incident_memory import redact_text
from app.monitoring.incident_metrics import (
    VERIFICATION_RUNS_TOTAL,
    VERIFICATION_STREAK_RESETS_TOTAL,
)
from app.services.cluster_mcp_router import ClusterRoutingError, route_mcp_operation
from app.services.incident_service import (
    IncidentNotFoundError,
    get_authorized_incident,
)

POLICY_VERSION = "rv_v1"

# Five distinct per-check statuses (never flattened to pass/fail)
CHECK_SYMPTOM_ABSENT = "symptom_absent"
CHECK_SYMPTOM_PERSISTS = "symptom_persists"
CHECK_EVIDENCE_UNAVAILABLE = "evidence_unavailable"
CHECK_NOT_APPLICABLE = "not_applicable"
CHECK_UNSUPPORTED = "unsupported"

UNSUPPORTED_RESOURCE_KINDS = frozenset(
    {"statefulset", "daemonset", "job", "cronjob", "endpoint", "endpoints", "endpointslice"}
)


@dataclass(frozen=True)
class VerificationPolicy:
    policy_version: str = POLICY_VERSION
    min_clean_runs: int = 2
    min_interval_seconds: int = 120
    max_window_seconds: int = 1800
    max_retries: int = 1
    max_resources: int = 20
    max_check_chars: int = 2000


DEFAULT_POLICY = VerificationPolicy()


def _make_check(name: str, status: str, detail: str, operation: str | None = None) -> dict[str, Any]:
    return {
        "check": name,
        "status": status,
        "operation": operation,
        "detail": redact_text(detail, max_chars=DEFAULT_POLICY.max_check_chars),
    }


def _evaluate_deployment_profile(
    deployments: list[dict[str, Any]],
    workload_name: str,
    expected_zero: bool = False,
) -> list[dict[str, Any]]:
    matched = [
        d for d in deployments
        if str(d.get("name", "")).lower() == workload_name.lower()
    ]
    if not matched:
        return [
            _make_check(
                "deployment_replicas",
                CHECK_EVIDENCE_UNAVAILABLE,
                f"Deployment '{workload_name}' was not found in list_deployments output.",
                "list_deployments",
            )
        ]

    dep = matched[0]
    desired = dep.get("replicas")
    if desired is None:
        desired = dep.get("desired_replicas")
    available = dep.get("available_replicas")
    ready = dep.get("ready_replicas")

    checks: list[dict[str, Any]] = []
    if desired == 0 and not expected_zero:
        checks.append(
            _make_check(
                "deployment_replicas",
                CHECK_EVIDENCE_UNAVAILABLE,
                "Desired replicas is 0; cannot assume healthy without explicit scale-to-zero expectation.",
                "list_deployments",
            )
        )
    elif desired is not None and available is not None and ready is not None:
        if int(available) >= int(desired) and int(ready) >= int(desired):
            checks.append(
                _make_check(
                    "deployment_replicas",
                    CHECK_SYMPTOM_ABSENT,
                    f"Deployment ready/available ({ready}/{available}) meets desired ({desired}).",
                    "list_deployments",
                )
            )
        else:
            checks.append(
                _make_check(
                    "deployment_replicas",
                    CHECK_SYMPTOM_PERSISTS,
                    f"Deployment ready/available ({ready}/{available}) below desired ({desired}).",
                    "list_deployments",
                )
            )
    else:
        checks.append(
            _make_check(
                "deployment_replicas",
                CHECK_EVIDENCE_UNAVAILABLE,
                "Missing replica fields in list_deployments output.",
                "list_deployments",
            )
        )

    # Current MCP server does not expose updated_replicas or rollout conditions.
    checks.append(
        _make_check(
            "deployment_rollout_completion",
            CHECK_UNSUPPORTED,
            "updated_replicas and rollout conditions are not exposed by current read-only MCP operations.",
            "list_deployments",
        )
    )
    return checks


def _evaluate_pod_profile(
    pods: list[dict[str, Any]],
    target_name: str,
    symptom_codes: list[str],
) -> list[dict[str, Any]]:
    matched = [
        p for p in pods
        if target_name.lower() in str(p.get("name", "")).lower()
    ][: DEFAULT_POLICY.max_resources]

    if not matched:
        return [
            _make_check(
                "pod_health",
                CHECK_EVIDENCE_UNAVAILABLE,
                f"No pods matching '{target_name}' were found in list_pods output.",
                "list_pods",
            )
        ]

    failing_reasons: list[str] = []
    for pod in matched:
        phase = str(pod.get("status") or pod.get("phase") or "").strip()
        if phase and phase.lower() not in ("running", "succeeded"):
            failing_reasons.append(f"{pod.get('name')}: phase={phase}")
        for cs in pod.get("container_statuses") or []:
            if not isinstance(cs, dict):
                continue
            if cs.get("ready") is False:
                failing_reasons.append(f"{pod.get('name')}/{cs.get('name')}: ready=False")
            waiting_reason = str(cs.get("waiting_reason") or cs.get("reason") or "")
            if waiting_reason in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull"):
                failing_reasons.append(f"{pod.get('name')}/{cs.get('name')}: {waiting_reason}")

    if failing_reasons:
        return [
            _make_check(
                "pod_health",
                CHECK_SYMPTOM_PERSISTS,
                "; ".join(failing_reasons[:5]),
                "list_pods",
            )
        ]

    return [
        _make_check(
            "pod_health",
            CHECK_SYMPTOM_ABSENT,
            f"All {len(matched)} matching pod(s) appear Running/Ready with no active crash/image-pull state.",
            "list_pods",
        )
    ]


def _classify_run_status(checks: list[dict[str, Any]]) -> str:
    statuses = [c["status"] for c in checks]
    if any(s == CHECK_SYMPTOM_PERSISTS for s in statuses):
        if any(s == CHECK_SYMPTOM_ABSENT for s in statuses):
            return "partially_recovered"
        return "unresolved"
    if any(s in (CHECK_EVIDENCE_UNAVAILABLE, CHECK_UNSUPPORTED) for s in statuses):
        return "inconclusive"
    if statuses and all(s in (CHECK_SYMPTOM_ABSENT, CHECK_NOT_APPLICABLE) for s in statuses):
        if any(s == CHECK_SYMPTOM_ABSENT for s in statuses):
            return "recovered"
    return "inconclusive"


def _compute_streak_update(
    *,
    previous_streak: int,
    last_eligible_completed_at: datetime | None,
    run_status: str,
    now: datetime,
    policy: VerificationPolicy,
) -> tuple[int, str, bool, bool]:
    """Return (new_streak, aggregate_status, eligible_for_streak, too_soon)."""
    if run_status == "recovered":
        if last_eligible_completed_at is not None:
            prev_dt = last_eligible_completed_at
            if prev_dt.tzinfo is None:
                prev_dt = prev_dt.replace(tzinfo=timezone.utc)
            elapsed = (now - prev_dt).total_seconds()
            if elapsed < policy.min_interval_seconds:
                agg = "recovered" if previous_streak >= policy.min_clean_runs else "pending"
                return previous_streak, agg, False, True

        new_streak = previous_streak + 1
        agg = "recovered" if new_streak >= policy.min_clean_runs else "pending"
        return new_streak, agg, True, False

    if run_status in ("unresolved", "partially_recovered", "inconclusive"):
        if previous_streak > 0:
            VERIFICATION_STREAK_RESETS_TOTAL.inc()
        return 0, run_status, True, False

    return previous_streak, "pending", False, False


async def run_resolution_verification(
    db: Session,
    current_user: User,
    *,
    incident_id: str | uuid.UUID,
    proposal_id: int | None = None,
    idempotency_key: str | None = None,
    expected_zero_replicas: bool = False,
    policy: VerificationPolicy = DEFAULT_POLICY,
    router_fn: Callable[..., Awaitable[dict[str, Any]]] | None = None,
) -> ResolutionVerification:
    """Execute one manual, read-only verification run strictly via route_mcp_operation()."""
    incident = get_authorized_incident(
        db,
        incident_id,
        current_user,
        for_update=True,
        surface="verification_run",
    )

    if idempotency_key:
        existing = db.scalar(
            select(ResolutionVerification).where(
                ResolutionVerification.incident_id == incident.id,
                ResolutionVerification.idempotency_key == idempotency_key,
            )
        )
        if existing is not None:
            return existing

    if proposal_id is not None:
        proposal = db.get(RemediationProposal, proposal_id)
        if proposal is None or proposal.cluster_id != incident.cluster_id:
            raise IncidentNotFoundError("Remediation proposal not found in this cluster.")

    started_at = utc_now()
    mcp_router = router_fn or route_mcp_operation
    checks: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    failure_reasons: list[str] = []

    kind_l = (incident.resource_kind or "").strip().lower()
    workload = incident.workload_name or incident.resource_name or ""
    symptoms = list(incident.symptom_codes or [])

    if "memorypressure" in {s.lower() for s in symptoms}:
        checks.append(
            _make_check(
                "node_memory_pressure",
                CHECK_EVIDENCE_UNAVAILABLE,
                "Node MemoryPressure cannot be verified from pod readiness alone.",
                "get_node_scheduling_details",
            )
        )

    if kind_l in UNSUPPORTED_RESOURCE_KINDS:
        checks.append(
            _make_check(
                "workload_profile",
                CHECK_UNSUPPORTED,
                f"Resource kind '{incident.resource_kind}' has no dedicated read-only MCP verification profile.",
            )
        )
    elif kind_l == "deployment":
        try:
            res = await mcp_router(
                db,
                cluster_id=incident.cluster_id,
                operation="list_deployments",
                parameters={"namespace": incident.namespace} if incident.namespace else {},
                current_user=current_user,
            )
            evidence_refs.append(f"verify:list_deployments:{incident.namespace or 'all'}")
            data = res.get("data") if isinstance(res, dict) else []
            dep_list = data if isinstance(data, list) else []
            checks.extend(_evaluate_deployment_profile(dep_list, workload, expected_zero=expected_zero_replicas))
        except (ClusterRoutingError, Exception) as exc:
            failure_reasons.append(f"list_deployments failed: {type(exc).__name__}")
            checks.append(
                _make_check(
                    "deployment_replicas",
                    CHECK_EVIDENCE_UNAVAILABLE,
                    f"Read-only MCP call failed: {type(exc).__name__}",
                    "list_deployments",
                )
            )
    elif kind_l == "pod":
        try:
            res = await mcp_router(
                db,
                cluster_id=incident.cluster_id,
                operation="list_pods",
                parameters={"namespace": incident.namespace} if incident.namespace else {},
                current_user=current_user,
            )
            evidence_refs.append(f"verify:list_pods:{incident.namespace or 'all'}")
            data = res.get("data") if isinstance(res, dict) else []
            pod_list = data if isinstance(data, list) else []
            checks.extend(_evaluate_pod_profile(pod_list, workload, symptoms))
        except (ClusterRoutingError, Exception) as exc:
            failure_reasons.append(f"list_pods failed: {type(exc).__name__}")
            checks.append(
                _make_check(
                    "pod_health",
                    CHECK_EVIDENCE_UNAVAILABLE,
                    f"Read-only MCP call failed: {type(exc).__name__}",
                    "list_pods",
                )
            )
    else:
        checks.append(
            _make_check(
                "workload_profile",
                CHECK_UNSUPPORTED,
                f"No deterministic verification profile defined for resource kind '{incident.resource_kind or 'unknown'}'.",
            )
        )

    completed_at = utc_now()
    run_status = _classify_run_status(checks)

    last_eligible = db.scalar(
        select(ResolutionVerification)
        .where(
            ResolutionVerification.incident_id == incident.id,
            ResolutionVerification.cluster_id == incident.cluster_id,
            ResolutionVerification.eligible_for_streak.is_(True),
        )
        .order_by(ResolutionVerification.run_sequence.desc())
        .limit(1)
    )
    last_seq = db.scalar(
        select(ResolutionVerification.run_sequence)
        .where(ResolutionVerification.incident_id == incident.id)
        .order_by(ResolutionVerification.run_sequence.desc())
        .limit(1)
    )
    next_seq = (int(last_seq) if last_seq is not None else 0) + 1

    new_streak, agg_status, eligible, too_soon = _compute_streak_update(
        previous_streak=int(incident.clean_run_streak or 0),
        last_eligible_completed_at=last_eligible.completed_at if last_eligible else None,
        run_status=run_status,
        now=completed_at,
        policy=policy,
    )

    if too_soon:
        failure_reasons.append(
            f"Run executed before minimum interval ({policy.min_interval_seconds}s); persisted but excluded from clean-run streak."
        )

    run = ResolutionVerification(
        id=uuid.uuid4(),
        incident_id=incident.id,
        proposal_id=proposal_id,
        cluster_id=incident.cluster_id,
        triggered_by=current_user.id,
        run_sequence=next_seq,
        run_status=run_status,
        aggregate_status_after=agg_status,
        clean_run_streak_after=new_streak,
        eligible_for_streak=eligible,
        too_soon=too_soon,
        checks_json=checks,
        evidence_refs_json=evidence_refs,
        failure_reasons_json=failure_reasons,
        policy_version=policy.policy_version,
        window_seconds=int(max(0, (completed_at - started_at).total_seconds())),
        idempotency_key=idempotency_key,
        notes=None,
        started_at=started_at,
        completed_at=completed_at,
    )

    db.add(run)
    incident.verification_status = agg_status
    incident.clean_run_streak = new_streak
    incident.last_verified_at = completed_at
    incident.updated_at = completed_at
    db.add(
        AuditEvent(
            cluster_id=incident.cluster_id,
            proposal_id=proposal_id,
            actor=current_user.username,
            event_type="incident_verification_recorded",
            details={
                "incident_id": str(incident.id),
                "verification_id": str(run.id),
                "run_status": run_status,
                "aggregate_status_after": agg_status,
                "clean_run_streak_after": new_streak,
                "eligible_for_streak": eligible,
                "too_soon": too_soon,
                "policy_version": policy.policy_version,
            },
            created_at=completed_at,
        )
    )
    db.commit()
    db.refresh(run)
    VERIFICATION_RUNS_TOTAL.labels(outcome="too_soon" if too_soon else run_status).inc()
    return run
