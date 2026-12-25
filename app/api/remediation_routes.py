
import os

import httpx

from typing import Literal
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth import (
    get_current_user,
    get_db,
    oauth2_scheme,
    require_roles,
)

from fastapi import Query
from app.database import (
    ApprovalDecision,
    AuditEvent,
    Cluster,
    RemediationProposal,
    User,
    UserNotification,
    utc_now,
)
from app.monitoring.incident_metrics import INCIDENT_AUTH_DENIALS_TOTAL
from app.services.blast_radius import (
    enforce_action_rate_limit,
    enforce_approval_ttl,
    enforce_deletion_rate_limit,
)
from app.services.remediation_lifecycle import (
    PHASE4_ACTIONS,
    ApprovalBindingError,
    LifecycleTransitionError,
    build_approval_binding_payload,
    build_rollback_proposal_spec,
    compute_approval_binding_hash,
    get_action_risk_level,
    is_phase4_action,
    verify_approval_binding,
)
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    get_cluster,
    get_user_cluster_role,
    list_clusters,
)

router = APIRouter(prefix="/remediation", tags=["Remediation"])

Decision = Literal["approve", "reject"]

logger = logging.getLogger(__name__)

class DecisionRequest(BaseModel):
    comment: str | None = Field(default=None, max_length=2000)

class ExecutionRequest(BaseModel):
    confirmed: bool = Field(...)

class ProposalResponse(BaseModel):
    id: int
    cluster_id: str | None = None
    action: str
    namespace: str
    deployment: str | None
    resource_kind: str
    resource_name: str
    reason: str
    status: str
    execution_enabled: bool
    execution_status: str
    requested_by: str | None
    first_approved_by: str | None = None
    first_approved_at: str | None = None
    second_approved_by: str | None = None
    second_approved_at: str | None = None
    approvals_count: int = 0
    action_params: dict | None = None
    approval_binding_hash: str | None = None
    risk_level: str | None = None
    pre_state: dict | None = None
    verification_status: str | None = None
    verification_evidence: dict | None = None
    expires_at: str | None = None
    parent_proposal_id: int | None = None
    created_at: str


def proposal_response(proposal: RemediationProposal) -> dict:
    resource_kind = proposal.resource_kind or "Deployment"
    resource_name = (
        proposal.resource_name
        or proposal.deployment
        or ""
    )
    approvals_count = sum(
        1
        for val in (
            getattr(proposal, "first_approved_by", None),
            getattr(proposal, "second_approved_by", None),
        )
        if val
    )
    first_at = getattr(proposal, "first_approved_at", None)
    second_at = getattr(proposal, "second_approved_at", None)

    return {
        "id": proposal.id,
        "cluster_id": str(proposal.cluster_id) if proposal.cluster_id is not None else None,
        "action": proposal.action,
        "namespace": proposal.namespace,
        "deployment": (
            proposal.deployment
            if resource_kind == "Deployment"
            else None
        ),
        "resource_kind": resource_kind,
        "resource_name": resource_name,
        "reason": proposal.reason,
        "status": proposal.status,
        "execution_enabled": False,
        "execution_status": proposal.execution_status,
        "requested_by": proposal.requested_by,
        "first_approved_by": getattr(proposal, "first_approved_by", None),
        "first_approved_at": first_at.isoformat() if first_at is not None else None,
        "second_approved_by": getattr(proposal, "second_approved_by", None),
        "second_approved_at": second_at.isoformat() if second_at is not None else None,
        "approvals_count": approvals_count,
        "action_params": getattr(proposal, "action_params", None),
        "approval_binding_hash": getattr(proposal, "approval_binding_hash", None),
        "risk_level": getattr(proposal, "risk_level", None),
        "pre_state": getattr(proposal, "pre_state", None),
        "verification_status": getattr(proposal, "verification_status", None),
        "verification_evidence": getattr(proposal, "verification_evidence", None),
        "expires_at": (
            proposal.expires_at.isoformat()
            if getattr(proposal, "expires_at", None) is not None
            else None
        ),
        "parent_proposal_id": getattr(proposal, "parent_proposal_id", None),
        "created_at": proposal.created_at.isoformat(),
    }



def _authorize_proposal_cluster(
    db: Session,
    proposal: RemediationProposal | None,
    current_user: User,
    *,
    surface: str,
) -> Cluster:
    """Authorize access to a proposal's cluster; return uniform 404 to prevent IDOR."""
    if proposal is None or proposal.cluster_id is None:
        raise HTTPException(status_code=404, detail="Proposal not found")
    try:
        return get_cluster(db, proposal.cluster_id, current_user)
    except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface=surface).inc()
        raise HTTPException(status_code=404, detail="Proposal not found") from exc


@router.get("/proposals", response_model=list[ProposalResponse])
def list_proposals(
    cluster_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if cluster_id is not None:
        try:
            target = get_cluster(db, cluster_id, current_user)
        except (ClusterNotFoundError, ClusterAccessDeniedError, ClusterRevokedError) as exc:
            INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="remediation_list").inc()
            raise HTTPException(status_code=404, detail="Cluster not found") from exc
        allowed_cluster_ids = [target.id]
    else:
        allowed_clusters = list_clusters(db, current_user)
        allowed_cluster_ids = [c.id for c in allowed_clusters if c.status != "revoked"]

    if not allowed_cluster_ids:
        return []

    query = select(RemediationProposal).where(
        RemediationProposal.cluster_id.in_(allowed_cluster_ids)
    )

    proposals = db.scalars(
        query.order_by(RemediationProposal.created_at.desc())
    ).all()

    role_cache: dict[str, str | None] = {}
    visible: list[RemediationProposal] = []
    for proposal in proposals:
        cid_key = str(proposal.cluster_id)
        if cid_key not in role_cache:
            role_cache[cid_key] = get_user_cluster_role(
                db, current_user, proposal.cluster_id
            )
        cluster_role = role_cache[cid_key]
        if cluster_role in ("admin", "approver"):
            visible.append(proposal)
        elif cluster_role == "user" and proposal.requested_by == current_user.username:
            visible.append(proposal)

    return [proposal_response(item) for item in visible]

@router.get(
    "/proposals/{proposal_id}",
    response_model=ProposalResponse,
)
def get_proposal(
    proposal_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    proposal = db.get(RemediationProposal, proposal_id)
    _authorize_proposal_cluster(db, proposal, current_user, surface="remediation_get")

    caller_cluster_role = get_user_cluster_role(
        db, current_user, proposal.cluster_id
    )
    if (
        caller_cluster_role == "user"
        and proposal.requested_by != current_user.username
    ):
        raise HTTPException(
            status_code=404,
            detail="Proposal not found",
        )

    return proposal_response(proposal)

@router.get("/proposals/{proposal_id}/history")
def get_proposal_history(
    proposal_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    proposal = db.get(RemediationProposal, proposal_id)
    _authorize_proposal_cluster(db, proposal, current_user, surface="remediation_history")
    if get_user_cluster_role(db, current_user, proposal.cluster_id) not in ("admin", "approver"):
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="remediation_history").inc()
        raise HTTPException(
            status_code=403,
            detail="Only approvers and admins on this cluster can view proposal history.",
        )

    decisions = db.scalars(
        select(ApprovalDecision)
        .where(ApprovalDecision.proposal_id == proposal_id)
        .order_by(ApprovalDecision.decided_at.desc())
    ).all()

    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.proposal_id == proposal_id)
        .order_by(AuditEvent.created_at.desc())
    ).all()

    return {
        "proposal": proposal_response(proposal),
        "decisions": [
            {
                "id": item.id,
                "decided_by": item.decided_by,
                "decision": item.decision,
                "comment": item.comment,
                "decided_at": item.decided_at.isoformat(),
            }
            for item in decisions
        ],
        "audit_events": [
            {
                "id": item.id,
                "actor": item.actor,
                "event_type": item.event_type,
                "details": item.details,
                "created_at": item.created_at.isoformat(),
            }
            for item in events
        ],
    }

def _get_requester_cluster_role(
    db: Session,
    proposal: RemediationProposal,
) -> str:
    """Resolve the requester's role on the proposal's target cluster."""
    if not proposal.requested_by or proposal.cluster_id is None:
        return "user"
    requester = db.scalar(
        select(User).where(User.username == proposal.requested_by)
    )
    if requester is None:
        return "user"
    return get_user_cluster_role(db, requester, proposal.cluster_id) or "user"


def decide_proposal(
    proposal_id: int,
    decision: Decision,
    payload: DecisionRequest,
    db: Session,
    current_user: User,
) -> dict:
    if decision not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="Invalid decision")

    target_proposal = db.get(RemediationProposal, proposal_id)
    _authorize_proposal_cluster(
        db,
        target_proposal,
        current_user,
        surface=f"remediation_{decision}",
    )

    caller_cluster_role = get_user_cluster_role(
        db, current_user, target_proposal.cluster_id
    )
    if caller_cluster_role not in ("approver", "admin"):
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface=f"remediation_{decision}").inc()
        raise HTTPException(
            status_code=403,
            detail="Only approvers and admins assigned to this cluster can decide proposals.",
        )

    now = utc_now()
    admin_self_approved = False
    phase4 = is_phase4_action(target_proposal.action)
    approval_stage: int | None = None
    computed_binding_hash: str | None = None

    if phase4 and decision == "approve":
        if not (getattr(target_proposal, "target_uid", None) or "").strip():
            raise HTTPException(
                status_code=409,
                detail="Phase 4 actions require a mandatory target UID before approval.",
            )
        existing_hash = getattr(target_proposal, "approval_binding_hash", None)
        if existing_hash:
            try:
                computed_binding_hash = verify_approval_binding(
                    target_proposal, existing_hash
                )
            except ApprovalBindingError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
        else:
            computed_binding_hash = compute_approval_binding_hash(
                build_approval_binding_payload(target_proposal)
            )
        # Enforce explicit expiry before accepting any approval stage.
        enforce_approval_ttl(target_proposal, now=now, strict=False)

    if decision == "reject":
        allowed_from = ("proposed", "pending_approval", "awaiting_second_approval")
        new_status = "rejected"
        event_type = "proposal_rejected"
        update_values = {
            "status": new_status,
            "execution_enabled": False,
        }
    else:
        requester_cluster_role = _get_requester_cluster_role(db, target_proposal)

        if target_proposal.status in ("proposed", "pending_approval"):
            allowed_from = ("proposed", "pending_approval")
            if phase4:
                # Every Phase 4 action requires TWO distinct same-cluster approvals
                # regardless of requester role (no solo admin or self-approval).
                approval_stage = 1
                new_status = "awaiting_second_approval"
                event_type = "proposal_first_approved"
                update_values = {
                    "status": new_status,
                    "execution_enabled": False,
                    "first_approved_by": current_user.username,
                    "first_approved_at": now,
                    "approval_binding_hash": computed_binding_hash,
                    "risk_level": getattr(target_proposal, "risk_level", None)
                    or get_action_risk_level(target_proposal.action),
                }
            elif requester_cluster_role == "approver":
                # Approver-raised requests require 2 distinct same-cluster approvals.
                new_status = "awaiting_second_approval"
                event_type = "proposal_first_approved"
                update_values = {
                    "status": new_status,
                    "execution_enabled": False,
                    "first_approved_by": current_user.username,
                    "first_approved_at": now,
                }
            elif requester_cluster_role == "admin":
                # Admin-raised requests may be approved solo by a same-cluster admin.
                if caller_cluster_role != "admin":
                    INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="remediation_approve").inc()
                    raise HTTPException(
                        status_code=403,
                        detail="Only an admin on this cluster can approve an admin-raised proposal.",
                    )
                new_status = "approved"
                event_type = "proposal_approved"
                admin_self_approved = (
                    target_proposal.requested_by == current_user.username
                )
                update_values = {
                    "status": new_status,
                    "execution_enabled": False,
                    "first_approved_by": current_user.username,
                    "first_approved_at": now,
                }
            else:
                # User-raised requests require 1 same-cluster approver or admin.
                new_status = "approved"
                event_type = "proposal_approved"
                update_values = {
                    "status": new_status,
                    "execution_enabled": False,
                    "first_approved_by": current_user.username,
                    "first_approved_at": now,
                }
        elif target_proposal.status == "awaiting_second_approval":
            allowed_from = ("awaiting_second_approval",)
            if target_proposal.first_approved_by == current_user.username:
                INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="remediation_second_approval").inc()
                raise HTTPException(
                    status_code=403,
                    detail="A second distinct approver or admin on this cluster is required.",
                )
            approval_stage = 2
            new_status = "approved"
            event_type = "proposal_approved"
            update_values = {
                "status": new_status,
                "execution_enabled": False,
                "second_approved_by": current_user.username,
                "second_approved_at": now,
            }
            if phase4 and computed_binding_hash:
                update_values["approval_binding_hash"] = computed_binding_hash
        else:
            raise HTTPException(
                status_code=409,
                detail="Proposal has already been decided",
            )

    try:
        # Atomically update only if still in the expected status.
        result = db.execute(
            update(RemediationProposal)
            .where(
                RemediationProposal.id == proposal_id,
                RemediationProposal.status.in_(allowed_from),
            )
            .values(**update_values)
            .execution_options(synchronize_session=False)
        )

        if result.rowcount != 1:
            db.rollback()

            proposal_exists = db.scalar(
                select(RemediationProposal.id).where(
                    RemediationProposal.id == proposal_id
                )
            )
            if proposal_exists is None:
                raise HTTPException(status_code=404, detail="Proposal not found")
            raise HTTPException(
                status_code=409,
                detail="Proposal has already been decided",
            )

        proposal = db.get(RemediationProposal, proposal_id)
        if proposal is None:
            db.rollback()
            raise HTTPException(status_code=404, detail="Proposal not found")

        db.add(
            ApprovalDecision(
                proposal_id=proposal_id,
                decided_by=current_user.username,
                decision=decision,
                comment=payload.comment,
                approval_stage=approval_stage,
                binding_hash=computed_binding_hash,
            )
        )

        db.add(
            AuditEvent(
                cluster_id=proposal.cluster_id,
                proposal_id=proposal_id,
                actor=current_user.username,
                event_type=event_type,
                details={
                    "decision": decision,
                    "caller_cluster_role": caller_cluster_role,
                    "new_status": new_status,
                    "admin_self_approved": admin_self_approved,
                    "namespace": proposal.namespace,
                    "resource_kind": proposal.resource_kind or "Deployment",
                    "resource_name": (
                        proposal.resource_name
                        or proposal.deployment
                        or ""
                    ),
                    "deployment": proposal.deployment,
                    "approval_stage": approval_stage,
                    "binding_hash": computed_binding_hash,
                    "risk_level": getattr(proposal, "risk_level", None)
                    or get_action_risk_level(proposal.action),
                    "execution_enabled": False,
                },
            )
        )

        if proposal.requested_by:
            resource_kind = proposal.resource_kind or "Deployment"
            resource_name = (
                proposal.resource_name
                or proposal.deployment
                or ""
            )

            if new_status == "awaiting_second_approval":
                notification_message = (
                    f"Remediation proposal #{proposal_id} received approval 1 of 2 "
                    f"from {current_user.username}.\n"
                    f"Action: {proposal.action}.\n"
                    f"Resource: {resource_kind} {resource_name} "
                    f"in namespace {proposal.namespace}.\n"
                    "A second distinct approver or admin on this cluster is required "
                    "before execution is allowed."
                )
            elif decision == "approve":
                notification_message = (
                    f"Remediation proposal #{proposal_id} "
                    f"has been approved by {current_user.username}.\n"
                    f"Action: {proposal.action}.\n"
                    f"Resource: {resource_kind} {resource_name} "
                    f"in namespace {proposal.namespace}.\n"
                    "Execution has NOT started.\n"
                    f"To review execution, type 'execute {proposal_id}'. "
                    f"To authorize it, type 'confirm execute {proposal_id}'."
                )
            else:
                notification_message = (
                    f"Remediation proposal #{proposal_id} "
                    f"has been rejected by {current_user.username}.\n"
                    f"Resource: {resource_kind} {resource_name} "
                    f"in namespace {proposal.namespace}.\n"
                    "Execution is not permitted."
                )
                if payload.comment:
                    notification_message += f"\nReason: {payload.comment}"

            db.add(
                UserNotification(
                    username=proposal.requested_by,
                    proposal_id=proposal_id,
                    event_type=event_type,
                    message=notification_message,
                )
            )

        db.commit()
        db.refresh(proposal)
        return proposal_response(proposal)

    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise

@router.post("/proposals/{proposal_id}/approve", response_model=ProposalResponse)
def approve_proposal(
    proposal_id: int,
    payload: DecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return decide_proposal(
        proposal_id, "approve", payload, db, current_user
    )

@router.post("/proposals/{proposal_id}/reject", response_model=ProposalResponse)
def reject_proposal(
    proposal_id: int,
    payload: DecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return decide_proposal(
        proposal_id, "reject", payload, db, current_user
    )

@router.post("/proposals/{proposal_id}/execute")
def execute_proposal(
    proposal_id: int,
    payload: ExecutionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    user_token: str = Depends(oauth2_scheme),
):
    """Forward an explicitly confirmed approved proposal to Executor."""

    if payload.confirmed is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit execution confirmation is required.",
        )

    proposal = db.get(RemediationProposal, proposal_id)
    target_cluster = _authorize_proposal_cluster(
        db,
        proposal,
        current_user,
        surface="remediation_execute",
    )
    exec_cluster_role = get_user_cluster_role(
        db, current_user, proposal.cluster_id
    )
    if exec_cluster_role not in ("admin", "approver"):
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="remediation_execute").inc()
        raise HTTPException(
            status_code=403,
            detail="Only approvers and admins assigned to this cluster can execute proposals.",
        )

    if target_cluster.connection_method != "local":
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="remediation_remote_blocked").inc()
        raise HTTPException(
            status_code=403,
            detail="Remote cluster remediation execution is not supported.",
        )

    if proposal.status != "approved":
        raise HTTPException(
            status_code=409,
            detail="Only approved proposals can be executed.",
        )

    if proposal.action not in (
        "delete_all_pods",
        "delete_pod",
        "delete_deployment",
        "restart_deployment",
        "scale_deployment",
        "rollback_deployment",
        "patch_deployment",
    ):
        raise HTTPException(
            status_code=400,
            detail="This action is not supported by the Executor.",
        )

    is_phase4_exec = is_phase4_action(proposal.action)
    enforce_approval_ttl(proposal, strict=is_phase4_exec)
    if is_phase4_exec:
        enforce_action_rate_limit(db, proposal)
    else:
        enforce_deletion_rate_limit(db, proposal)

    def notify_requester(
        event_type: str,
        message: str,
    ) -> None:
        """Save a notification without disrupting Executor results."""

        if not proposal.requested_by:
            return

        try:
            db.add(
                UserNotification(
                    username=proposal.requested_by,
                    proposal_id=proposal_id,
                    event_type=event_type,
                    message=message,
                )
            )
            db.commit()

        except Exception:
            db.rollback()
            logger.exception(
                "Failed to save notification for proposal %s",
                proposal_id,
            )

    executor_url = os.getenv("EXECUTOR_URL", "").rstrip("/")
    executor_token = os.getenv("EXECUTOR_TOKEN", "")

    if not executor_url or not executor_token:
        raise HTTPException(
            status_code=503,
            detail="Executor configuration is unavailable.",
        )

    if proposal.action == "delete_deployment":
        executor_endpoint = "/execute/deployment-deletion"
    elif proposal.action == "restart_deployment":
        executor_endpoint = "/execute/deployment-restart"
    elif proposal.action == "scale_deployment":
        executor_endpoint = "/execute/deployment-scale"
    elif proposal.action == "rollback_deployment":
        executor_endpoint = "/execute/deployment-rollback"
    elif proposal.action == "patch_deployment":
        executor_endpoint = "/execute/deployment-patch"
    else:
        executor_endpoint = "/execute/pod-deletion"

    request_timeout = 30.0
    if is_phase4_exec:
        try:
            request_timeout = max(
                30.0, float(os.getenv("EXECUTOR_PHASE4_TIMEOUT_SECONDS", "150"))
            )
        except ValueError:
            request_timeout = 150.0

    try:
        response = httpx.post(
            f"{executor_url}{executor_endpoint}",
            headers={
                "Authorization": f"Bearer {executor_token}",
                "X-Authenticated-User-Token": user_token,
            },
            json={
                "proposal_id": proposal_id,
                "confirmed": True,
            },
            timeout=request_timeout,
        )

        if response.is_error:
            try:
                error_body = response.json()
                detail = error_body.get(
                    "detail",
                    "Executor rejected the request.",
                )
            except ValueError:
                detail = "Executor rejected the request."

            notify_requester(
                "execution_failed",
                (
                    f"Execution of remediation proposal #{proposal_id} "
                    f"failed.\n"
                    f"Action: {proposal.action}.\n"
                    f"Resource: {proposal.resource_kind} "
                    f"{proposal.resource_name}.\n"
                    f"Namespace: {proposal.namespace}.\n"
                    f"Reason: {detail}"
                ),
            )

            raise HTTPException(
                status_code=response.status_code,
                detail=detail,
            )

        execution_result = response.json()

        execution_status = execution_result.get(
            "status",
            "unknown",
        )

        if execution_status == "succeeded":
            result_details = []

            if "deleted_count" in execution_result:
                result_details.append(
                    f"Deleted pods: {execution_result['deleted_count']}."
                )

            if execution_result.get("deleted_pods"):
                result_details.append(
                    "Deleted pod names: "
                    + ", ".join(execution_result["deleted_pods"])
                )

            if execution_result.get("deleted_deployment"):
                result_details.append(
                    "Deleted deployment: "
                    f"{execution_result['deleted_deployment']}."
                )

            notification_message = (
                f"Remediation proposal #{proposal_id} "
                f"was executed successfully.\n"
                f"Action: {proposal.action}.\n"
                f"Resource: {proposal.resource_kind} "
                f"{proposal.resource_name}.\n"
                f"Namespace: {proposal.namespace}."
            )

            if result_details:
                notification_message += (
                    "\n" + "\n".join(result_details)
                )

            notify_requester(
                "execution_succeeded",
                notification_message,
            )

        else:
            notify_requester(
                "execution_failed",
                (
                    f"Execution of remediation proposal #{proposal_id} "
                    f"finished with status: {execution_status}.\n"
                    f"Action: {proposal.action}.\n"
                    f"Resource: {proposal.resource_kind} "
                    f"{proposal.resource_name}.\n"
                    f"Namespace: {proposal.namespace}."
                ),
            )

        return execution_result

    except httpx.RequestError as exc:
        notify_requester(
            "execution_failed",
            (
                f"Execution of remediation proposal #{proposal_id} "
                "failed because the Executor service is unavailable."
            ),
        )

        raise HTTPException(
            status_code=503,
            detail="Executor service is unavailable.",
        ) from exc

    except ValueError as exc:
        notify_requester(
            "execution_failed",
            (
                f"Execution of remediation proposal #{proposal_id} "
                "failed because the Executor returned an invalid response."
            ),
        )

        raise HTTPException(
            status_code=502,
            detail="Executor returned an invalid response.",
        ) from exc


class RollbackProposalRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=2000)
    target_revision: str | None = Field(default=None, max_length=64)


@router.post(
    "/proposals/{proposal_id}/rollback-proposal",
    response_model=ProposalResponse,
    status_code=201,
)
def create_rollback_proposal(
    proposal_id: int,
    payload: RollbackProposalRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Create a separate, unapproved rollback proposal linked to a Phase 4 parent."""
    parent = db.get(RemediationProposal, proposal_id)
    _authorize_proposal_cluster(
        db, parent, current_user, surface="remediation_rollback_propose"
    )
    caller_role = get_user_cluster_role(db, current_user, parent.cluster_id)
    if caller_role not in ("admin", "approver"):
        INCIDENT_AUTH_DENIALS_TOTAL.labels(surface="remediation_rollback_propose").inc()
        raise HTTPException(
            status_code=403,
            detail="Only approvers and admins assigned to this cluster can propose rollbacks.",
        )

    try:
        spec = build_rollback_proposal_spec(
            parent,
            requested_by=current_user.username,
            reason=payload.reason,
            target_revision=payload.target_revision,
        )
    except LifecycleTransitionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    child = RemediationProposal(**spec)
    db.add(child)
    db.flush()
    child.approval_binding_hash = compute_approval_binding_hash(
        build_approval_binding_payload(child)
    )
    db.add(
        AuditEvent(
            cluster_id=child.cluster_id,
            proposal_id=child.id,
            actor=current_user.username,
            event_type="rollback_proposal_created",
            details={
                "parent_proposal_id": parent.id,
                "parent_action": parent.action,
                "target_revision": (child.action_params or {}).get("target_revision"),
                "binding_hash": child.approval_binding_hash,
                "execution_enabled": False,
            },
        )
    )
    db.commit()
    db.refresh(child)
    return proposal_response(child)
