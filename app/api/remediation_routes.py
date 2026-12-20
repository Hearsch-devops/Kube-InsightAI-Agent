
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
)
from app.monitoring.incident_metrics import INCIDENT_AUTH_DENIALS_TOTAL
from app.services.cluster_registry import (
    ClusterAccessDeniedError,
    ClusterNotFoundError,
    ClusterRevokedError,
    get_cluster,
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
    created_at: str


def proposal_response(proposal: RemediationProposal) -> dict:
    resource_kind = proposal.resource_kind or "Deployment"
    resource_name = (
        proposal.resource_name
        or proposal.deployment
        or ""
    )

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

    if current_user.role == "user":
        query = query.where(
            RemediationProposal.requested_by == current_user.username
        )

    proposals = db.scalars(
        query.order_by(RemediationProposal.created_at.desc())
    ).all()

    return [proposal_response(item) for item in proposals]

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

    if (
        current_user.role == "user"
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
    current_user: User = Depends(require_roles("admin", "approver")),
):
    proposal = db.get(RemediationProposal, proposal_id)
    _authorize_proposal_cluster(db, proposal, current_user, surface="remediation_history")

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

def decide_proposal(
    proposal_id: int,
    decision: Decision,
    payload: DecisionRequest,
    db: Session,
    current_user: User,
) -> dict:
    if decision not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="Invalid decision")

    new_status = "approved" if decision == "approve" else "rejected"
    event_type = (
        "proposal_approved"
        if decision == "approve"
        else "proposal_rejected"
    )

    target_proposal = db.get(RemediationProposal, proposal_id)
    _authorize_proposal_cluster(
        db,
        target_proposal,
        current_user,
        surface=f"remediation_{decision}",
    )

    try:
        # Atomically change status only if the proposal is still pending.
        result = db.execute(
            update(RemediationProposal)
            .where(
                RemediationProposal.id == proposal_id,
                RemediationProposal.status == "proposed",
            )
            .values(
                status=new_status,
                execution_enabled=False,
            )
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
                raise HTTPException(
                    status_code=404,
                    detail="Proposal not found",
                )

            raise HTTPException(
                status_code=409,
                detail="Proposal has already been decided",
            )

        # Read the persisted proposal values for the audit record.
        proposal = db.get(RemediationProposal, proposal_id)
        if proposal is None:
            db.rollback()
            raise HTTPException(
                status_code=404,
                detail="Proposal not found",
            )

        db.add(
            ApprovalDecision(
                proposal_id=proposal_id,
                decided_by=current_user.username,
                decision=decision,
                comment=payload.comment,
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
                    "namespace": proposal.namespace,
                    "resource_kind": proposal.resource_kind or "Deployment",
                    "resource_name": (
                        proposal.resource_name
                        or proposal.deployment
                        or ""
                    ),
                    "deployment": proposal.deployment,
                    "execution_enabled": False,
                },
            )
        )

        # Notify the original requester about the decision.
        if proposal.requested_by:
            resource_kind = proposal.resource_kind or "Deployment"
            resource_name = (
                proposal.resource_name
                or proposal.deployment
                or ""
            )

            if decision == "approve":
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
                    notification_message += (
                        f"\nReason: {payload.comment}"
                    )

            db.add(
                UserNotification(
                    username=proposal.requested_by,
                    proposal_id=proposal_id,
                    event_type=event_type,
                    message=notification_message,
                )
            )

        db.commit()

        # Refresh so the response reflects the committed state.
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
    current_user: User = Depends(require_roles("approver", "admin")),
):
    return decide_proposal(
        proposal_id, "approve", payload, db, current_user
    )

@router.post("/proposals/{proposal_id}/reject", response_model=ProposalResponse)
def reject_proposal(
    proposal_id: int,
    payload: DecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("approver", "admin")),
):
    return decide_proposal(
        proposal_id, "reject", payload, db, current_user
    )

@router.post("/proposals/{proposal_id}/execute")
def execute_proposal(
    proposal_id: int,
    payload: ExecutionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("admin", "approver")
    ),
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
    ):
        raise HTTPException(
            status_code=400,
            detail="This action is not supported by the Executor.",
        )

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

    executor_endpoint = (
        "/execute/deployment-deletion"
        if proposal.action == "delete_deployment"
        else "/execute/pod-deletion"
    )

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
            timeout=30.0,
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
