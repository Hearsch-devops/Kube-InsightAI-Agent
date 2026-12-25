import json
import logging
import os
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from langchain_core.messages import HumanMessage

from app.auth import get_current_user, oauth2_scheme
from app.database import (
    SessionLocal,
    RemediationProposal,
    AuditEvent,
    InvestigationHistory,
    User,
    UserNotification,
    Cluster,
)
from app.services.cluster_registry import (
    get_cluster,
    ClusterNotFoundError,
    ClusterAccessDeniedError,
    ClusterRevokedError,
)
from app.mcp_client import (
    call_mcp_tool,
    parse_mcp_result,
    KUBERNETES_MCP_URL,
)
from app.services.agent_connection_manager import (
    AgentConnectionError,
    AgentDisconnectedError,
    AgentTimeoutError,
)
from app.services.cluster_mcp_router import (
    route_mcp_operation,
    ClusterRoutingError,
)
from app.monitoring.agent_metrics import (
    AGENT_RUNS,
    AGENT_RUN_DURATION,
    AGENT_ERRORS,
)

logger = logging.getLogger(__name__)


def _enforce_canonical_cluster_id(
    state: dict,
    target_cluster_id: str,
) -> dict:
    """Ensure graph output matches the authorized route target_cluster_id.

    Rejects conflicting non-empty cluster IDs before any response payload
    (timeline, evidence explorer, explainable RCA, trace) or history record
    is constructed.
    """
    canonical = str(target_cluster_id).strip()
    if not canonical:
        raise HTTPException(
            status_code=500,
            detail="Canonical cluster identity is missing.",
        )

    raw_cluster_id = state.get("cluster_id")
    if raw_cluster_id is not None:
        observed = str(raw_cluster_id).strip()
        if observed and observed != canonical:
            logger.error(
                "Cluster identity conflict in investigation response: expected=%s observed=%s",
                canonical,
                observed,
            )
            raise HTTPException(
                status_code=500,
                detail="Cluster identity mismatch in investigation response.",
            )

    normalized = dict(state)
    normalized["cluster_id"] = canonical
    return normalized
router = APIRouter()


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1)
    cluster_id: str | None = None

class ChatResponse(BaseModel):
    response: str
    route: str | None = None
    analysis: str | None = None
    sources: list[str] = Field(default_factory=list)
    error: str | None = None
    error_message: str | None = None
    remediation_proposal: dict | None = None
    timeline: dict | None = None
    evidence_explorer: dict | None = None
    explainable_rca: dict | None = None
    investigation_trace: dict | None = None
    related_incidents: list[dict] = Field(default_factory=list)
    incident_retrieval_status: str | None = None


class LLMConfigUpdateRequest(BaseModel):
    provider: str = Field(..., min_length=1, max_length=50)
    model: str = Field(..., min_length=1, max_length=255)
    api_token: str | None = None
    base_url: str = ""
    auth_header: str = "Authorization: Bearer"
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)

# ============================================================
# Investigation History API
# ============================================================
@router.get("/history")
async def get_investigation_history(
    cluster_id: str = "local",
    current_user: User = Depends(get_current_user),
):
    """Return the authenticated user's history for an authorized cluster."""

    try:
        with SessionLocal() as db:
            cluster = get_cluster(db, cluster_id, current_user)

            records = (
                db.query(InvestigationHistory)
                .filter(
                    InvestigationHistory.user_id == current_user.id,
                    InvestigationHistory.cluster_id == cluster.id,
                )
                .order_by(InvestigationHistory.created_at.desc())
                .limit(100)
                .all()
            )

            return {
                "history": [
                    {
                        "id": record.id,
                        "question": record.question,
                        "response": record.response,
                        "route": record.route,
                        "namespace": record.namespace,
                        "sources": record.sources or [],
                        "cluster_id": str(record.cluster_id),
                        "timestamp": record.created_at.isoformat(),
                    }
                    for record in records
                ],
                "count": len(records),
                "cluster_id": str(cluster.id),
            }

    except ClusterNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ClusterAccessDeniedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ClusterRevokedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/chat", response_model=ChatResponse)
async def chat(
    request: ChatRequest,
    current_user: User = Depends(get_current_user),
    user_token: str = Depends(oauth2_scheme),
) -> ChatResponse:
    """Process a user question through the Kube-InsightAI LangGraph workflow."""

    # Execute only after explicit user confirmation.
    confirm_execution_match = re.fullmatch(
        r"confirm\s+execute\s+(\d+)",
        request.message.strip(),
        re.IGNORECASE,
    )

    if confirm_execution_match:
        if current_user.role not in ("approver", "admin"):
            raise HTTPException(
                status_code=403,
                detail="Only approvers and admins can execute proposals.",
            )

        proposal_id = int(confirm_execution_match.group(1))

        with SessionLocal() as db:
            from app.api.remediation_routes import (
                ExecutionRequest,
                execute_proposal,
            )

            execution_result = execute_proposal(
                proposal_id,
                ExecutionRequest(confirmed=True),
                db,
                current_user,
                user_token,
            )

            execution_status = execution_result.get("status", "unknown")

            response_message = (
                f"Remediation proposal {proposal_id} execution "
                f"status: {execution_status}."
            )

            if "deleted_count" in execution_result:
                response_message += (
                    f"\nDeleted pods: {execution_result['deleted_count']}."
                )

            if execution_result.get("deleted_pods"):
                response_message += (
                    "\nDeleted pod names: "
                    + ", ".join(execution_result["deleted_pods"])
                )

            if execution_result.get("deleted_deployment"):
                response_message += (
                    "\nDeleted deployment: "
                    f"{execution_result['deleted_deployment']}."
                )

            return ChatResponse(
                response=response_message,
                route="execution",
            )

    # Request explicit execution confirmation without executing.
    execution_match = re.fullmatch(
        r"execute\s+(\d+)",
        request.message.strip(),
        re.IGNORECASE,
    )

    if execution_match:
        if current_user.role not in ("approver", "admin"):
            raise HTTPException(
                status_code=403,
                detail="Only approvers and admins can execute proposals.",
            )

        proposal_id = int(execution_match.group(1))

        with SessionLocal() as db:
            from app.api.remediation_routes import _authorize_proposal_cluster

            proposal = db.get(RemediationProposal, proposal_id)
            _authorize_proposal_cluster(
                db,
                proposal,
                current_user,
                surface="chat_execute_prompt",
            )

            if proposal.status != "approved":
                raise HTTPException(
                    status_code=409,
                    detail="Only approved proposals can be executed.",
                )

            if proposal.execution_status != "not_started":
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "This proposal cannot be executed again. "
                        f"Execution status: {proposal.execution_status}."
                    ),
                )

            return ChatResponse(
                response=(
                    f"Proposal {proposal_id} is approved and ready for execution. "
                    f"Action: {proposal.action}. "
                    f"Resource: {proposal.resource_kind} "
                    f"{proposal.resource_name} in namespace "
                    f"{proposal.namespace}. "
                    f"To confirm, enter: confirm execute {proposal_id}. "
                    "No Kubernetes operation has been started."
                ),
                route="execution_confirmation",
            )

    # Handle explicit rejection commands outside the Kubernetes agent.
    rejection_match = re.fullmatch(
        r"reject\s+(\d+)",
        request.message.strip(),
        re.IGNORECASE,
    )

    if rejection_match:
        if current_user.role not in ("approver", "admin"):
            raise HTTPException(
                status_code=403,
                detail="Only approvers and admins can reject proposals.",
            )

        proposal_id = int(rejection_match.group(1))

        with SessionLocal() as db:
            from app.api.remediation_routes import (
                DecisionRequest,
                decide_proposal,
            )

            rejected = decide_proposal(
                proposal_id,
                "reject",
                DecisionRequest(),
                db,
                current_user,
            )

            return ChatResponse(
                response=(
                    f"Remediation proposal {rejected['id']} rejected. "
                    "Execution is not permitted."
                ),
                route="rejection",
            )

    # Handle explicit approval commands outside the Kubernetes agent.
    approval_match = re.fullmatch(
        r"approve(?:\s+(\d+))?",
        request.message.strip(),
        re.IGNORECASE,
    )

    if approval_match:
        if current_user.role not in ("approver", "admin"):
            raise HTTPException(
                status_code=403,
                detail="Only approvers and admins can approve proposals.",
            )

        proposal_id = approval_match.group(1)

        with SessionLocal() as db:
            query = db.query(RemediationProposal).filter(
                RemediationProposal.status == "proposed",
            )

            if proposal_id:
                query = query.filter(
                    RemediationProposal.id == int(proposal_id)
                )

            pending_proposals = (
                query.order_by(
                    RemediationProposal.created_at.desc()
                ).all()
            )

            if not pending_proposals:
                return ChatResponse(
                    response="There are no matching pending remediation proposals.",
                    route="approval",
                )

            if len(pending_proposals) > 1:
                proposal_ids = [
                    proposal.id for proposal in pending_proposals
                ]
                return ChatResponse(
                    response=(
                        "Multiple remediation proposals are pending approval. "
                        f"Please specify the proposal ID using: approve <ID>. "
                        f"Pending IDs: {proposal_ids}"
                    ),
                    route="approval",
                )

            # Import locally to avoid an API-module circular import.
            from app.api.remediation_routes import (
                DecisionRequest,
                decide_proposal,
            )

            approved = decide_proposal(
                pending_proposals[0].id,
                "approve",
                DecisionRequest(),
                db,
                current_user,
            )

            return ChatResponse(
                response=(
                    f"Remediation proposal {approved['id']} approved. "
                    "Execution has not started. Explicit execution "
                    "confirmation is still required."
                ),
                route="approval",
            )

    try:
        with SessionLocal() as db:
            target_cluster = get_cluster(
                db,
                request.cluster_id or "local",
                current_user,
            )
            target_cluster_id = str(target_cluster.id)
            target_connection_method = target_cluster.connection_method
            caller_role = str(getattr(current_user, "role", "viewer") or "viewer")
            from app.services.cluster_registry import get_user_cluster_ids
            allowed_cluster_ids = [str(cid) for cid in get_user_cluster_ids(db, current_user)]

    except ClusterNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ClusterAccessDeniedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ClusterRevokedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    try:
        # Import the graph only when a chat request is processed.
        from app.langgraph.graph import graph

        from datetime import datetime, timezone
        from uuid import uuid4

        investigation_id = str(uuid4())
        investigation_started_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with AGENT_RUN_DURATION.time():
            try:
                result = await graph.ainvoke(
                    {
                        "messages": [
                            HumanMessage(content=request.message)
                        ],
                        "question": request.message,
                        "cluster_id": target_cluster_id,
                        "user_id": current_user.id,
                        "user_role": caller_role,
                        "allowed_cluster_ids": allowed_cluster_ids,
                    }
                )

                if not isinstance(result, dict):
                    raise HTTPException(
                        status_code=500,
                        detail="Invalid investigation graph response.",
                    )

                b4_state = _enforce_canonical_cluster_id(
                    result,
                    target_cluster_id,
                )

                if b4_state.get("error"):
                    AGENT_RUNS.labels(status="error").inc()
                    AGENT_ERRORS.labels(error_type="application").inc()
                else:
                    AGENT_RUNS.labels(status="success").inc()

            except Exception:
                AGENT_RUNS.labels(status="error").inc()
                AGENT_ERRORS.labels(error_type="exception").inc()
                raise

        proposal_notification = None

        proposal = b4_state.get("remediation_proposal")

        # Persist proposals without executing Kubernetes operations.
        if isinstance(proposal, dict):
            if target_connection_method != "local":
                b4_state["remediation_proposal"] = None
                proposal_notification = (
                    "Remote-cluster remediation is not supported yet. "
                    "No remediation proposal was persisted or executed."
                )
            else:
                b4_state["remediation_proposal"] = (
                    persist_remediation_proposal(
                        proposal,
                        requested_by=current_user.username,
                        cluster_id=target_cluster.id,
                    )
                )

                proposal_notification = b4_state[
                    "remediation_proposal"
                ].get("notification_message")

        answer = b4_state.get("answer")

        if not answer:
            messages = b4_state.get("messages", [])

            if messages:
                answer = str(messages[-1].content)
            else:
                answer = "The agent could not generate a response."

        if proposal_notification:
            answer = f"{answer}\n\n{proposal_notification}"

        investigation_completed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        timeline_payload: dict | None = None
        explainable_rca_payload: dict | None = None
        evidence_explorer_payload: dict | None = None
        trace_payload: dict | None = None

        b4_state.setdefault("question", request.message)
        b4_state.setdefault("answer", answer)

        try:
            raw_exp = b4_state.get("explainable_rca")
            if raw_exp is not None and hasattr(raw_exp, "model_dump"):
                explainable_rca_payload = raw_exp.model_dump(mode="json")
                explainable_rca_payload["investigation_id"] = investigation_id
            elif isinstance(raw_exp, dict):
                explainable_rca_payload = dict(raw_exp)
                explainable_rca_payload["investigation_id"] = investigation_id
        except Exception:
            logger.exception("Failed to serialize explainable_rca payload")

        try:
            from app.langgraph.timeline import build_investigation_timeline

            timeline_payload = build_investigation_timeline(
                b4_state,
                investigation_id=investigation_id,
                started_at=investigation_started_at,
                completed_at=investigation_completed_at,
            ).model_dump(mode="json")
        except Exception:
            logger.exception("Failed to build investigation timeline")

        try:
            from app.langgraph.evidence_explorer import build_evidence_explorer_payload

            evidence_explorer_payload = build_evidence_explorer_payload(
                b4_state,
                investigation_id=investigation_id,
                timeline=timeline_payload,
                explainable_rca=explainable_rca_payload,
            )
        except Exception:
            logger.exception("Failed to build evidence explorer payload")

        try:
            from app.langgraph.traceability import build_investigation_trace

            trace_payload = build_investigation_trace(
                b4_state,
                investigation_id=investigation_id,
                timeline=timeline_payload,
                explainable_rca=explainable_rca_payload,
            ).model_dump(mode="json")
        except Exception:
            logger.exception("Failed to build investigation trace")
            trace_payload = {
                "investigation_id": investigation_id,
                "context": {"cluster_id": target_cluster_id, "route": b4_state.get("route")},
                "stage_status": {"trace": "unavailable"},
                "is_provisional": True,
            }

        chat_response = ChatResponse(
            response=answer,
            route=b4_state.get("route"),
            analysis=b4_state.get("analysis"),
            sources=b4_state.get("sources", []),
            error=b4_state.get("error"),
            error_message=b4_state.get("error_message"),
            remediation_proposal=b4_state.get("remediation_proposal"),
            timeline=timeline_payload,
            evidence_explorer=evidence_explorer_payload,
            explainable_rca=explainable_rca_payload,
            investigation_trace=trace_payload,
            related_incidents=list(b4_state.get("related_incidents") or []),
            incident_retrieval_status=b4_state.get("incident_retrieval_status"),
        )

        # Save successful investigations without failing the chat request
        if not chat_response.error:
            try:
                with SessionLocal() as db:
                    history_record = InvestigationHistory(
                        user_id=current_user.id,
                        cluster_id=target_cluster.id,
                        question=request.message,
                        response=chat_response.response,
                        route=chat_response.route,
                        namespace=b4_state.get("namespace"),
                        sources=chat_response.sources or [],
                    )
                    db.add(history_record)
                    db.commit()
            except Exception:
                logger.exception(
                    "Failed to save investigation history for user %s",
                    current_user.username,
                )

        return chat_response

    except HTTPException:
        raise

    except Exception:
        logger.exception("Chat request failed")

        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while processing the request.",
        )

# ============================================================
# helper to persist proposals
# ============================================================


def persist_remediation_proposal(
    proposal: dict,
    requested_by: str,
    cluster_id=None,
) -> dict:
    """Persist a valid proposal without executing Kubernetes operations."""

    if proposal.get("status") != "proposed":
        return proposal

    action = proposal.get("action")
    namespace = proposal.get("namespace")

    supported_actions = {
        "restart_deployment": "Deployment",
        "review_pod_scheduling": "Pod",
        "delete_all_pods": "Pod",
        "delete_pod": "Pod",
        "delete_deployment": "Deployment",
    }

    expected_kind = supported_actions.get(action)
    if expected_kind is None:
        raise ValueError("Unsupported remediation action.")

    resource_kind = proposal.get("resource_kind", expected_kind)
    resource_name = proposal.get("resource_name")
    label_selector = proposal.get("label_selector")

    # Backward compatibility with existing Deployment proposals.
    deployment = proposal.get("deployment")

    if expected_kind == "Deployment":
        resource_name = resource_name or deployment
        deployment = resource_name

        if label_selector is not None:
            raise ValueError(
                "Label selectors are not supported for Deployment proposals."
            )

    elif action == "delete_all_pods":
        deployment = ""

        if resource_name != "*":
            raise ValueError(
                "Namespace-wide Pod deletion requires resource_name='*'."
            )

        if label_selector is not None:
            raise ValueError(
                "Namespace-wide Pod deletion must not use a label selector."
            )

    elif action == "delete_pod":
        deployment = ""

        if resource_name == "*" or label_selector is not None:
            raise ValueError(
                "Single-Pod deletion requires an explicit Pod name "
                "and does not support label selectors."
            )

    else:
        deployment = ""

        if label_selector is not None:
            raise ValueError(
                "Label selectors are not supported for this proposal."
            )

    # Validate namespace and resource name.
    if (
        resource_kind != expected_kind
        or not isinstance(namespace, str)
        or len(namespace) > 63
        or not re.fullmatch(
            r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?",
            namespace,
        )
        or not isinstance(resource_name, str)
        or not resource_name
        or (
            action != "delete_all_pods"
            and (
                len(resource_name) > 253
                or not re.fullmatch(
                    r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?",
                    resource_name,
                )
            )
        )
    ):
        raise ValueError("Invalid remediation proposal.")

    # Enforce proposal-only behavior on the backend.
    proposal_record = {
        **proposal,
        "resource_kind": resource_kind,
        "resource_name": resource_name,
        "deployment": (
            deployment if expected_kind == "Deployment" else None
        ),
        "label_selector": label_selector,
        "execution_enabled": False,
    }

    if cluster_id is None:
        raise ValueError("Authorized cluster_id is required to persist a remediation proposal.")

    import uuid as _uuid
    resolved_cluster_id = cluster_id if isinstance(cluster_id, _uuid.UUID) else _uuid.UUID(str(cluster_id))

    with SessionLocal() as db:
        try:
            target_cluster = db.get(Cluster, resolved_cluster_id)
            if target_cluster is None:
                raise RuntimeError(
                    "Authorized cluster not found. "
                    "Complete the database migration before persisting proposals."
                )
            if target_cluster.status == "revoked" or target_cluster.revoked_at is not None:
                raise ValueError("Cannot persist remediation proposal for a revoked cluster.")

            record = RemediationProposal(
                cluster_id=target_cluster.id,
                action=action,
                namespace=namespace,
                deployment=deployment,
                resource_kind=resource_kind,
                resource_name=resource_name,
                label_selector=label_selector,
                reason=str(proposal.get("reason", "")),
                status="proposed",
                execution_enabled=False,
                requested_by=requested_by,
            )

            db.add(record)
            db.flush()

            audit_event = AuditEvent(
                cluster_id=target_cluster.id,
                proposal_id=record.id,
                actor=requested_by,
                event_type="proposal_created",
                details={
                    "action": action,
                    "namespace": namespace,
                    "resource_kind": resource_kind,
                    "resource_name": resource_name,
                    "label_selector": label_selector,
                    "deployment": (
                        resource_name
                        if expected_kind == "Deployment"
                        else None
                    ),
                    "execution_enabled": False,
                },
            )

            db.add(audit_event)

            notification_message = (
                f"Remediation proposal #{record.id} created successfully.\n"
                f"Action: {action}.\n"
                f"Resource: {resource_kind} {resource_name} "
                f"in namespace {namespace}.\n"
                "Status: proposed. Waiting for approval.\n"
                "An authorized Approver or Admin must approve this proposal.\n"
                f"Type 'approve {record.id}' to approve it.\n"
                f"After approval, type 'execute {record.id}' to review the operation, "
                f"then 'confirm execute {record.id}' to authorize execution.\n"
                "No Kubernetes operation has started."
            )

            notification = UserNotification(
                username=requested_by,
                proposal_id=record.id,
                event_type="proposal_created",
                message=notification_message,
            )

            db.add(notification)
            db.commit()

            proposal_record["id"] = record.id
            proposal_record["cluster_id"] = str(target_cluster.id)
            proposal_record["notification_message"] = notification_message

            return proposal_record

        except Exception:
            db.rollback()
            raise

# ============================================================
# Kubernetes MCP Routing Helper (Multi-Cluster, Zero Fallback)
# ============================================================
def _iter_exception_chain(exc: BaseException):
    """Yield exc and chained __cause__/__context__ exceptions without cycling."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ if current.__cause__ is not None else current.__context__


def _http_exception_for_routing_error(exc: ClusterRoutingError) -> HTTPException:
    """Map ClusterRoutingError to existing API HTTP status semantics.

    Prefers explicit typed exceptions anywhere in the exception chain.
    Falls back to narrow string matching only when no typed exception is present
    (e.g., remote failure payloads returned as success=False dicts).
    """
    for chained in _iter_exception_chain(exc):
        if isinstance(chained, ClusterNotFoundError):
            return HTTPException(status_code=404, detail=str(chained))
        if isinstance(chained, ClusterAccessDeniedError):
            return HTTPException(status_code=403, detail=str(chained))
        if isinstance(chained, ClusterRevokedError):
            return HTTPException(status_code=409, detail=str(chained))
        if isinstance(chained, AgentTimeoutError):
            return HTTPException(status_code=504, detail=str(chained))
        if isinstance(chained, (AgentDisconnectedError, AgentConnectionError)):
            return HTTPException(status_code=503, detail=str(chained))

    detail = str(exc)
    lowered = detail.lower()
    if "revoked" in lowered:
        return HTTPException(status_code=409, detail=detail)
    if "not found" in lowered:
        return HTTPException(status_code=404, detail=detail)
    if "permission" in lowered or "access denied" in lowered:
        return HTTPException(status_code=403, detail=detail)
    if "timed out" in lowered or "timeout" in lowered:
        return HTTPException(status_code=504, detail=detail)
    return HTTPException(status_code=503, detail=detail)


async def _route_cluster_mcp(
    *,
    cluster_id: str | None,
    operation: str,
    parameters: dict,
    current_user: User,
):
    """Execute a read-only Kubernetes MCP operation via the authorized cluster router.

    Never falls back from a remote cluster to Local Cluster.
    """
    with SessionLocal() as db:
        result = await route_mcp_operation(
            db,
            cluster_id=cluster_id,
            operation=operation,
            parameters=parameters,
            current_user=current_user,
        )

    if not result.get("success"):
        raise ClusterRoutingError(
            result.get("error") or f"Cluster operation '{operation}' failed."
        )

    return result.get("data")


# ============================================================
# Kubernetes Namespaces
# ============================================================
@router.get("/cluster/namespaces")
async def get_namespaces(
    cluster_id: str | None = None,
    current_user: User = Depends(get_current_user),
):
    try:
        with SessionLocal() as db:
            result = await route_mcp_operation(
                db,
                cluster_id=cluster_id,
                operation="list_namespaces",
                parameters={},
                current_user=current_user,
            )

        if not result.get("success"):
            raise HTTPException(
                status_code=503,
                detail=result.get("error") or "Namespace retrieval failed.",
            )

        return {"namespaces": result.get("data")}

    except ClusterRoutingError as exc:
        logger.warning(
            "Namespace retrieval failed for cluster %s: %s",
            cluster_id or "local",
            exc,
        )
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to retrieve Kubernetes namespaces")
        raise HTTPException(
            status_code=500,
            detail="Failed to retrieve Kubernetes namespaces.",
        ) from exc


# ============================================================
# Kubernetes Cluster Overview
# ============================================================
@router.get("/cluster/overview")
async def get_cluster_overview(
    namespace: str = "kube-insightaiv2",
    cluster_id: str | None = None,
    current_user: User = Depends(get_current_user),
):
    try:
        pods = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_pods",
            parameters={"namespace": namespace},
            current_user=current_user,
        )
        deployments = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_deployments",
            parameters={"namespace": namespace},
            current_user=current_user,
        )
        services = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_services",
            parameters={"namespace": namespace},
            current_user=current_user,
        )
        events = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_events",
            parameters={"namespace": namespace, "limit": 50},
            current_user=current_user,
        )

        return {
            "namespace": namespace,
            "pods": pods,
            "deployments": deployments,
            "services": services,
            "events": events,
        }

    except ClusterRoutingError as exc:
        logger.warning(
            "Cluster overview failed for cluster %s: %s",
            cluster_id or "local",
            exc,
        )
        raise _http_exception_for_routing_error(exc) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to retrieve Kubernetes cluster overview")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

# ============================================================
# Kubernetes Cluster Metrics
# ============================================================
@router.get("/cluster/metrics")
async def get_cluster_metrics(
    cluster_id: str | None = None,
    current_user: User = Depends(get_current_user),
):
    try:
        return await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="get_cluster_metrics",
            parameters={},
            current_user=current_user,
        )

    except ClusterRoutingError as exc:
        logger.warning(
            "Cluster metrics failed for cluster %s: %s",
            cluster_id or "local",
            exc,
        )
        raise _http_exception_for_routing_error(exc) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to retrieve Kubernetes cluster metrics")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

# ============================================================
# Kubernetes Ingresses
# ============================================================
@router.get("/cluster/ingresses")
async def get_cluster_ingresses(
    namespace: str | None = None,
    cluster_id: str | None = None,
    current_user: User = Depends(get_current_user),
):
    try:
        ingresses = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_ingresses",
            parameters={"namespace": namespace},
            current_user=current_user,
        )

        return {
            "namespace": namespace,
            "ingresses": ingresses,
        }

    except ClusterRoutingError as exc:
        logger.warning(
            "Cluster ingresses failed for cluster %s: %s",
            cluster_id or "local",
            exc,
        )
        raise _http_exception_for_routing_error(exc) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to retrieve Kubernetes ingresses")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

# ============================================================
# Kubernetes Pod Logs
# ============================================================
@router.get("/cluster/logs")
async def get_cluster_logs(
    pod_name: str,
    namespace: str = "default",
    start_time: str | None = None,
    end_time: str | None = None,
    container: str | None = None,
    cluster_id: str | None = None,
    current_user: User = Depends(get_current_user),
):
    """Retrieve Kubernetes pod logs through the authorized cluster MCP router."""

    try:
        logs = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="get_pod_logs_by_time",
            parameters={
                "pod_name": pod_name,
                "namespace": namespace,
                "start_time": start_time,
                "end_time": end_time,
                "container": container,
            },
            current_user=current_user,
        )

        return {
            "pod_name": pod_name,
            "namespace": namespace,
            "logs": logs,
        }

    except ClusterRoutingError as exc:
        logger.warning(
            "Cluster logs failed for cluster %s pod %s/%s: %s",
            cluster_id or "local",
            namespace,
            pod_name,
            exc,
        )
        raise _http_exception_for_routing_error(exc) from exc
    except HTTPException:
        raise
    except Exception:
        logger.exception(
            "Failed to retrieve logs for pod %s in namespace %s",
            pod_name,
            namespace,
        )
        raise HTTPException(
            status_code=502,
            detail="Failed to retrieve pod logs from the Kubernetes MCP server.",
        )

# ============================================================
# Read-only Kubernetes Recommendations
# ============================================================
@router.get("/recommendations")
async def get_recommendations(
    namespace: str | None = None,
    cluster_id: str | None = None,
    current_user: User = Depends(get_current_user),
):
    """Generate read-only Kubernetes health recommendations."""

    from app.recommendations import build_recommendations

    try:
        pods = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_pods",
            parameters={"namespace": namespace},
            current_user=current_user,
        )
        deployments = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_deployments",
            parameters={"namespace": namespace},
            current_user=current_user,
        )
        events = await _route_cluster_mcp(
            cluster_id=cluster_id,
            operation="list_events",
            parameters={"namespace": namespace},
            current_user=current_user,
        )

        # MCP parsing can return an error string or another unexpected shape.
        if not isinstance(pods, list):
            raise ValueError("Unexpected response from list_pods MCP tool.")
        if not isinstance(deployments, list):
            raise ValueError(
                "Unexpected response from list_deployments MCP tool."
            )
        if not isinstance(events, list):
            raise ValueError("Unexpected response from list_events MCP tool.")

        # Do not silently report healthy if any data source failed.
        source_errors = [
            {
                "source": source,
                "error": item["error"],
            }
            for source, items in (
                ("pods", pods),
                ("deployments", deployments),
                ("events", events),
            )
            for item in items
            if isinstance(item, dict) and item.get("error")
        ]

        usable_pods = [p for p in pods if not p.get("error")]
        usable_deployments = [
            d for d in deployments if not d.get("error")
        ]
        usable_events = [e for e in events if not e.get("error")]

        findings = build_recommendations(
            usable_pods,
            usable_deployments,
            usable_events,
        )

        return {
            "namespace": namespace,
            "mode": "read_only",
            "approval_required_for_changes": True,
            "summary": {
                "total": len(findings),
                "critical": sum(
                    f["severity"] == "critical" for f in findings
                ),
                "warning": sum(
                    f["severity"] == "warning" for f in findings
                ),
            },
            "data_sources": {
                "pods": len(usable_pods),
                "deployments": len(usable_deployments),
                "events": len(usable_events),
            },
            "source_errors": source_errors,
            "recommendations": findings,
        }

    except ClusterRoutingError as exc:
        logger.warning(
            "Recommendations failed for cluster %s: %s",
            cluster_id or "local",
            exc,
        )
        raise _http_exception_for_routing_error(exc) from exc
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to generate Kubernetes recommendations")
        raise HTTPException(
            status_code=502,
            detail="Unable to collect Kubernetes data for recommendations.",
        )


# ============================================================
# Master LLM Configuration API
# ============================================================

def require_llm_admin(current_user: User) -> None:
    """Restrict Master LLM configuration to administrators."""

    if current_user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Only administrators can manage Master LLM configuration.",
        )


@router.get("/llm/config")
async def get_master_llm_config(
    current_user: User = Depends(get_current_user),
):
    """Return safe metadata for the active Master LLM configuration."""

    require_llm_admin(current_user)

    from app.llm.config_service import get_llm_config_summary

    config = get_llm_config_summary()

    return {
        "configured": config is not None,
        "config": config,
    }


@router.put("/llm/config")
async def update_master_llm_config(
    request: LLMConfigUpdateRequest,
    current_user: User = Depends(get_current_user),
):
    """Create or update the active Master LLM configuration."""

    require_llm_admin(current_user)

    from app.llm.config_service import (
        save_llm_config,
        LLMConfigError,
    )

    try:
        config = save_llm_config(
            provider=request.provider,
            model=request.model,
            api_token=request.api_token,
            base_url=request.base_url,
            auth_header=request.auth_header,
            temperature=request.temperature,
        )

        return {
            "message": "Master LLM configuration saved successfully.",
            "config": config,
        }

    except LLMConfigError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    except Exception:
        logger.exception("Failed to save Master LLM configuration")

        raise HTTPException(
            status_code=500,
            detail="Failed to save Master LLM configuration.",
        )


@router.delete("/llm/config")
async def delete_master_llm_config(
    current_user: User = Depends(get_current_user),
):
    """Delete the active Master LLM configuration."""

    require_llm_admin(current_user)

    from app.llm.config_service import delete_llm_config

    try:
        deleted = delete_llm_config()
        if not deleted:
            raise HTTPException(
                status_code=404,
                detail="No active Master LLM configuration found.",
            )
        return {
            "deleted": True,
            "message": "Master LLM configuration deleted successfully.",
        }
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to delete Master LLM configuration")
        raise HTTPException(
            status_code=500,
            detail="Failed to delete Master LLM configuration.",
        )


@router.post("/llm/test")
async def test_master_llm_connection(
    current_user: User = Depends(get_current_user),
):
    """Test the active Master LLM connection."""

    require_llm_admin(current_user)

    try:
        from app.llm.config_service import get_active_llm_config
        from app.llm.llm import get_chat_model

        config = get_active_llm_config()

        if not config:
            raise HTTPException(
                status_code=404,
                detail="No Master LLM configuration has been saved.",
            )

        llm = get_chat_model()

        response = await llm.ainvoke(
            "Reply with exactly: connection successful"
        )

        return {
            "success": True,
            "provider": config["provider"],
            "model": config["model"],
            "message": "Master LLM connection successful.",
        }

    except HTTPException:
        raise

    except Exception:
        logger.exception("Master LLM connection test failed")

        raise HTTPException(
            status_code=502,
            detail="Master LLM connection test failed. Check provider settings and credentials.",
        )

