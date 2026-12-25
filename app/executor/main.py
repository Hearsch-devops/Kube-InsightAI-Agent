
"""Standalone Kube-InsightAI executor API.

The executor accepts authenticated service requests for explicitly
confirmed, approved Pod-deletion proposals. Agent and MCP services
remain read-only; this service performs narrowly scoped deletion.
"""

import hmac
import logging
import os
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from kubernetes import client, config
from kubernetes.client.exceptions import ApiException
import jwt
from app.auth import ALGORITHM, get_auth_secret
from app.database import (
    RemediationProposal,
    SessionLocal,
    User,
    UserClusterBinding,
)

from datetime import datetime, timezone

from app.services.blast_radius import (
    enforce_action_rate_limit,
    enforce_approval_ttl,
    enforce_deletion_rate_limit,
    verify_target_uid,
)
from app.services.remediation_lifecycle import (
    AuditPersistenceError,
    build_pre_state_snapshot,
)
from app.executor.verification import (
    extract_deployment_snapshot,
    verify_deployment_rollout,
)
from app.executor.service import (
    ExecutionValidationError,
    claim_proposal_for_execution,
    complete_proposal_execution,
    load_approved_deployment_deletion_proposal,
    load_approved_phase4_proposal,
    load_approved_pod_deletion_proposal,
    load_approved_single_pod_deletion_proposal,
    record_execution_audit,
    record_proposal_verification_result,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

EXECUTOR_TOKEN = os.getenv("EXECUTOR_TOKEN")

if not EXECUTOR_TOKEN:
    logger.warning("EXECUTOR_TOKEN is not configured")

DEFAULT_PROTECTED_NAMESPACES = frozenset(
    {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "kube-insightaiv2",
        "kube-insightai-ca-signer",
    }
)


def get_protected_namespaces() -> frozenset[str]:
    """Return the immutable default protected namespaces plus any additive env entries."""
    extra_raw = os.getenv("EXECUTOR_EXTRA_PROTECTED_NAMESPACES", "")
    extras = {
        part.strip().lower()
        for part in extra_raw.split(",")
        if part.strip()
    }
    return DEFAULT_PROTECTED_NAMESPACES | extras


def enforce_unprotected_namespace(namespace: str | None) -> None:
    """Block destructive operations in missing or protected namespaces."""
    ns = (namespace or "").strip().lower()
    if not ns:
        raise HTTPException(
            status_code=400,
            detail="Proposal is missing a target namespace.",
        )
    if ns in get_protected_namespaces():
        raise HTTPException(
            status_code=403,
            detail=f"Deletion is blocked in protected namespace '{ns}'.",
        )


def enforce_executor_cluster_binding(
    db: Session,
    user: User,
    proposal: RemediationProposal,
) -> None:
    """Verify the user holds an explicit admin/approver binding on the target cluster."""
    raw_cluster_id = getattr(proposal, "cluster_id", None)
    if raw_cluster_id is None:
        raise HTTPException(
            status_code=403,
            detail="Proposal is missing a target cluster_id; refusing execution.",
        )
    if isinstance(raw_cluster_id, uuid.UUID):
        resolved_cluster_id = raw_cluster_id
    else:
        try:
            resolved_cluster_id = uuid.UUID(str(raw_cluster_id).strip())
        except (ValueError, TypeError, AttributeError):
            raise HTTPException(
                status_code=403,
                detail="Proposal target cluster_id is invalid; refusing execution.",
            )

    binding = db.scalar(
        select(UserClusterBinding).where(
            UserClusterBinding.user_id == user.id,
            UserClusterBinding.cluster_id == resolved_cluster_id,
        )
    )
    if binding is None or getattr(binding, "role", None) not in ("admin", "approver"):
        raise HTTPException(
            status_code=403,
            detail=(
                "User lacks an explicit admin or approver binding "
                "for the target cluster."
            ),
        )

app = FastAPI(
    title="Kube-InsightAI Executor",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


class PodDeletionRequest(BaseModel):
    proposal_id: int = Field(gt=0)
    confirmed: bool

class DeploymentDeletionRequest(BaseModel):
    proposal_id: int = Field(gt=0)
    confirmed: bool


class DeploymentRestartRequest(BaseModel):
    proposal_id: int = Field(gt=0)
    confirmed: bool

@app.get("/", include_in_schema=False)
async def health_check() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "Kube-InsightAI Executor",
    }


@app.get("/healthz", include_in_schema=False)
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


def verify_executor_token(
    authorization: str | None = Header(default=None),
) -> None:
    """Authenticate the calling Agent service."""

    if not EXECUTOR_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Executor authentication is not configured.",
        )

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing authentication token.",
        )

    supplied_token = authorization.removeprefix("Bearer ").strip()

    if not hmac.compare_digest(supplied_token, EXECUTOR_TOKEN):
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication token.",
        )

def verify_authenticated_user(
    user_token: str | None,
    db: Session,
) -> User:
    """Validate the original user JWT and load the active database user."""

    if not user_token:
        raise HTTPException(
            status_code=401,
            detail="Missing authenticated user token.",
        )

    try:
        payload = jwt.decode(
            user_token,
            get_auth_secret(),
            algorithms=[ALGORITHM],
            options={"require": ["sub", "exp"]},
        )

        user_id = int(payload["sub"])

        if user_id <= 0:
            raise ValueError("Invalid user ID")

    except (jwt.InvalidTokenError, ValueError, TypeError, KeyError):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired user token.",
        )

    user = db.get(User, user_id)

    if user is None or not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="The authenticated user is missing or inactive.",
        )

    expected_tv = int(getattr(user, "token_version", 1) or 1)
    token_tv = payload.get("tv")
    if token_tv is not None and int(token_tv) != expected_tv:
        raise HTTPException(
            status_code=401,
            detail="User token has been revoked. Please sign in again.",
        )

    if user.role not in ("admin", "approver"):
        raise HTTPException(
            status_code=403,
            detail="Only active Admins and Approvers may execute proposals.",
        )

    return user

def get_db():
    """Provide a database session for the request."""

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def load_kubernetes_client() -> client.CoreV1Api:
    """Create an in-cluster Kubernetes client for the executor service."""

    try:
        config.load_incluster_config()
    except config.ConfigException as exc:
        logger.exception(
            "Executor is not running with in-cluster credentials."
        )
        raise HTTPException(
            status_code=503,
            detail="Executor Kubernetes credentials are unavailable.",
        ) from exc

    return client.CoreV1Api()

def load_kubernetes_apps_client() -> client.AppsV1Api:
    """Create an in-cluster Kubernetes Apps API client."""

    try:
        config.load_incluster_config()
    except config.ConfigException as exc:
        logger.exception(
            "Executor is not running with in-cluster credentials."
        )
        raise HTTPException(
            status_code=503,
            detail="Executor Kubernetes credentials are unavailable.",
        ) from exc

    return client.AppsV1Api()


@app.post("/execute/pod-deletion")
def execute_pod_deletion(
    request: PodDeletionRequest,
    _: None = Depends(verify_executor_token),
    authenticated_user_token: str | None = Header(
        default=None,
        alias="X-Authenticated-User-Token",
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Execute an approved, explicitly confirmed Pod deletion proposal."""

    user = verify_authenticated_user(
        user_token=authenticated_user_token,
        db=db,
    )

    actor = user.username

    if user is None or not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="The requesting user is missing or inactive.",
        )

    if user.role not in ("admin", "approver"):
        raise HTTPException(
            status_code=403,
            detail="Only active Admins and Approvers may execute proposals.",
        )

    try:
        proposal = db.get(RemediationProposal, request.proposal_id)

        if proposal is None:
            raise ExecutionValidationError("Proposal not found.")

        if proposal.action == "delete_pod":
            proposal = load_approved_single_pod_deletion_proposal(
                db=db,
                proposal_id=request.proposal_id,
                confirmed=request.confirmed,
            )
        elif proposal.action == "delete_all_pods":
            proposal = load_approved_pod_deletion_proposal(
                db=db,
                proposal_id=request.proposal_id,
                confirmed=request.confirmed,
            )
        else:
            raise ExecutionValidationError(
                "Unsupported remediation action."
            )

    except ExecutionValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    # Enforce protected-namespace denylist and direct per-cluster RBAC before claiming.
    enforce_unprotected_namespace(getattr(proposal, "namespace", None))
    enforce_executor_cluster_binding(db, user, proposal)

    # Enforce approval TTL and per-namespace deletion rate limit before claiming.
    enforce_approval_ttl(proposal)
    enforce_deletion_rate_limit(db, proposal)

    # Atomically claim the proposal before any Kubernetes operation.
    try:
        claim_proposal_for_execution(
            db=db,
            proposal_id=proposal.id,
        )
    except ExecutionValidationError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    # Record the attempt before making Kubernetes changes.
    record_execution_audit(
        db=db,
        proposal=proposal,
        actor=user.username,
        event_type="execution_started",
        outcome="started",
        details={
            "action": proposal.action,
            "namespace": proposal.namespace,
            "resource_kind": proposal.resource_kind,
            "resource_name": proposal.resource_name,
            "label_selector": proposal.label_selector,
        },
    )

    # Initialize before any operation that can raise an exception.
    deleted_pods: list[str] = []

    try:
        core_v1 = load_kubernetes_client()

        if proposal.action == "delete_pod":
            pod_name = proposal.resource_name

            if getattr(proposal, "target_uid", None):
                live_pod = core_v1.read_namespaced_pod(
                    name=pod_name,
                    namespace=proposal.namespace,
                )
                verify_target_uid(proposal, live_pod.metadata.uid)

            core_v1.delete_namespaced_pod(
                name=pod_name,
                namespace=proposal.namespace,
                body=client.V1DeleteOptions(),
            )

            deleted_pods.append(pod_name)

        elif proposal.action == "delete_all_pods":
            pod_list = core_v1.list_namespaced_pod(
                namespace=proposal.namespace,
                label_selector=None,
            )

            for pod in pod_list.items:
                pod_name = pod.metadata.name

                core_v1.delete_namespaced_pod(
                    name=pod_name,
                    namespace=proposal.namespace,
                    body=client.V1DeleteOptions(),
                )

                deleted_pods.append(pod_name)

    except (ApiException, HTTPException) as exc:
        error_message = (
            f"Kubernetes API error: {exc.reason}"
            if isinstance(exc, ApiException)
            else str(exc.detail)
        )

        logger.exception(
            "Pod deletion execution failed for proposal %s",
            proposal.id,
        )

        complete_proposal_execution(
            db=db,
            proposal_id=proposal.id,
            execution_status="failed",
        )

        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_failed",
            outcome="failed",
            details={
                "label_selector": proposal.label_selector,
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_name": proposal.resource_name,
                "deleted_pods": deleted_pods,
                "deleted_count": len(deleted_pods),
                "error": error_message,
            },
        )

        if isinstance(exc, HTTPException):
            raise

        raise HTTPException(
            status_code=502,
            detail="Kubernetes rejected the Pod deletion request.",
        ) from exc

    except Exception as exc:
        logger.exception(
            "Unexpected executor failure for proposal %s",
            proposal.id,
        )

        complete_proposal_execution(
            db=db,
            proposal_id=proposal.id,
            execution_status="failed",
        )

        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_failed",
            outcome="failed",
            details={
                "label_selector": proposal.label_selector,
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_name": proposal.resource_name,
                "deleted_pods": deleted_pods,
                "deleted_count": len(deleted_pods),
                "error": str(exc)[:500],
            },
        )

        raise HTTPException(
            status_code=500,
            detail="Pod deletion execution failed.",
        ) from exc

    # All Kubernetes deletion operations completed successfully.
    complete_proposal_execution(
        db=db,
        proposal_id=proposal.id,
        execution_status="succeeded",
    )

    record_execution_audit(
        db=db,
        proposal=proposal,
        actor=user.username,
        event_type="execution_succeeded",
        outcome="succeeded",
        details={
            "action": proposal.action,
            "namespace": proposal.namespace,
            "resource_name": proposal.resource_name,
            "label_selector": proposal.label_selector,
            "deleted_pods": deleted_pods,
            "deleted_count": len(deleted_pods),
        },
    )

    return {
        "status": "succeeded",
        "proposal_id": proposal.id,
        "action": proposal.action,
        "namespace": proposal.namespace,
        "resource_name": proposal.resource_name,
        "label_selector": proposal.label_selector,
        "deleted_count": len(deleted_pods),
        "deleted_pods": deleted_pods,
    }

@app.post("/execute/deployment-deletion")
def execute_deployment_deletion(
    request: DeploymentDeletionRequest,
    _: None = Depends(verify_executor_token),
    authenticated_user_token: str | None = Header(
        default=None,
        alias="X-Authenticated-User-Token",
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Execute an approved test-namespace Deployment deletion."""

    user = verify_authenticated_user(
        user_token=authenticated_user_token,
        db=db,
    )

    if user is None or not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="The requesting user is missing or inactive.",
        )

    if user.role not in ("admin", "approver"):
        raise HTTPException(
            status_code=403,
            detail="Only active Admins and Approvers may execute proposals.",
        )

    try:
        proposal = load_approved_deployment_deletion_proposal(
            db=db,
            proposal_id=request.proposal_id,
            confirmed=request.confirmed,
        )
    except ExecutionValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    enforce_unprotected_namespace(getattr(proposal, "namespace", None))
    enforce_executor_cluster_binding(db, user, proposal)

    enforce_approval_ttl(proposal)
    enforce_deletion_rate_limit(db, proposal)

    try:
        claim_proposal_for_execution(
            db=db,
            proposal_id=proposal.id,
        )
    except ExecutionValidationError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    record_execution_audit(
        db=db,
        proposal=proposal,
        actor=user.username,
        event_type="execution_started",
        outcome="started",
        details={
            "action": proposal.action,
            "namespace": proposal.namespace,
            "resource_kind": proposal.resource_kind,
            "resource_name": proposal.resource_name,
        },
    )

    try:
        apps_v1 = load_kubernetes_apps_client()

        if getattr(proposal, "target_uid", None):
            live_dep = apps_v1.read_namespaced_deployment(
                name=proposal.resource_name,
                namespace=proposal.namespace,
            )
            verify_target_uid(proposal, live_dep.metadata.uid)

        apps_v1.delete_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
            body=client.V1DeleteOptions(),
        )

    except (ApiException, HTTPException) as exc:
        error_message = (
            f"Kubernetes API error: {exc.reason}"
            if isinstance(exc, ApiException)
            else str(exc.detail)
        )

        logger.exception(
            "Deployment deletion failed for proposal %s",
            proposal.id,
        )

        complete_proposal_execution(
            db=db,
            proposal_id=proposal.id,
            execution_status="failed",
        )

        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_failed",
            outcome="failed",
            details={"error": error_message},
        )

        if isinstance(exc, HTTPException):
            raise

        raise HTTPException(
            status_code=502,
            detail="Kubernetes rejected the Deployment deletion request.",
        ) from exc

    except Exception as exc:
        logger.exception(
            "Unexpected Deployment deletion failure for proposal %s",
            proposal.id,
        )

        complete_proposal_execution(
            db=db,
            proposal_id=proposal.id,
            execution_status="failed",
        )

        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_failed",
            outcome="failed",
            details={"error": str(exc)[:500]},
        )

        raise HTTPException(
            status_code=500,
            detail="Deployment deletion execution failed.",
        ) from exc

    complete_proposal_execution(
        db=db,
        proposal_id=proposal.id,
        execution_status="succeeded",
    )

    record_execution_audit(
        db=db,
        proposal=proposal,
        actor=user.username,
        event_type="execution_succeeded",
        outcome="succeeded",
        details={
            "action": proposal.action,
            "namespace": proposal.namespace,
            "resource_name": proposal.resource_name,
        },
    )

    return {
        "status": "succeeded",
        "proposal_id": proposal.id,
        "action": proposal.action,
        "namespace": proposal.namespace,
        "resource_name": proposal.resource_name,
        "deleted_deployment": proposal.resource_name,
    }


@app.post("/execute/deployment-restart")
def execute_deployment_restart(
    request: DeploymentRestartRequest,
    _: None = Depends(verify_executor_token),
    authenticated_user_token: str | None = Header(
        default=None,
        alias="X-Authenticated-User-Token",
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Execute a two-stage approved Deployment rollout restart with verification."""
    user = verify_authenticated_user(
        user_token=authenticated_user_token,
        db=db,
    )

    try:
        proposal = load_approved_phase4_proposal(
            db=db,
            proposal_id=request.proposal_id,
            confirmed=request.confirmed,
            expected_action="restart_deployment",
        )
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    enforce_unprotected_namespace(getattr(proposal, "namespace", None))
    enforce_executor_cluster_binding(db, user, proposal)
    enforce_approval_ttl(proposal, strict=True)
    enforce_action_rate_limit(db, proposal)

    try:
        claim_proposal_for_execution(db=db, proposal_id=proposal.id)
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_started",
            outcome="started",
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_kind": proposal.resource_kind,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "approval_binding_hash": getattr(proposal, "approval_binding_hash", None),
            },
        )
    except AuditPersistenceError as exc:
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    restarted_at = datetime.now(timezone.utc).isoformat()
    pre_state: dict = {}

    try:
        apps_v1 = load_kubernetes_apps_client()
        live_dep = apps_v1.read_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
        )
        verify_target_uid(proposal, live_dep.metadata.uid, required=True)

        pre_snap = extract_deployment_snapshot(live_dep)
        pre_state = build_pre_state_snapshot(
            resource_kind="Deployment",
            resource_name=proposal.resource_name,
            namespace=proposal.namespace,
            uid=str(live_dep.metadata.uid),
            spec_summary={
                "desired_replicas": pre_snap.get("desired_replicas"),
                "available_replicas": pre_snap.get("available_replicas"),
                "ready_replicas": pre_snap.get("ready_replicas"),
                "generation": pre_snap.get("generation"),
                "restarted_at": pre_snap.get("restarted_at"),
            },
            revision=pre_snap.get("revision"),
        )
        proposal.pre_state = pre_state
        db.commit()

        patch_body = {
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "kubectl.kubernetes.io/restartedAt": restarted_at,
                        }
                    }
                }
            }
        }
        patched_dep = apps_v1.patch_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
            body=patch_body,
        )
        patched_gen = getattr(getattr(patched_dep, "metadata", None), "generation", None)
        if patched_gen is None and pre_snap.get("generation") is not None:
            patched_gen = int(pre_snap["generation"]) + 1

        evidence = verify_deployment_rollout(
            apps_v1,
            proposal,
            expected_uid=str(proposal.target_uid),
            min_generation=patched_gen,
            expected_restarted_at=restarted_at,
        )
    except (ApiException, HTTPException) as exc:
        error_message = (
            f"Kubernetes API error: {exc.reason}"
            if isinstance(exc, ApiException)
            else str(exc.detail)
        )
        logger.exception("Deployment restart failed for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={"error": error_message, "pre_state": pre_state},
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(
            status_code=502,
            detail="Kubernetes rejected the Deployment restart request.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected Deployment restart failure for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={"error": str(exc)[:500], "pre_state": pre_state},
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        raise HTTPException(
            status_code=500,
            detail="Deployment restart execution failed.",
        ) from exc

    evidence_dict = evidence.to_dict()
    record_proposal_verification_result(
        db=db,
        proposal_id=proposal.id,
        outcome=evidence.outcome,
        evidence=evidence_dict,
    )

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type=(
                "verification_succeeded"
                if evidence.outcome == "verified"
                else "verification_failed"
            ),
            outcome=evidence.outcome,
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "restarted_at": restarted_at,
                "pre_state": pre_state,
                "verification": evidence_dict,
            },
        )
    except AuditPersistenceError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if evidence.outcome != "verified":
        raise HTTPException(
            status_code=502,
            detail={
                "status": evidence.outcome,
                "proposal_id": proposal.id,
                "action": proposal.action,
                "message": evidence.reason,
                "verification": evidence_dict,
            },
        )

    return {
        "status": "succeeded",
        "verification_status": evidence.outcome,
        "proposal_id": proposal.id,
        "action": proposal.action,
        "namespace": proposal.namespace,
        "resource_name": proposal.resource_name,
        "restarted_at": restarted_at,
        "pre_state": pre_state,
        "verification": evidence_dict,
    }


def get_scale_replica_bounds() -> tuple[int, int]:
    """Return configurable (min_replicas, max_replicas) bounds for scale_deployment."""
    try:
        min_r = int(os.getenv("EXECUTOR_SCALE_MIN_REPLICAS", "1").strip() or "1")
    except ValueError:
        min_r = 1
    try:
        max_r = int(os.getenv("EXECUTOR_SCALE_MAX_REPLICAS", "20").strip() or "20")
    except ValueError:
        max_r = 20
    if min_r < 0:
        min_r = 0
    if max_r < min_r:
        max_r = min_r
    return min_r, max_r


def validate_scale_replicas(action_params: dict | None) -> int:
    """Strictly validate approved scale_deployment parameters and bounds."""
    if not isinstance(action_params, dict):
        raise HTTPException(
            status_code=400,
            detail="scale_deployment requires an explicit action_params object.",
        )
    allowed_keys = {"replicas"}
    extra_keys = set(action_params.keys()) - allowed_keys
    if extra_keys:
        raise HTTPException(
            status_code=400,
            detail=f"Disallowed scale_deployment parameter(s): {sorted(extra_keys)}.",
        )
    raw = action_params.get("replicas")
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise HTTPException(
            status_code=400,
            detail="scale_deployment 'replicas' must be an integer.",
        )
    min_r, max_r = get_scale_replica_bounds()
    if raw < min_r or raw > max_r:
        raise HTTPException(
            status_code=400,
            detail=f"Requested replicas ({raw}) is outside allowed bounds [{min_r}, {max_r}].",
        )
    return raw


class DeploymentScaleRequest(BaseModel):
    proposal_id: int = Field(gt=0)
    confirmed: bool


@app.post("/execute/deployment-scale")
def execute_deployment_scale(
    request: DeploymentScaleRequest,
    _: None = Depends(verify_executor_token),
    authenticated_user_token: str | None = Header(
        default=None,
        alias="X-Authenticated-User-Token",
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Execute a two-stage approved Deployment scale with replica verification."""
    user = verify_authenticated_user(
        user_token=authenticated_user_token,
        db=db,
    )

    try:
        proposal = load_approved_phase4_proposal(
            db=db,
            proposal_id=request.proposal_id,
            confirmed=request.confirmed,
            expected_action="scale_deployment",
        )
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    enforce_unprotected_namespace(getattr(proposal, "namespace", None))
    enforce_executor_cluster_binding(db, user, proposal)
    target_replicas = validate_scale_replicas(getattr(proposal, "action_params", None))
    enforce_approval_ttl(proposal, strict=True)
    enforce_action_rate_limit(db, proposal)

    try:
        claim_proposal_for_execution(db=db, proposal_id=proposal.id)
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_started",
            outcome="started",
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_kind": proposal.resource_kind,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "target_replicas": target_replicas,
                "approval_binding_hash": getattr(proposal, "approval_binding_hash", None),
            },
        )
    except AuditPersistenceError as exc:
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    pre_state: dict = {}

    try:
        apps_v1 = load_kubernetes_apps_client()
        live_dep = apps_v1.read_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
        )
        verify_target_uid(proposal, live_dep.metadata.uid, required=True)

        pre_snap = extract_deployment_snapshot(live_dep)
        pre_state = build_pre_state_snapshot(
            resource_kind="Deployment",
            resource_name=proposal.resource_name,
            namespace=proposal.namespace,
            uid=str(live_dep.metadata.uid),
            spec_summary={
                "replicas": pre_snap.get("desired_replicas"),
                "available_replicas": pre_snap.get("available_replicas"),
                "ready_replicas": pre_snap.get("ready_replicas"),
                "generation": pre_snap.get("generation"),
            },
            revision=pre_snap.get("revision"),
        )
        proposal.pre_state = pre_state
        db.commit()

        patched_dep = apps_v1.patch_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
            body={"spec": {"replicas": target_replicas}},
        )
        patched_gen = getattr(getattr(patched_dep, "metadata", None), "generation", None)
        if patched_gen is None and pre_snap.get("generation") is not None:
            patched_gen = int(pre_snap["generation"]) + 1

        evidence = verify_deployment_rollout(
            apps_v1,
            proposal,
            expected_uid=str(proposal.target_uid),
            min_generation=patched_gen,
            expected_replicas=target_replicas,
        )
    except (ApiException, HTTPException) as exc:
        error_message = (
            f"Kubernetes API error: {exc.reason}"
            if isinstance(exc, ApiException)
            else str(exc.detail)
        )
        logger.exception("Deployment scale failed for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={
                    "error": error_message,
                    "target_replicas": target_replicas,
                    "pre_state": pre_state,
                },
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(
            status_code=502,
            detail="Kubernetes rejected the Deployment scale request.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected Deployment scale failure for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={
                    "error": str(exc)[:500],
                    "target_replicas": target_replicas,
                    "pre_state": pre_state,
                },
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        raise HTTPException(
            status_code=500,
            detail="Deployment scale execution failed.",
        ) from exc

    evidence_dict = evidence.to_dict()
    record_proposal_verification_result(
        db=db,
        proposal_id=proposal.id,
        outcome=evidence.outcome,
        evidence=evidence_dict,
    )

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type=(
                "verification_succeeded"
                if evidence.outcome == "verified"
                else "verification_failed"
            ),
            outcome=evidence.outcome,
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "previous_replicas": pre_state.get("spec_summary", {}).get("replicas"),
                "target_replicas": target_replicas,
                "pre_state": pre_state,
                "verification": evidence_dict,
            },
        )
    except AuditPersistenceError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if evidence.outcome != "verified":
        raise HTTPException(
            status_code=502,
            detail={
                "status": evidence.outcome,
                "proposal_id": proposal.id,
                "action": proposal.action,
                "message": evidence.reason,
                "verification": evidence_dict,
            },
        )

    return {
        "status": "succeeded",
        "verification_status": evidence.outcome,
        "proposal_id": proposal.id,
        "action": proposal.action,
        "namespace": proposal.namespace,
        "resource_name": proposal.resource_name,
        "previous_replicas": pre_state.get("spec_summary", {}).get("replicas"),
        "target_replicas": target_replicas,
        "pre_state": pre_state,
        "verification": evidence_dict,
    }


def validate_rollback_params(action_params: dict | None) -> str:
    """Strictly validate approved rollback_deployment parameters."""
    if not isinstance(action_params, dict):
        raise HTTPException(
            status_code=400,
            detail="rollback_deployment requires an explicit action_params object.",
        )
    allowed_keys = {"target_revision", "parent_proposal_id", "parent_action"}
    extra_keys = set(action_params.keys()) - allowed_keys
    if extra_keys:
        raise HTTPException(
            status_code=400,
            detail=f"Disallowed rollback_deployment parameter(s): {sorted(extra_keys)}.",
        )
    raw_rev = action_params.get("target_revision")
    if isinstance(raw_rev, bool) or raw_rev is None:
        raise HTTPException(
            status_code=400,
            detail="rollback_deployment requires an explicit positive integer 'target_revision'.",
        )
    rev_str = str(raw_rev).strip()
    if not rev_str.isdigit() or int(rev_str) <= 0:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid target_revision '{rev_str}': must be a positive integer.",
        )
    return str(int(rev_str))


def find_owned_replicaset_for_revision(
    apps_v1: client.AppsV1Api,
    *,
    namespace: str,
    deployment_name: str,
    deployment_uid: str,
    target_revision: str,
):
    """Locate the ReplicaSet owned by this exact Deployment UID at target_revision."""
    rs_list = apps_v1.list_namespaced_replica_set(namespace=namespace)
    for rs in getattr(rs_list, "items", None) or []:
        meta = getattr(rs, "metadata", None)
        owners = getattr(meta, "owner_references", None) or []
        owned_by_target = any(
            getattr(o, "kind", None) == "Deployment"
            and getattr(o, "name", None) == deployment_name
            and getattr(o, "uid", None) == deployment_uid
            for o in owners
        )
        if not owned_by_target:
            continue
        annotations = dict(getattr(meta, "annotations", None) or {})
        if str(annotations.get("deployment.kubernetes.io/revision", "")).strip() == target_revision:
            return rs
    return None


def _template_spec_to_patch_dict(template) -> dict:
    """Convert a V1PodTemplateSpec into a clean patch dict without pod-template-hash."""
    if hasattr(template, "to_dict"):
        raw = template.to_dict()
    elif isinstance(template, dict):
        raw = dict(template)
    else:
        raise HTTPException(
            status_code=500,
            detail="Target ReplicaSet pod template could not be serialized.",
        )
    metadata = dict(raw.get("metadata") or {})
    labels = dict(metadata.get("labels") or {})
    labels.pop("pod-template-hash", None)
    metadata["labels"] = labels
    return {"metadata": metadata, "spec": raw.get("spec") or {}}


class DeploymentRollbackRequest(BaseModel):
    proposal_id: int = Field(gt=0)
    confirmed: bool


@app.post("/execute/deployment-rollback")
def execute_deployment_rollback(
    request: DeploymentRollbackRequest,
    _: None = Depends(verify_executor_token),
    authenticated_user_token: str | None = Header(
        default=None,
        alias="X-Authenticated-User-Token",
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Execute a separately approved Deployment rollback to an explicit revision."""
    user = verify_authenticated_user(
        user_token=authenticated_user_token,
        db=db,
    )

    try:
        proposal = load_approved_phase4_proposal(
            db=db,
            proposal_id=request.proposal_id,
            confirmed=request.confirmed,
            expected_action="rollback_deployment",
        )
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    enforce_unprotected_namespace(getattr(proposal, "namespace", None))
    enforce_executor_cluster_binding(db, user, proposal)
    target_revision = validate_rollback_params(getattr(proposal, "action_params", None))
    enforce_approval_ttl(proposal, strict=True)
    enforce_action_rate_limit(db, proposal)

    try:
        claim_proposal_for_execution(db=db, proposal_id=proposal.id)
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_started",
            outcome="started",
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_kind": proposal.resource_kind,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "target_revision": target_revision,
                "parent_proposal_id": getattr(proposal, "parent_proposal_id", None),
                "approval_binding_hash": getattr(proposal, "approval_binding_hash", None),
            },
        )
    except AuditPersistenceError as exc:
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    pre_state: dict = {}
    previous_revision: str | None = None

    try:
        apps_v1 = load_kubernetes_apps_client()
        live_dep = apps_v1.read_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
        )
        verify_target_uid(proposal, live_dep.metadata.uid, required=True)

        pre_snap = extract_deployment_snapshot(live_dep)
        previous_revision = pre_snap.get("revision")
        pre_state = build_pre_state_snapshot(
            resource_kind="Deployment",
            resource_name=proposal.resource_name,
            namespace=proposal.namespace,
            uid=str(live_dep.metadata.uid),
            spec_summary={
                "replicas": pre_snap.get("desired_replicas"),
                "available_replicas": pre_snap.get("available_replicas"),
                "ready_replicas": pre_snap.get("ready_replicas"),
                "generation": pre_snap.get("generation"),
            },
            revision=previous_revision,
        )
        proposal.pre_state = pre_state
        db.commit()

        if previous_revision is not None and str(previous_revision).strip() == target_revision:
            raise HTTPException(
                status_code=400,
                detail=f"Deployment is already at revision '{target_revision}'.",
            )

        target_rs = find_owned_replicaset_for_revision(
            apps_v1,
            namespace=proposal.namespace,
            deployment_name=proposal.resource_name,
            deployment_uid=str(live_dep.metadata.uid),
            target_revision=target_revision,
        )
        if target_rs is None or getattr(getattr(target_rs, "spec", None), "template", None) is None:
            raise HTTPException(
                status_code=404,
                detail=f"Revision '{target_revision}' not found for Deployment '{proposal.resource_name}'.",
            )

        template_patch = _template_spec_to_patch_dict(target_rs.spec.template)
        patched_dep = apps_v1.patch_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
            body={"spec": {"template": template_patch}},
        )
        patched_gen = getattr(getattr(patched_dep, "metadata", None), "generation", None)
        if patched_gen is None and pre_snap.get("generation") is not None:
            patched_gen = int(pre_snap["generation"]) + 1

        evidence = verify_deployment_rollout(
            apps_v1,
            proposal,
            expected_uid=str(proposal.target_uid),
            min_generation=patched_gen,
        )
    except (ApiException, HTTPException) as exc:
        error_message = (
            f"Kubernetes API error: {exc.reason}"
            if isinstance(exc, ApiException)
            else str(exc.detail)
        )
        logger.exception("Deployment rollback failed for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={
                    "error": error_message,
                    "previous_revision": previous_revision,
                    "target_revision": target_revision,
                    "pre_state": pre_state,
                },
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(
            status_code=502,
            detail="Kubernetes rejected the Deployment rollback request.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected Deployment rollback failure for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={
                    "error": str(exc)[:500],
                    "previous_revision": previous_revision,
                    "target_revision": target_revision,
                    "pre_state": pre_state,
                },
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        raise HTTPException(
            status_code=500,
            detail="Deployment rollback execution failed.",
        ) from exc

    evidence_dict = evidence.to_dict()
    resulting_revision = evidence_dict.get("observed_state", {}).get("revision")
    record_proposal_verification_result(
        db=db,
        proposal_id=proposal.id,
        outcome=evidence.outcome,
        evidence=evidence_dict,
    )

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type=(
                "verification_succeeded"
                if evidence.outcome == "verified"
                else "verification_failed"
            ),
            outcome=evidence.outcome,
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "previous_revision": previous_revision,
                "target_revision": target_revision,
                "resulting_revision": resulting_revision,
                "parent_proposal_id": getattr(proposal, "parent_proposal_id", None),
                "pre_state": pre_state,
                "verification": evidence_dict,
            },
        )
    except AuditPersistenceError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if evidence.outcome != "verified":
        raise HTTPException(
            status_code=502,
            detail={
                "status": evidence.outcome,
                "proposal_id": proposal.id,
                "action": proposal.action,
                "previous_revision": previous_revision,
                "target_revision": target_revision,
                "resulting_revision": resulting_revision,
                "message": evidence.reason,
                "verification": evidence_dict,
            },
        )

    return {
        "status": "succeeded",
        "verification_status": evidence.outcome,
        "proposal_id": proposal.id,
        "action": proposal.action,
        "namespace": proposal.namespace,
        "resource_name": proposal.resource_name,
        "previous_revision": previous_revision,
        "target_revision": target_revision,
        "resulting_revision": resulting_revision,
        "pre_state": pre_state,
        "verification": evidence_dict,
    }


import re as _re

_K8S_CONTAINER_NAME_RE = _re.compile(r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$")
_K8S_QUANTITY_RE = _re.compile(r"^\d+(?:\.\d+)?(?:m|Ki|Mi|Gi|Ti|K|M|G|T)?$")
_ENV_KEY_RE = _re.compile(r"^[A-Z_][A-Z0-9_]*$")
_FORBIDDEN_ENV_SUBSTRINGS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PRIVATE_KEY",
    "API_KEY",
    "CREDENTIAL",
    "AWS_ACCESS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PYTHONPATH",
)


def validate_controlled_patch_params(action_params: dict | None) -> dict:
    """Strictly validate allowlisted patch_deployment fields and reject arbitrary patches."""
    if not isinstance(action_params, dict):
        raise HTTPException(
            status_code=400,
            detail="patch_deployment requires an explicit action_params object.",
        )

    allowed_top = {"container_name", "resources", "env"}
    extra_top = set(action_params.keys()) - allowed_top
    if extra_top:
        raise HTTPException(
            status_code=400,
            detail=f"Disallowed patch_deployment field(s): {sorted(extra_top)}.",
        )

    container_name = action_params.get("container_name")
    if (
        not isinstance(container_name, str)
        or not container_name.strip()
        or len(container_name) > 63
        or not _K8S_CONTAINER_NAME_RE.fullmatch(container_name.strip())
    ):
        raise HTTPException(
            status_code=400,
            detail="patch_deployment requires a valid 'container_name'.",
        )
    container_name = container_name.strip()

    has_resources = "resources" in action_params and action_params["resources"] is not None
    has_env = "env" in action_params and action_params["env"] is not None
    if not has_resources and not has_env:
        raise HTTPException(
            status_code=400,
            detail="patch_deployment must specify 'resources' and/or 'env'.",
        )

    cleaned_resources: dict[str, dict[str, str]] = {}
    if has_resources:
        res_obj = action_params["resources"]
        if not isinstance(res_obj, dict):
            raise HTTPException(status_code=400, detail="'resources' must be an object.")
        extra_res = set(res_obj.keys()) - {"requests", "limits"}
        if extra_res:
            raise HTTPException(
                status_code=400,
                detail=f"Disallowed resources field(s): {sorted(extra_res)}.",
            )
        for section in ("requests", "limits"):
            if section not in res_obj or res_obj[section] is None:
                continue
            sec_obj = res_obj[section]
            if not isinstance(sec_obj, dict):
                raise HTTPException(status_code=400, detail=f"'resources.{section}' must be an object.")
            extra_q = set(sec_obj.keys()) - {"cpu", "memory"}
            if extra_q:
                raise HTTPException(
                    status_code=400,
                    detail=f"Disallowed resources.{section} key(s): {sorted(extra_q)}.",
                )
            sec_clean: dict[str, str] = {}
            for qk, qv in sec_obj.items():
                if not isinstance(qv, str) or not _K8S_QUANTITY_RE.fullmatch(qv.strip()):
                    raise HTTPException(
                        status_code=400,
                        detail=f"Invalid Kubernetes quantity for resources.{section}.{qk}: '{qv}'.",
                    )
                sec_clean[qk] = qv.strip()
            if sec_clean:
                cleaned_resources[section] = sec_clean

    cleaned_env: dict[str, str] = {}
    if has_env:
        env_obj = action_params["env"]
        if not isinstance(env_obj, dict):
            raise HTTPException(status_code=400, detail="'env' must be a flat string-to-string object.")
        for ek, ev in env_obj.items():
            if not isinstance(ek, str) or not _ENV_KEY_RE.fullmatch(ek):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid environment variable name: '{ek}'.",
                )
            if any(tok in ek.upper() for tok in _FORBIDDEN_ENV_SUBSTRINGS):
                raise HTTPException(
                    status_code=400,
                    detail=f"Environment variable '{ek}' is security-sensitive and blocked.",
                )
            if not isinstance(ev, str) or len(ev) > 256:
                raise HTTPException(
                    status_code=400,
                    detail=f"Environment variable '{ek}' value must be a string <= 256 chars.",
                )
            cleaned_env[ek] = ev

    if not cleaned_resources and not cleaned_env:
        raise HTTPException(
            status_code=400,
            detail="patch_deployment produced an empty patch.",
        )

    return {
        "container_name": container_name,
        "resources": cleaned_resources,
        "env": cleaned_env,
    }


def _build_container_patch_body(validated: dict) -> dict:
    """Build a minimal strategic-merge patch targeting a single allowlisted container."""
    container_entry: dict = {"name": validated["container_name"]}
    if validated["resources"]:
        container_entry["resources"] = validated["resources"]
    if validated["env"]:
        container_entry["env"] = [
            {"name": k, "value": v} for k, v in sorted(validated["env"].items())
        ]
    return {
        "spec": {
            "template": {
                "spec": {
                    "containers": [container_entry],
                }
            }
        }
    }


def _verify_container_spec_applied(dep, validated: dict) -> tuple[bool, list[str]]:
    """Verify the live Deployment container spec reflects the approved patch fields."""
    mismatches: list[str] = []
    containers = getattr(
        getattr(getattr(getattr(dep, "spec", None), "template", None), "spec", None),
        "containers",
        None,
    ) or []
    target = next(
        (c for c in containers if getattr(c, "name", None) == validated["container_name"]),
        None,
    )
    if target is None:
        return False, [f"Container '{validated['container_name']}' not found in live Deployment."]

    live_res = getattr(target, "resources", None)
    for section, expected_map in (validated.get("resources") or {}).items():
        actual_map = dict(getattr(live_res, section, None) or {})
        for qk, qv in expected_map.items():
            if str(actual_map.get(qk, "")) != qv:
                mismatches.append(f"resources.{section}.{qk} expected '{qv}' got '{actual_map.get(qk)}'")

    live_env = {
        getattr(e, "name", ""): getattr(e, "value", None)
        for e in (getattr(target, "env", None) or [])
    }
    for ek, ev in (validated.get("env") or {}).items():
        if live_env.get(ek) != ev:
            mismatches.append(f"env.{ek} expected '{ev}' got '{live_env.get(ek)}'")

    return len(mismatches) == 0, mismatches


class DeploymentPatchRequest(BaseModel):
    proposal_id: int = Field(gt=0)
    confirmed: bool


@app.post("/execute/deployment-patch")
def execute_deployment_patch(
    request: DeploymentPatchRequest,
    _: None = Depends(verify_executor_token),
    authenticated_user_token: str | None = Header(
        default=None,
        alias="X-Authenticated-User-Token",
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Execute a two-stage approved, allowlisted Deployment patch with verification."""
    user = verify_authenticated_user(
        user_token=authenticated_user_token,
        db=db,
    )

    try:
        proposal = load_approved_phase4_proposal(
            db=db,
            proposal_id=request.proposal_id,
            confirmed=request.confirmed,
            expected_action="patch_deployment",
        )
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    enforce_unprotected_namespace(getattr(proposal, "namespace", None))
    enforce_executor_cluster_binding(db, user, proposal)
    validated_patch = validate_controlled_patch_params(getattr(proposal, "action_params", None))
    enforce_approval_ttl(proposal, strict=True)
    enforce_action_rate_limit(db, proposal)

    try:
        claim_proposal_for_execution(db=db, proposal_id=proposal.id)
    except ExecutionValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type="execution_started",
            outcome="started",
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_kind": proposal.resource_kind,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "patch_summary": validated_patch,
                "approval_binding_hash": getattr(proposal, "approval_binding_hash", None),
            },
        )
    except AuditPersistenceError as exc:
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    pre_state: dict = {}

    try:
        apps_v1 = load_kubernetes_apps_client()
        live_dep = apps_v1.read_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
        )
        verify_target_uid(proposal, live_dep.metadata.uid, required=True)

        containers = getattr(
            getattr(getattr(getattr(live_dep, "spec", None), "template", None), "spec", None),
            "containers",
            None,
        ) or []
        if not any(getattr(c, "name", None) == validated_patch["container_name"] for c in containers):
            raise HTTPException(
                status_code=404,
                detail=f"Container '{validated_patch['container_name']}' not found in Deployment '{proposal.resource_name}'.",
            )

        pre_snap = extract_deployment_snapshot(live_dep)
        pre_state = build_pre_state_snapshot(
            resource_kind="Deployment",
            resource_name=proposal.resource_name,
            namespace=proposal.namespace,
            uid=str(live_dep.metadata.uid),
            spec_summary={
                "container_name": validated_patch["container_name"],
                "replicas": pre_snap.get("desired_replicas"),
                "generation": pre_snap.get("generation"),
            },
            revision=pre_snap.get("revision"),
        )
        proposal.pre_state = pre_state
        db.commit()

        patch_body = _build_container_patch_body(validated_patch)
        patched_dep = apps_v1.patch_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
            body=patch_body,
        )
        patched_gen = getattr(getattr(patched_dep, "metadata", None), "generation", None)
        if patched_gen is None and pre_snap.get("generation") is not None:
            patched_gen = int(pre_snap["generation"]) + 1

        evidence = verify_deployment_rollout(
            apps_v1,
            proposal,
            expected_uid=str(proposal.target_uid),
            min_generation=patched_gen,
        )

        # Verify approved spec fields are present on the live Deployment.
        post_dep = apps_v1.read_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
        )
        spec_ok, spec_mismatches = _verify_container_spec_applied(post_dep, validated_patch)
        evidence_dict = evidence.to_dict()
        evidence_dict["checks"].append(
            {
                "check": "approved_patch_spec_present",
                "passed": spec_ok,
                "mismatches": spec_mismatches,
            }
        )
        if evidence.outcome == "verified" and not spec_ok:
            final_outcome = "verification_failed"
            evidence_dict["outcome"] = "verification_failed"
            evidence_dict["reason"] = "Rollout converged but approved patch spec did not match: " + "; ".join(spec_mismatches)
        else:
            final_outcome = evidence.outcome
    except (ApiException, HTTPException) as exc:
        error_message = (
            f"Kubernetes API error: {exc.reason}"
            if isinstance(exc, ApiException)
            else str(exc.detail)
        )
        logger.exception("Deployment patch failed for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={"error": error_message, "patch_summary": validated_patch, "pre_state": pre_state},
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(
            status_code=502,
            detail="Kubernetes rejected the Deployment patch request.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected Deployment patch failure for proposal %s", proposal.id)
        complete_proposal_execution(db=db, proposal_id=proposal.id, execution_status="failed")
        try:
            record_execution_audit(
                db=db,
                proposal=proposal,
                actor=user.username,
                event_type="execution_failed",
                outcome="failed",
                details={"error": str(exc)[:500], "patch_summary": validated_patch, "pre_state": pre_state},
            )
        except AuditPersistenceError as audit_exc:
            raise HTTPException(status_code=500, detail=str(audit_exc)) from audit_exc
        raise HTTPException(
            status_code=500,
            detail="Deployment patch execution failed.",
        ) from exc

    record_proposal_verification_result(
        db=db,
        proposal_id=proposal.id,
        outcome=final_outcome,
        evidence=evidence_dict,
    )

    try:
        record_execution_audit(
            db=db,
            proposal=proposal,
            actor=user.username,
            event_type=(
                "verification_succeeded"
                if final_outcome == "verified"
                else "verification_failed"
            ),
            outcome=final_outcome,
            details={
                "action": proposal.action,
                "namespace": proposal.namespace,
                "resource_name": proposal.resource_name,
                "target_uid": proposal.target_uid,
                "patch_summary": validated_patch,
                "pre_state": pre_state,
                "verification": evidence_dict,
            },
        )
    except AuditPersistenceError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    if final_outcome != "verified":
        raise HTTPException(
            status_code=502,
            detail={
                "status": final_outcome,
                "proposal_id": proposal.id,
                "action": proposal.action,
                "message": evidence_dict.get("reason", ""),
                "verification": evidence_dict,
            },
        )

    return {
        "status": "succeeded",
        "verification_status": final_outcome,
        "proposal_id": proposal.id,
        "action": proposal.action,
        "namespace": proposal.namespace,
        "resource_name": proposal.resource_name,
        "patch_summary": validated_patch,
        "pre_state": pre_state,
        "verification": evidence_dict,
    }
