
"""Database-backed validation for Kubernetes execution proposals."""

import re

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.database import AuditEvent, RemediationProposal

NAMESPACE_PATTERN = re.compile(
    r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$"
)


class ExecutionValidationError(ValueError):
    """Raised when a proposal is not eligible for execution."""


def validate_local_cluster_binding(
    db: Session,
    proposal: RemediationProposal,
    expected_cluster_id=None,
) -> None:
    """Enforce that remediation proposals target the non-revoked Local Cluster only.

    Remote remediation is intentionally disabled in Batch 4. Cross-cluster
    execution is rejected even if a caller passes a mismatched cluster ID.
    """
    from app.database import Cluster

    cluster_id = getattr(proposal, "cluster_id", None)
    if expected_cluster_id is not None and cluster_id != expected_cluster_id:
        raise ExecutionValidationError(
            "Proposal cluster binding does not match the requested target cluster."
        )

    if cluster_id is None:
        # Legacy proposals created before Batch 1 backfill map to Local Cluster.
        return

    cluster = db.get(Cluster, cluster_id)
    if cluster is None:
        raise ExecutionValidationError("Proposal references an unknown cluster.")
    if cluster.status == "revoked" or cluster.revoked_at is not None:
        raise ExecutionValidationError("Cannot execute a proposal for a revoked cluster.")
    if cluster.connection_method != "local":
        raise ExecutionValidationError(
            "Remote cluster remediation is disabled. Proposals may only execute on Local Cluster."
        )


def load_approved_pod_deletion_proposal(
    db: Session,
    proposal_id: int,
    confirmed: bool,
) -> RemediationProposal:
    """Load and validate an approved namespace-wide Pod deletion proposal."""

    if confirmed is not True:
        raise ExecutionValidationError(
            "Explicit execution confirmation is required."
        )

    proposal = db.get(RemediationProposal, proposal_id)

    if proposal is None:
        raise ExecutionValidationError("Proposal not found.")

    if proposal.status != "approved":
        raise ExecutionValidationError(
            "Only approved proposals can be executed."
        )

    if proposal.action != "delete_all_pods":
        raise ExecutionValidationError(
            "Unsupported remediation action."
        )

    if proposal.resource_kind != "Pod":
        raise ExecutionValidationError(
            "Proposal target must be a Pod resource."
        )

    if proposal.resource_name != "*":
        raise ExecutionValidationError(
            "Proposal must target all Pods in the namespace."
        )

    if proposal.label_selector is not None:
        raise ExecutionValidationError(
            "Namespace-wide Pod deletion must not use a label selector."
        )

    if (
        not isinstance(proposal.namespace, str)
        or not NAMESPACE_PATTERN.fullmatch(proposal.namespace)
    ):
        raise ExecutionValidationError(
            "Invalid namespace stored in proposal."
        )

    if proposal.execution_enabled is not False:
        raise ExecutionValidationError(
            "Proposal execution state is invalid."
        )

    validate_local_cluster_binding(db, proposal)
    return proposal

def load_approved_deployment_deletion_proposal(
    db: Session,
    proposal_id: int,
    confirmed: bool,
) -> RemediationProposal:
    """Load and validate an approved Deployment deletion proposal."""

    if confirmed is not True:
        raise ExecutionValidationError(
            "Explicit execution confirmation is required."
        )

    proposal = db.get(RemediationProposal, proposal_id)

    if proposal is None:
        raise ExecutionValidationError("Proposal not found.")

    if proposal.status != "approved":
        raise ExecutionValidationError(
            "Only approved proposals can be executed."
        )

    if proposal.action != "delete_deployment":
        raise ExecutionValidationError(
            "Unsupported remediation action."
        )

    if proposal.resource_kind != "Deployment":
        raise ExecutionValidationError(
            "Proposal target must be a Deployment resource."
        )

    if (
        not isinstance(proposal.resource_name, str)
        or not re.fullmatch(
            r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?",
            proposal.resource_name,
        )
    ):
        raise ExecutionValidationError(
            "Proposal must target a specifically named Deployment."
        )

    if proposal.deployment != proposal.resource_name:
        raise ExecutionValidationError(
            "Deployment name does not match the proposal target."
        )

    if proposal.label_selector is not None:
        raise ExecutionValidationError(
            "Deployment deletion must not use a label selector."
        )

    if (
        not isinstance(proposal.namespace, str)
        or not NAMESPACE_PATTERN.fullmatch(proposal.namespace)
    ):
        raise ExecutionValidationError(
            "Invalid namespace stored in proposal."
        )

    if proposal.execution_enabled is not False:
        raise ExecutionValidationError(
            "Proposal execution state is invalid."
        )

    validate_local_cluster_binding(db, proposal)
    return proposal

def load_approved_single_pod_deletion_proposal(
    db: Session,
    proposal_id: int,
    confirmed: bool,
) -> RemediationProposal:
    """Load and validate an approved single-Pod deletion proposal."""

    if confirmed is not True:
        raise ExecutionValidationError(
            "Explicit execution confirmation is required."
        )

    proposal = db.get(RemediationProposal, proposal_id)

    if proposal is None:
        raise ExecutionValidationError("Proposal not found.")

    if proposal.status != "approved":
        raise ExecutionValidationError(
            "Only approved proposals can be executed."
        )

    if proposal.action != "delete_pod":
        raise ExecutionValidationError(
            "Unsupported remediation action."
        )

    if proposal.resource_kind != "Pod":
        raise ExecutionValidationError(
            "Proposal target must be a Pod resource."
        )

    if (
        not isinstance(proposal.resource_name, str)
        or not re.fullmatch(
            r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?",
            proposal.resource_name,
        )
    ):
        raise ExecutionValidationError(
            "Proposal must target one valid, named Pod."
        )

    if proposal.label_selector not in (None, ""):
        raise ExecutionValidationError(
            "Single-Pod deletion must not use a label selector."
        )

    if (
        not isinstance(proposal.namespace, str)
        or not NAMESPACE_PATTERN.fullmatch(proposal.namespace)
    ):
        raise ExecutionValidationError(
            "Invalid namespace stored in proposal."
        )

    if proposal.execution_enabled is not False:
        raise ExecutionValidationError(
            "Proposal execution state is invalid."
        )

    validate_local_cluster_binding(db, proposal)
    return proposal

def claim_proposal_for_execution(db: Session, proposal_id: int) -> None:
    """Atomically claim an approved proposal for execution."""
    try:
        result = db.execute(
            update(RemediationProposal)
            .where(
                RemediationProposal.id == proposal_id,
                RemediationProposal.status == "approved",
                RemediationProposal.execution_status == "not_started",
                RemediationProposal.execution_enabled.is_(False),
            )
            .values(execution_status="running")
        )

        if result.rowcount != 1:
            db.rollback()
            raise ExecutionValidationError(
                "Proposal is already being executed, has already been "
                "executed, or is not eligible for execution."
            )

        db.commit()

    except ExecutionValidationError:
        raise
    except Exception:
        db.rollback()
        raise

def complete_proposal_execution(
    db: Session,
    proposal_id: int,
    execution_status: str,
) -> None:
    """Atomically record the terminal status of an execution."""

    if execution_status not in ("succeeded", "failed"):
        raise ExecutionValidationError(
            "Invalid terminal execution status."
        )

    try:
        result = db.execute(
            update(RemediationProposal)
            .where(
                RemediationProposal.id == proposal_id,
                RemediationProposal.execution_status == "running",
            )
            .values(execution_status=execution_status)
        )

        if result.rowcount != 1:
            db.rollback()
            raise ExecutionValidationError(
                "Proposal is not in the running state or was already completed."
            )

        db.commit()

    except ExecutionValidationError:
        raise
    except Exception:
        db.rollback()
        raise

def record_execution_audit(
    db: Session,
    proposal: RemediationProposal,
    actor: str,
    event_type: str,
    outcome: str,
    details: dict | None = None,
) -> None:
    """Persist an executor event in the shared audit table."""

    audit_details = {
        "action": proposal.action,
        "namespace": proposal.namespace,
        "resource_kind": proposal.resource_kind,
        "resource_name": proposal.resource_name,
        "outcome": outcome,
    }

    if details:
        audit_details.update(details)

    db.add(
        AuditEvent(
            proposal_id=proposal.id,
            actor=actor,
            event_type=event_type,
            details=audit_details,
        )
    )

    db.commit()
