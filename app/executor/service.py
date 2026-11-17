
"""Database-backed validation for Kubernetes execution proposals."""

import re

from sqlalchemy.orm import Session

from app.database import RemediationProposal


NAMESPACE_PATTERN = re.compile(
    r"^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$"
)


class ExecutionValidationError(ValueError):
    """Raised when a proposal is not eligible for execution."""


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

    return proposal
