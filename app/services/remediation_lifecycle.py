"""Phase 4 remediation lifecycle, parameter binding, and verification contracts.

Stage 1 defines pure server-side validation, hashing, state transitions, and
structured evidence contracts. It performs NO Kubernetes mutations and does NOT
enable autonomous remediation or automatic rollback.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

LEGACY_DELETION_ACTIONS = ("delete_all_pods", "delete_pod", "delete_deployment")
PHASE4_ACTIONS = (
    "restart_deployment",
    "scale_deployment",
    "rollback_deployment",
    "patch_deployment",
)
ALL_SUPPORTED_ACTIONS = LEGACY_DELETION_ACTIONS + PHASE4_ACTIONS

IRREVERSIBLE_OR_NON_ROLLOUT_ACTIONS = frozenset(LEGACY_DELETION_ACTIONS)

ACTION_RISK_LEVELS: dict[str, str] = {
    "restart_deployment": "medium",
    "scale_deployment": "medium",
    "rollback_deployment": "high",
    "patch_deployment": "high",
    "delete_pod": "critical",
    "delete_all_pods": "critical",
    "delete_deployment": "critical",
}

LIFECYCLE_STATES = frozenset(
    {
        "proposed",
        "pending_approval",
        "awaiting_second_approval",
        "approved",
        "executing",
        "executed",
        "verifying",
        "verified",
        "verification_failed",
        "expired",
        "rejected",
        "failed",
        "rollback_proposed",
        "rolled_back",
    }
)

ALLOWED_LIFECYCLE_TRANSITIONS: dict[str, frozenset[str]] = {
    "proposed": frozenset(
        {"pending_approval", "awaiting_second_approval", "rejected", "expired"}
    ),
    "pending_approval": frozenset(
        {"awaiting_second_approval", "rejected", "expired"}
    ),
    "awaiting_second_approval": frozenset({"approved", "rejected", "expired"}),
    "approved": frozenset({"executing", "expired", "rejected"}),
    "executing": frozenset({"executed", "failed"}),
    "executed": frozenset({"verifying", "failed"}),
    "verifying": frozenset({"verified", "verification_failed", "failed"}),
    "verified": frozenset({"rollback_proposed"}),
    "verification_failed": frozenset({"rollback_proposed"}),
    "failed": frozenset({"rollback_proposed"}),
    "rollback_proposed": frozenset({"rolled_back", "rejected", "expired"}),
    "rolled_back": frozenset(),
    "expired": frozenset(),
    "rejected": frozenset(),
}

VerificationOutcome = Literal["verified", "verification_failed", "inconclusive"]
VALID_VERIFICATION_OUTCOMES = frozenset(
    {"verified", "verification_failed", "inconclusive"}
)


class LifecycleTransitionError(ValueError):
    """Raised when a remediation lifecycle state transition is invalid."""


class ApprovalBindingError(ValueError):
    """Raised when immutable approval-bound parameters are missing or altered."""


class AuditPersistenceError(RuntimeError):
    """Raised when a required lifecycle audit event fails to persist."""


def is_phase4_action(action: str | None) -> bool:
    return (action or "").strip() in PHASE4_ACTIONS


def get_action_risk_level(action: str | None) -> str:
    return ACTION_RISK_LEVELS.get((action or "").strip(), "high")


def is_action_reversible(action: str | None) -> bool:
    """Only deployment rollout/spec actions support rollback proposals."""
    return (action or "").strip() in PHASE4_ACTIONS


def validate_lifecycle_transition(current_status: str, target_status: str) -> None:
    """Validate a server-side remediation lifecycle transition."""
    if current_status not in LIFECYCLE_STATES:
        raise LifecycleTransitionError(
            f"Unknown current lifecycle status: '{current_status}'."
        )
    if target_status not in LIFECYCLE_STATES:
        raise LifecycleTransitionError(
            f"Unknown target lifecycle status: '{target_status}'."
        )
    allowed = ALLOWED_LIFECYCLE_TRANSITIONS.get(current_status, frozenset())
    if target_status not in allowed:
        raise LifecycleTransitionError(
            f"Invalid lifecycle transition from '{current_status}' to '{target_status}'."
        )


def _normalize_iso(dt: datetime | str | None) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, str):
        return dt.strip() or None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def _canonicalize_params(params: Any) -> dict[str, Any]:
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise ApprovalBindingError("Proposal action_params must be a JSON object.")
    # Round-trip via canonical JSON to ensure deterministic hashing.
    return json.loads(
        json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    )


def build_approval_binding_payload(proposal: Any) -> dict[str, Any]:
    """Build the canonical immutable payload bound to human approvals."""
    cluster_id = getattr(proposal, "cluster_id", None)
    return {
        "proposal_id": int(getattr(proposal, "id")),
        "cluster_id": str(cluster_id) if cluster_id is not None else None,
        "namespace": (getattr(proposal, "namespace", None) or "").strip(),
        "resource_kind": (getattr(proposal, "resource_kind", None) or "").strip(),
        "resource_name": (getattr(proposal, "resource_name", None) or "").strip(),
        "target_uid": (getattr(proposal, "target_uid", None) or "").strip(),
        "action": (getattr(proposal, "action", None) or "").strip(),
        "action_params": _canonicalize_params(getattr(proposal, "action_params", None)),
        "requested_by": (getattr(proposal, "requested_by", None) or "").strip() or None,
        "expires_at": _normalize_iso(getattr(proposal, "expires_at", None)),
    }


def compute_approval_binding_hash(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest for an approval binding payload."""
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def verify_approval_binding(proposal: Any, expected_hash: str | None) -> str:
    """Recompute and constant-time compare the proposal's approval binding hash."""
    expected = (expected_hash or "").strip().lower()
    if not expected:
        raise ApprovalBindingError(
            "Proposal is missing its required approval binding hash."
        )
    actual = compute_approval_binding_hash(build_approval_binding_payload(proposal))
    if not hmac.compare_digest(actual, expected):
        raise ApprovalBindingError(
            "Proposal parameters or target identity changed after approval."
        )
    return actual


@dataclass(frozen=True)
class VerificationPolicy:
    timeout_seconds: int = 120
    poll_interval_seconds: int = 5
    max_attempts: int = 24


DEFAULT_VERIFICATION_POLICY = VerificationPolicy()


@dataclass(frozen=True)
class VerificationEvidence:
    outcome: VerificationOutcome
    action: str
    cluster_id: str | None
    namespace: str
    resource_kind: str
    resource_name: str
    target_uid: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    pre_state: dict[str, Any] = field(default_factory=dict)
    observed_state: dict[str, Any] = field(default_factory=dict)
    elapsed_seconds: float = 0.0
    attempts: int = 0
    reason: str = ""
    checked_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "action": self.action,
            "cluster_id": self.cluster_id,
            "namespace": self.namespace,
            "resource_kind": self.resource_kind,
            "resource_name": self.resource_name,
            "target_uid": self.target_uid,
            "checks": list(self.checks),
            "pre_state": dict(self.pre_state),
            "observed_state": dict(self.observed_state),
            "elapsed_seconds": round(float(self.elapsed_seconds), 3),
            "attempts": int(self.attempts),
            "reason": self.reason,
            "checked_at": self.checked_at,
        }


def build_pre_state_snapshot(
    *,
    resource_kind: str,
    resource_name: str,
    namespace: str,
    uid: str,
    spec_summary: dict[str, Any],
    revision: str | None = None,
) -> dict[str, Any]:
    """Capture a bounded, structured pre-action snapshot for audit & rollback."""
    return {
        "resource_kind": resource_kind,
        "resource_name": resource_name,
        "namespace": namespace,
        "uid": uid,
        "revision": revision,
        "spec_summary": _canonicalize_params(spec_summary),
        "captured_at": datetime.now(timezone.utc).isoformat(),
    }


def build_verification_evidence(
    *,
    outcome: VerificationOutcome,
    proposal: Any,
    checks: list[dict[str, Any]],
    observed_state: dict[str, Any],
    elapsed_seconds: float,
    attempts: int,
    reason: str = "",
) -> VerificationEvidence:
    if outcome not in VALID_VERIFICATION_OUTCOMES:
        raise ValueError(f"Invalid verification outcome: '{outcome}'.")
    cluster_id = getattr(proposal, "cluster_id", None)
    return VerificationEvidence(
        outcome=outcome,
        action=str(getattr(proposal, "action", "")),
        cluster_id=str(cluster_id) if cluster_id is not None else None,
        namespace=str(getattr(proposal, "namespace", "")),
        resource_kind=str(getattr(proposal, "resource_kind", "")),
        resource_name=str(getattr(proposal, "resource_name", "")),
        target_uid=str(getattr(proposal, "target_uid", "") or ""),
        checks=checks,
        pre_state=dict(getattr(proposal, "pre_state", None) or {}),
        observed_state=observed_state,
        elapsed_seconds=elapsed_seconds,
        attempts=attempts,
        reason=reason,
    )


def build_rollback_proposal_spec(
    parent_proposal: Any,
    *,
    requested_by: str,
    reason: str,
    target_revision: str | None = None,
) -> dict[str, Any]:
    """Construct attributes for a separate, human-approved rollback proposal.

    Never auto-approves or auto-executes. Refuses non-reversible actions.
    """
    parent_action = (getattr(parent_proposal, "action", None) or "").strip()
    if not is_action_reversible(parent_action):
        raise LifecycleTransitionError(
            f"Action '{parent_action}' is not reversible via automated rollback proposal."
        )
    pre_state = getattr(parent_proposal, "pre_state", None) or {}
    resolved_revision = target_revision or pre_state.get("revision")
    rollback_params: dict[str, Any] = {
        "parent_proposal_id": int(getattr(parent_proposal, "id")),
        "parent_action": parent_action,
    }
    if resolved_revision is not None:
        rollback_params["target_revision"] = str(resolved_revision)

    return {
        "cluster_id": getattr(parent_proposal, "cluster_id", None),
        "action": "rollback_deployment",
        "namespace": getattr(parent_proposal, "namespace", ""),
        "deployment": getattr(parent_proposal, "deployment", "") or getattr(parent_proposal, "resource_name", ""),
        "resource_kind": getattr(parent_proposal, "resource_kind", "Deployment"),
        "resource_name": getattr(parent_proposal, "resource_name", ""),
        "target_uid": getattr(parent_proposal, "target_uid", None),
        "action_params": rollback_params,
        "risk_level": get_action_risk_level("rollback_deployment"),
        "reason": reason.strip(),
        "status": "proposed",
        "execution_enabled": False,
        "execution_status": "not_started",
        "requested_by": requested_by,
        "parent_proposal_id": int(getattr(parent_proposal, "id")),
    }
