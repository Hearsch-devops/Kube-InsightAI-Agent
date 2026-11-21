"""Proposal-only Kubernetes remediation.

This module constructs proposals only. It never executes Kubernetes operations.
"""

import re
from typing import Any


SUPPORTED_ACTIONS = {
    "restart_deployment": "Restart a Kubernetes Deployment",
    "delete_deployment": "Delete a specifically named Kubernetes Deployment",
    "review_pod_scheduling": "Review an unschedulable Pod's scheduling constraints",
    "delete_all_pods": "Delete Pods matching an approved label selector",
}

RESOURCE_NAME_PATTERN = re.compile(
    r"^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$"
)


def _extract_target(question: str, resource: str) -> str | None:
    """Extract a named Kubernetes resource from a user request."""
    match = re.search(
        rf"\b{resource}(?:\s+named)?\s+([^\s,;]+)",
        question,
    )
    return match.group(1).rstrip(".,!?") if match else None


def _extract_namespace(question: str) -> str | None:
    match = re.search(r"\bnamespace\s+([^\s,;]+)", question)
    return match.group(1).rstrip(".,!?") if match else None


def build_remediation_proposal(question: str) -> dict[str, Any] | None:
    """Construct a proposal without calling MCP, Kubernetes, or write tools."""
    normalized = question.strip().lower()

    restart_requested = any(
        phrase in normalized
        for phrase in (
            "restart deployment",
            "restart the deployment",
            "restart deployment named",
            "restart the deployment named",
        )
    )

    delete_deployment_requested = any(
        phrase in normalized
        for phrase in (
            "delete deployment",
            "delete the deployment",
            "delete deployment named",
            "delete the deployment named",
            "remove deployment",
            "remove the deployment",
        )
    )

    delete_all_pods_requested = (
        "delete all pods" in normalized
        or "delete all pod" in normalized
        or "remove all pods" in normalized
    )

    delete_pod_requested = bool(
        re.search(r"\b(?:delete|remove)\s+(?:the\s+)?pod\b", normalized)
    )

    pod_scheduling_requested = (
        any(
            phrase in normalized
            for phrase in (
                "propose remediation",
                "propose a remediation",
                "prepare a remediation proposal",
                "create a remediation proposal",
                "suggest remediation",
            )
        )
        and any(
            phrase in normalized
            for phrase in (
                "unschedulable pod",
                "pod is unschedulable",
                "pod scheduling",
                "failedscheduling",
                "failed scheduling",
            )
        )
    )

    if not (
        delete_all_pods_requested
        or delete_pod_requested
        or delete_deployment_requested
        or restart_requested
        or pod_scheduling_requested
    ):
        return None

    # Non-deletion proposals must not carry a Pod deletion selector.
    label_selector = None

    if delete_all_pods_requested:
        action = "delete_all_pods"
        resource = "pod"
        reason = (
            "The user explicitly requested deletion of all Pods "
            "in the specified namespace. Execution requires "
            "authorization and confirmation."
        )
        target = "*"
        label_selector = None

    elif restart_requested:
        action = "restart_deployment"
        resource = "deployment"
        reason = "The user explicitly requested a Deployment restart."
        target = _extract_target(normalized, resource)

    elif delete_deployment_requested:
        action = "delete_deployment"
        resource = "deployment"
        reason = (
            "The user explicitly requested deletion of a "
            "specifically named Kubernetes Deployment. "
            "Execution requires authorization and confirmation."
        )
        target = _extract_target(normalized, resource)

    elif delete_pod_requested:
        action = "delete_pod"
        resource = "pod"
        reason = (
            "The user explicitly requested deletion of this specific Pod. "
            "Execution requires authorization and confirmation."
        )
        target = _extract_target(normalized, resource)

    else:
        action = "review_pod_scheduling"
        resource = "pod"
        reason = (
            "Review the Pod's scheduling constraints and recommend "
            "a safe corrective action. No cluster changes are authorized."
        )
        target = _extract_target(normalized, resource)

    namespace = _extract_namespace(normalized)

    # Pod deletion proposals are restricted to the isolated test namespace.
    if action in ("delete_all_pods", "delete_pod") and namespace != "testing-files":
        return {
            "action": action,
            "status": "needs_clarification",
            "resource_kind": "Pod",
            "resource_name": target,
            "deployment": None,
            "namespace": namespace,
            "label_selector": label_selector,
            "reason": (
                "Executor Pod deletion is restricted to the "
                "testing-files namespace. Specify namespace testing-files."
            ),
            "execution_enabled": False,
        }

    if (
        resource == "pod"
        and action == "review_pod_scheduling"
        and target in {"scheduling", "is", "named", "in", "for"}
    ):
        target = None

    target_valid = (
        target == "*"
        if action == "delete_all_pods"
        else bool(target) and bool(RESOURCE_NAME_PATTERN.fullmatch(target))
    )

    namespace_allowed = (
        action != "delete_deployment"
        or namespace == "testing-files"
    )

    if (
        not target_valid
        or not namespace
        or not RESOURCE_NAME_PATTERN.fullmatch(namespace)
        or not namespace_allowed
    ):
        return {
            "action": action,
            "status": "needs_clarification",
            "resource_kind": resource.capitalize(),
            "resource_name": target,
            "deployment": target if resource == "deployment" else None,
            "namespace": namespace,
            "label_selector": label_selector,
            "reason": (
                "Deployment deletion is restricted to the testing-files namespace. "
                if action == "delete_deployment" and not namespace_allowed
                else f"A valid {resource} name and namespace are required "
                "before a proposal can be prepared."
            ),
            "execution_enabled": False,
        }

    return {
        "action": action,
        "status": "proposed",
        "resource_kind": resource.capitalize(),
        "resource_name": target,
        "deployment": target if resource == "deployment" else None,
        "namespace": namespace,
        "label_selector": label_selector,
        "reason": reason,
        "execution_enabled": False,
    }
