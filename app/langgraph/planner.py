"""Standalone, deterministic investigation planner for Batch 3, Phase 3C.1.

Converts a validated ``StructuredIntent`` into a validated ``InvestigationPlan``
using the authoritative ``ALLOWED_OPERATIONS`` allowlist from
``app.services.agent_protocol`` and the verified read-only MCP tool contracts
from ``app.mcp.server``.

This module performs planning and validation only. It never calls an LLM,
never executes MCP or Kubernetes operations, and never falls back to a local
cluster when ``cluster_id`` is missing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from app.langgraph.schemas import (
    IntentCategory,
    InvestigationPlan,
    InvestigationStep,
    StructuredIntent,
)
from app.services.agent_protocol import ALLOWED_OPERATIONS

DEFAULT_MAX_PLAN_STEPS = 5
MAX_TAIL_LINES = 10_000

_K8S_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_DESTRUCTIVE_PREFIXES = (
    "delete_",
    "patch_",
    "update_",
    "create_",
    "apply_",
    "restart_",
    "scale_",
    "drain_",
    "cordon_",
    "uncordon_",
    "exec_",
    "remediate_",
    "rollback_",
)


class PlanValidationError(ValueError):
    """Raised when an investigation plan or step fails safety or schema validation."""


class MissingClusterContextError(PlanValidationError):
    """Raised when an explicit cluster_id is required but missing or blank."""


@dataclass(frozen=True)
class OperationSpec:
    """Verified read-only contract matching an MCP tool in app/mcp/server.py."""

    required: frozenset[str] = frozenset()
    optional: frozenset[str] = frozenset()
    arg_types: dict[str, type] = None  # type: ignore[assignment]
    nullable: frozenset[str] = frozenset()
    read_only: bool = True
    may_expose_sensitive_data: bool = False
    requires_explicit_namespace: bool = False

    def __post_init__(self) -> None:
        if self.arg_types is None:
            object.__setattr__(self, "arg_types", {})

    @property
    def allowed_args(self) -> frozenset[str]:
        return self.required | self.optional


# Exact read-only argument contracts verified directly against app/mcp/server.py.
# Keys MUST remain aligned with app.services.agent_protocol.ALLOWED_OPERATIONS.
OPERATION_SPECS: dict[str, OperationSpec] = {
    "get_cluster_metrics": OperationSpec(),
    "get_pod_metrics": OperationSpec(
        optional=frozenset({"namespace"}),
        arg_types={"namespace": str},
        nullable=frozenset({"namespace"}),
    ),
    "list_pods": OperationSpec(
        optional=frozenset({"namespace"}),
        arg_types={"namespace": str},
        nullable=frozenset({"namespace"}),
    ),
    "get_pod_owner": OperationSpec(
        required=frozenset({"pod_name"}),
        optional=frozenset({"namespace"}),
        arg_types={"pod_name": str, "namespace": str},
        requires_explicit_namespace=True,
    ),
    "get_pod_logs": OperationSpec(
        required=frozenset({"pod_name"}),
        optional=frozenset({"namespace", "container", "tail_lines"}),
        arg_types={
            "pod_name": str,
            "namespace": str,
            "container": str,
            "tail_lines": int,
        },
        nullable=frozenset({"container"}),
        may_expose_sensitive_data=True,
        requires_explicit_namespace=True,
    ),
    "get_pod_logs_by_time": OperationSpec(
        required=frozenset({"pod_name"}),
        optional=frozenset({"namespace", "start_time", "end_time", "container"}),
        arg_types={
            "pod_name": str,
            "namespace": str,
            "start_time": str,
            "end_time": str,
            "container": str,
        },
        nullable=frozenset({"start_time", "end_time", "container"}),
        may_expose_sensitive_data=True,
        requires_explicit_namespace=True,
    ),
    "list_deployments": OperationSpec(
        optional=frozenset({"namespace"}),
        arg_types={"namespace": str},
        nullable=frozenset({"namespace"}),
    ),
    "list_events_by_time": OperationSpec(
        required=frozenset({"namespace", "start_time", "end_time"}),
        arg_types={"namespace": str, "start_time": str, "end_time": str},
        nullable=frozenset({"namespace"}),
    ),
    "list_events": OperationSpec(
        optional=frozenset({"namespace"}),
        arg_types={"namespace": str},
        nullable=frozenset({"namespace"}),
    ),
    "get_pod_events": OperationSpec(
        required=frozenset({"pod_name"}),
        optional=frozenset({"namespace"}),
        arg_types={"pod_name": str, "namespace": str},
        requires_explicit_namespace=True,
    ),
    "list_services": OperationSpec(
        optional=frozenset({"namespace"}),
        arg_types={"namespace": str},
        nullable=frozenset({"namespace"}),
    ),
    "list_ingresses": OperationSpec(
        optional=frozenset({"namespace"}),
        arg_types={"namespace": str},
        nullable=frozenset({"namespace"}),
    ),
    "list_namespaces": OperationSpec(),
    "get_pod_scheduling_details": OperationSpec(
        required=frozenset({"pod_name"}),
        optional=frozenset({"namespace"}),
        arg_types={"pod_name": str, "namespace": str},
        requires_explicit_namespace=True,
    ),
    "get_node_scheduling_details": OperationSpec(),
    "list_statefulsets": OperationSpec(
        optional=frozenset({"namespace", "page_limit", "continue_token"}),
        arg_types={"namespace": str, "page_limit": int, "continue_token": str},
        nullable=frozenset({"namespace", "page_limit", "continue_token"}),
    ),
    "list_daemonsets": OperationSpec(
        optional=frozenset({"namespace", "page_limit", "continue_token"}),
        arg_types={"namespace": str, "page_limit": int, "continue_token": str},
        nullable=frozenset({"namespace", "page_limit", "continue_token"}),
    ),
    "list_jobs": OperationSpec(
        optional=frozenset({"namespace", "page_limit", "continue_token"}),
        arg_types={"namespace": str, "page_limit": int, "continue_token": str},
        nullable=frozenset({"namespace", "page_limit", "continue_token"}),
    ),
    "list_cronjobs": OperationSpec(
        optional=frozenset({"namespace", "page_limit", "continue_token"}),
        arg_types={"namespace": str, "page_limit": int, "continue_token": str},
        nullable=frozenset({"namespace", "page_limit", "continue_token"}),
    ),
    "list_pvcs": OperationSpec(
        optional=frozenset({"namespace", "page_limit", "continue_token"}),
        arg_types={"namespace": str, "page_limit": int, "continue_token": str},
        nullable=frozenset({"namespace", "page_limit", "continue_token"}),
    ),
    "get_service_endpoints": OperationSpec(
        required=frozenset({"namespace"}),
        optional=frozenset({"page_limit", "continue_token"}),
        arg_types={"namespace": str, "page_limit": int, "continue_token": str},
        nullable=frozenset({"page_limit", "continue_token"}),
    ),
    "list_hpas": OperationSpec(
        optional=frozenset({"namespace", "page_limit", "continue_token"}),
        arg_types={"namespace": str, "page_limit": int, "continue_token": str},
        nullable=frozenset({"namespace", "page_limit", "continue_token"}),
    ),
}

POD_SCOPED_OPERATIONS: frozenset[str] = frozenset(
    op for op, spec in OPERATION_SPECS.items() if spec.requires_explicit_namespace
)


def _validate_k8s_name(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _K8S_LABEL_RE.match(cleaned):
        raise PlanValidationError(
            f"Invalid Kubernetes {field_name} value: {value!r}."
        )
    return cleaned


def _validate_iso_timestamp(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise PlanValidationError(f"Timestamp argument '{field_name}' cannot be blank.")
    try:
        datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PlanValidationError(
            f"Argument '{field_name}' must be a valid ISO-8601 timestamp."
        ) from exc
    return cleaned


def _parse_time_window_interval(time_window: str | None) -> tuple[str, str] | None:
    """Parse an explicit '<start_iso>/<end_iso>' interval if valid; otherwise None."""
    if not time_window or "/" not in time_window:
        return None
    parts = [part.strip() for part in time_window.split("/", 1)]
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    try:
        start_dt = datetime.fromisoformat(parts[0].replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(parts[1].replace("Z", "+00:00"))
    except ValueError:
        return None
    if start_dt > end_dt:
        return None
    return parts[0], parts[1]


def _normalize_cluster_id(cluster_id: str | None, *, require: bool) -> str | None:
    if cluster_id is None:
        if require:
            raise MissingClusterContextError(
                "Explicit cluster_id is required; local-cluster fallback is disabled."
            )
        return None
    cleaned = cluster_id.strip()
    if not cleaned:
        if require:
            raise MissingClusterContextError(
                "Explicit cluster_id cannot be blank; local-cluster fallback is disabled."
            )
        return None
    return cleaned


def _step_signature(step: InvestigationStep) -> tuple[str, str]:
    """Canonical signature for duplicate detection within a plan."""
    canonical_args = json.dumps(step.arguments, sort_keys=True, separators=(",", ":"))
    return step.operation, canonical_args


def _step_target_key(step: InvestigationStep) -> tuple[str | None, str | None]:
    pod_name = step.arguments.get("pod_name")
    namespace = step.arguments.get("namespace")
    return (
        pod_name if isinstance(pod_name, str) else None,
        namespace if isinstance(namespace, str) else None,
    )


def validate_operation_step(
    step: InvestigationStep,
    *,
    expected_namespace: str | None = None,
) -> None:
    """Validate a single InvestigationStep against ALLOWED_OPERATIONS and tool contracts."""
    op = step.operation.strip()

    if op.startswith(_DESTRUCTIVE_PREFIXES):
        raise PlanValidationError(
            f"Operation '{op}' is destructive or remediation-oriented and is forbidden."
        )

    if op not in ALLOWED_OPERATIONS:
        raise PlanValidationError(
            f"Operation '{op}' is not in the authoritative ALLOWED_OPERATIONS allowlist."
        )

    spec = OPERATION_SPECS.get(op)
    if spec is None:
        raise PlanValidationError(
            f"Operation '{op}' has no verified argument contract."
        )

    if not spec.read_only:
        raise PlanValidationError(f"Operation '{op}' is not permitted for read-only planning.")

    args = step.arguments
    if not isinstance(args, dict):
        raise PlanValidationError(f"Operation '{op}' arguments must be a dictionary.")

    if "cluster_id" in args:
        raise PlanValidationError(
            f"Operation '{op}' must not include 'cluster_id' in tool arguments; "
            "preserve cluster identity on InvestigationPlan.cluster_id."
        )

    missing = sorted(spec.required - set(args.keys()))
    if missing:
        raise PlanValidationError(
            f"Operation '{op}' is missing required argument(s): {', '.join(missing)}."
        )

    if spec.requires_explicit_namespace:
        ns_val = args.get("namespace")
        if ns_val is None or not isinstance(ns_val, str) or not ns_val.strip():
            raise PlanValidationError(
                f"Operation '{op}' requires an explicit 'namespace' argument "
                "to prevent silent fallback to the 'default' namespace."
            )

    unsupported = sorted(set(args.keys()) - spec.allowed_args)
    if unsupported:
        raise PlanValidationError(
            f"Operation '{op}' received unsupported argument(s): {', '.join(unsupported)}."
        )

    for key, value in args.items():
        if value is None:
            if key not in spec.nullable:
                raise PlanValidationError(
                    f"Argument '{key}' for operation '{op}' cannot be None."
                )
            continue

        expected_type = spec.arg_types[key]
        if expected_type is int and isinstance(value, bool):
            raise PlanValidationError(
                f"Argument '{key}' for operation '{op}' must be an int, not bool."
            )
        if not isinstance(value, expected_type):
            raise PlanValidationError(
                f"Argument '{key}' for operation '{op}' must be of type "
                f"{expected_type.__name__}, got {type(value).__name__}."
            )

        if key in ("namespace", "pod_name", "container"):
            if not value.strip():
                raise PlanValidationError(
                    f"Argument '{key}' for operation '{op}' cannot be blank."
                )
            if key in ("namespace", "pod_name"):
                _validate_k8s_name(value, field_name=key)

        if key == "tail_lines" and (value <= 0 or value > MAX_TAIL_LINES):
            raise PlanValidationError(
                f"Argument 'tail_lines' for operation '{op}' must be between 1 and {MAX_TAIL_LINES}."
            )

        if key in ("start_time", "end_time"):
            _validate_iso_timestamp(value, field_name=key)

    if expected_namespace is not None and "namespace" in args and args["namespace"] is not None:
        if args["namespace"] != expected_namespace:
            raise PlanValidationError(
                f"Operation '{op}' namespace '{args['namespace']}' conflicts with "
                f"expected namespace '{expected_namespace}'."
            )


def validate_investigation_plan(
    plan: InvestigationPlan,
    *,
    max_steps: int = DEFAULT_MAX_PLAN_STEPS,
    require_cluster_id: bool = True,
    expected_cluster_id: str | None = None,
    expected_namespace: str | None = None,
) -> InvestigationPlan:
    """Validate an entire InvestigationPlan for allowlist, contract, scope, and step limits."""
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps <= 0:
        raise PlanValidationError("max_steps must be a positive integer.")

    normalized_cluster = _normalize_cluster_id(plan.cluster_id, require=require_cluster_id)
    if expected_cluster_id is not None and normalized_cluster != expected_cluster_id.strip():
        raise PlanValidationError(
            "Plan cluster_id does not match the authorized request cluster context."
        )

    plan_namespace = plan.namespace
    if plan_namespace is not None:
        plan_namespace = _validate_k8s_name(plan_namespace, field_name="namespace")

    if expected_namespace is not None and plan_namespace != expected_namespace:
        raise PlanValidationError(
            f"Plan namespace '{plan_namespace}' conflicts with expected namespace '{expected_namespace}'."
        )

    if len(plan.steps) > max_steps:
        raise PlanValidationError(
            f"Investigation plan has {len(plan.steps)} steps, exceeding max_steps={max_steps}."
        )

    seen_signatures: set[tuple[str, str]] = set()
    targets_by_op: dict[str, set[tuple[str | None, str | None]]] = {}

    for step in plan.steps:
        validate_operation_step(step, expected_namespace=plan_namespace)

        signature = _step_signature(step)
        if signature in seen_signatures:
            raise PlanValidationError(
                f"Duplicate investigation step detected for operation '{step.operation}'."
            )
        seen_signatures.add(signature)

        target_key = _step_target_key(step)
        seen_targets = targets_by_op.setdefault(step.operation, set())
        if target_key in seen_targets:
            raise PlanValidationError(
                f"Duplicate operation '{step.operation}' for the same target scope."
            )
        seen_targets.add(target_key)

    return plan


def _add_step(
    steps: list[InvestigationStep],
    *,
    operation: str,
    arguments: dict[str, Any],
    rationale: str,
    max_steps: int,
) -> None:
    if len(steps) >= max_steps:
        raise PlanValidationError(
            f"Cannot add step '{operation}': plan reached max_steps={max_steps}."
        )
    step = InvestigationStep(
        operation=operation,
        arguments=arguments,
        rationale=rationale,
    )
    signature = _step_signature(step)
    if any(_step_signature(existing) == signature for existing in steps):
        return
    steps.append(step)


def _ns_args(namespace: str | None) -> dict[str, Any]:
    """Return {'namespace': namespace} ONLY when explicitly known; never invent 'default'."""
    return {"namespace": namespace} if namespace is not None else {}


def _pod_args(pod_name: str, namespace: str | None) -> dict[str, Any]:
    args: dict[str, Any] = {"pod_name": pod_name}
    if namespace is not None:
        args["namespace"] = namespace
    return args


def _build_target_resources(intent: StructuredIntent) -> list[str]:
    if intent.target_kind and intent.target_name:
        return [f"{intent.target_kind}/{intent.target_name}"]
    if intent.target_name:
        return [intent.target_name]
    if intent.target_kind:
        return [intent.target_kind]
    return []


def build_investigation_plan(
    intent: StructuredIntent,
    *,
    cluster_id: str | None,
    user_id: int | None = None,
    max_steps: int = DEFAULT_MAX_PLAN_STEPS,
    require_cluster_id: bool = True,
) -> InvestigationPlan | None:
    """Deterministically build and validate a bounded InvestigationPlan from a StructuredIntent.

    Returns ``None`` for intents that should not produce a Kubernetes MCP plan
    (``general``, ``ambiguous``, ``remediation``). Never executes MCP or LLM calls
    and never falls back to a local cluster when ``cluster_id`` is missing.
    """
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps <= 0:
        raise PlanValidationError("max_steps must be a positive integer.")

    if intent.category in (
        IntentCategory.GENERAL,
        IntentCategory.AMBIGUOUS,
        IntentCategory.REMEDIATION,
    ):
        return None

    normalized_cluster = _normalize_cluster_id(cluster_id, require=require_cluster_id)

    namespace: str | None = None
    if intent.namespace is not None:
        namespace = _validate_k8s_name(intent.namespace, field_name="namespace")

    target_name: str | None = None
    if intent.target_name is not None:
        target_name = _validate_k8s_name(intent.target_name, field_name="target_name")

    is_pod_target = bool(
        target_name
        and (intent.target_kind is None or intent.target_kind.strip().lower() == "pod")
    )
    time_interval = _parse_time_window_interval(intent.time_window)
    steps: list[InvestigationStep] = []
    target_resources = _build_target_resources(intent)

    category = intent.category

    if category == IntentCategory.TROUBLESHOOT:
        objective = (
            f"Troubleshoot {target_name}"
            if target_name
            else "Troubleshoot unhealthy Kubernetes workloads"
        )
        _add_step(
            steps,
            operation="list_pods",
            arguments=_ns_args(namespace),
            rationale="Inspect pod phases, readiness, restart counts, and container states.",
            max_steps=max_steps,
        )
        if is_pod_target and target_name and namespace is not None:
            _add_step(
                steps,
                operation="get_pod_events",
                arguments=_pod_args(target_name, namespace),
                rationale="Inspect recent pod events for CrashLoopBackOff, OOMKilled, or probe failures.",
                max_steps=max_steps,
            )
            if time_interval:
                start_t, end_t = time_interval
                log_args = _pod_args(target_name, namespace)
                log_args["start_time"] = start_t
                log_args["end_time"] = end_t
                _add_step(
                    steps,
                    operation="get_pod_logs_by_time",
                    arguments=log_args,
                    rationale="Inspect pod logs within the requested time window.",
                    max_steps=max_steps,
                )
            else:
                _add_step(
                    steps,
                    operation="get_pod_logs",
                    arguments=_pod_args(target_name, namespace),
                    rationale="Inspect recent pod logs for application or startup errors.",
                    max_steps=max_steps,
                )
            if len(steps) < max_steps:
                _add_step(
                    steps,
                    operation="get_pod_owner",
                    arguments=_pod_args(target_name, namespace),
                    rationale="Identify the owning ReplicaSet/Deployment for root-cause context.",
                    max_steps=max_steps,
                )
        else:
            if time_interval:
                start_t, end_t = time_interval
                _add_step(
                    steps,
                    operation="list_events_by_time",
                    arguments={
                        "namespace": namespace,
                        "start_time": start_t,
                        "end_time": end_t,
                    },
                    rationale="Inspect cluster/namespace events within the requested time window.",
                    max_steps=max_steps,
                )
            else:
                _add_step(
                    steps,
                    operation="list_events",
                    arguments=_ns_args(namespace),
                    rationale="Inspect recent events to narrow down failing resources.",
                    max_steps=max_steps,
                )
        expected_output = "Categorized troubleshooting findings backed by pod state, events, and logs."

    elif category == IntentCategory.SCHEDULING:
        objective = (
            f"Diagnose scheduling for pod {target_name}"
            if target_name
            else "Diagnose cluster and pod scheduling constraints"
        )
        if is_pod_target and target_name and namespace is not None:
            _add_step(
                steps,
                operation="get_pod_scheduling_details",
                arguments=_pod_args(target_name, namespace),
                rationale="Inspect node selectors, affinity rules, and tolerations on the pod.",
                max_steps=max_steps,
            )
        _add_step(
            steps,
            operation="get_node_scheduling_details",
            arguments={},
            rationale="Inspect node readiness, labels, roles, and taints.",
            max_steps=max_steps,
        )
        if is_pod_target and target_name and namespace is not None:
            _add_step(
                steps,
                operation="get_pod_events",
                arguments=_pod_args(target_name, namespace),
                rationale="Inspect scheduler failure events such as FailedScheduling.",
                max_steps=max_steps,
            )
        else:
            _add_step(
                steps,
                operation="list_events",
                arguments=_ns_args(namespace),
                rationale="Inspect scheduling-related events across the target scope.",
                max_steps=max_steps,
            )
        expected_output = "Scheduling mismatch summary comparing pod requirements to node capacity/taints."

    elif category == IntentCategory.NETWORKING:
        objective = "Inspect Kubernetes networking resources and related events"
        _add_step(
            steps,
            operation="list_services",
            arguments=_ns_args(namespace),
            rationale="List Services, ClusterIPs, types, and exposed ports.",
            max_steps=max_steps,
        )
        _add_step(
            steps,
            operation="list_ingresses",
            arguments=_ns_args(namespace),
            rationale="List Ingress rules, classes, hosts, and load balancer addresses.",
            max_steps=max_steps,
        )
        if len(steps) < max_steps:
            _add_step(
                steps,
                operation="list_events",
                arguments=_ns_args(namespace),
                rationale="Check for networking or ingress controller events.",
                max_steps=max_steps,
            )
        expected_output = "Summary of Services, Ingress routing, and any relevant networking events."

    elif category == IntentCategory.METRICS:
        is_pod_metrics = bool(
            (intent.target_kind and intent.target_kind.strip().lower() == "pod")
            or target_name
            or namespace is not None
        )
        if is_pod_metrics:
            objective = "Retrieve live pod CPU and memory metrics"
            _add_step(
                steps,
                operation="get_pod_metrics",
                arguments=_ns_args(namespace),
                rationale="Collect live CPU and memory usage for pods in the requested scope.",
                max_steps=max_steps,
            )
        else:
            objective = "Retrieve live cluster and node resource metrics"
            _add_step(
                steps,
                operation="get_cluster_metrics",
                arguments={},
                rationale="Collect cluster node health, capacity, allocatable resources, and usage.",
                max_steps=max_steps,
            )
        expected_output = "Live CPU and memory utilization summary."

    elif category == IntentCategory.LOGS:
        if not is_pod_target or not target_name or namespace is None:
            return None
        objective = f"Retrieve logs for pod {target_name}"
        if time_interval:
            start_t, end_t = time_interval
            log_args = _pod_args(target_name, namespace)
            log_args["start_time"] = start_t
            log_args["end_time"] = end_t
            _add_step(
                steps,
                operation="get_pod_logs_by_time",
                arguments=log_args,
                rationale="Retrieve timestamp-filtered logs for the requested time window.",
                max_steps=max_steps,
            )
        else:
            _add_step(
                steps,
                operation="get_pod_logs",
                arguments=_pod_args(target_name, namespace),
                rationale="Retrieve recent container logs for the target pod.",
                max_steps=max_steps,
            )
        expected_output = "Relevant pod log excerpts for the requested target."

    elif category == IntentCategory.EVENTS:
        objective = "Retrieve Kubernetes events"
        if is_pod_target and target_name and namespace is not None:
            _add_step(
                steps,
                operation="get_pod_events",
                arguments=_pod_args(target_name, namespace),
                rationale="Retrieve events scoped to the requested pod.",
                max_steps=max_steps,
            )
        elif time_interval:
            start_t, end_t = time_interval
            _add_step(
                steps,
                operation="list_events_by_time",
                arguments={
                    "namespace": namespace,
                    "start_time": start_t,
                    "end_time": end_t,
                },
                rationale="Retrieve events overlapping the requested ISO-8601 window.",
                max_steps=max_steps,
            )
        else:
            _add_step(
                steps,
                operation="list_events",
                arguments=_ns_args(namespace),
                rationale="Retrieve recent Kubernetes events in the requested scope.",
                max_steps=max_steps,
            )
        expected_output = "Chronological summary of relevant Kubernetes events."

    elif category == IntentCategory.RESOURCE_LOOKUP:
        kind = (intent.target_kind or "").strip().lower()
        if is_pod_target and target_name and intent.needs_rca is False and kind == "pod":
            if namespace is None:
                return None
            objective = f"Inspect ownership for pod {target_name}"
            _add_step(
                steps,
                operation="get_pod_owner",
                arguments=_pod_args(target_name, namespace),
                rationale="Identify whether the pod is standalone or owned by a ReplicaSet/Deployment.",
                max_steps=max_steps,
            )
        elif kind == "deployment":
            objective = "List Kubernetes deployments"
            _add_step(
                steps,
                operation="list_deployments",
                arguments=_ns_args(namespace),
                rationale="Inspect desired, ready, and available replicas for deployments.",
                max_steps=max_steps,
            )
        elif kind == "namespace":
            objective = "List Kubernetes namespaces"
            _add_step(
                steps,
                operation="list_namespaces",
                arguments={},
                rationale="List available namespaces and their phases.",
                max_steps=max_steps,
            )
        elif kind == "service":
            objective = "List Kubernetes services"
            _add_step(
                steps,
                operation="list_services",
                arguments=_ns_args(namespace),
                rationale="Inspect Services and exposed ports.",
                max_steps=max_steps,
            )
        elif kind == "ingress":
            objective = "List Kubernetes ingresses"
            _add_step(
                steps,
                operation="list_ingresses",
                arguments=_ns_args(namespace),
                rationale="Inspect Ingress hosts, classes, and addresses.",
                max_steps=max_steps,
            )
        else:
            objective = "List Kubernetes pods"
            _add_step(
                steps,
                operation="list_pods",
                arguments=_ns_args(namespace),
                rationale="Inspect pods in the requested scope.",
                max_steps=max_steps,
            )
        expected_output = "Structured inventory of requested Kubernetes resources."

    else:
        # MULTI_CLUSTER / FOLLOW_UP require higher-level context not yet wired in Phase 3C.1.
        return None

    constraints: dict[str, Any] = {
        "max_steps": max_steps,
        "read_only": True,
        "cluster_scoped": normalized_cluster is not None,
    }
    if intent.time_window is not None:
        constraints["time_window"] = intent.time_window
    if user_id is not None:
        constraints["has_authenticated_user"] = True

    plan = InvestigationPlan(
        objective=objective,
        cluster_id=normalized_cluster,
        namespace=namespace,
        target_resources=target_resources,
        steps=steps,
        constraints=constraints,
        expected_output=expected_output,
    )

    return validate_investigation_plan(
        plan,
        max_steps=max_steps,
        require_cluster_id=require_cluster_id,
        expected_cluster_id=normalized_cluster,
        expected_namespace=namespace,
    )


__all__ = [
    "DEFAULT_MAX_PLAN_STEPS",
    "MAX_TAIL_LINES",
    "OPERATION_SPECS",
    "POD_SCOPED_OPERATIONS",
    "MissingClusterContextError",
    "OperationSpec",
    "PlanValidationError",
    "build_investigation_plan",
    "validate_investigation_plan",
    "validate_operation_step",
]
