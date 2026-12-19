"""Batch 3 Phase 3C.1: Standalone investigation planner and validator tests.

Pure Python fixtures only — no live Kubernetes, MCP, database, Chroma, or LLM calls.
"""

from __future__ import annotations

import pytest

from app.langgraph.planner import (
    DEFAULT_MAX_PLAN_STEPS,
    OPERATION_SPECS,
    POD_SCOPED_OPERATIONS,
    MissingClusterContextError,
    PlanValidationError,
    build_investigation_plan,
    validate_investigation_plan,
    validate_operation_step,
)
from app.langgraph.schemas import (
    IntentCategory,
    InvestigationPlan,
    InvestigationStep,
    StructuredIntent,
)
from app.services.agent_protocol import ALLOWED_OPERATIONS

CLUSTER_ID = "11111111-1111-4111-8111-111111111111"


# ---------------------------------------------------------------------------
# 1. Authoritative allowlist parity
# ---------------------------------------------------------------------------


def test_operation_specs_match_authoritative_allowlist_exactly():
    assert frozenset(OPERATION_SPECS.keys()) == ALLOWED_OPERATIONS
    assert len(ALLOWED_OPERATIONS) == 15
    assert all(spec.read_only for spec in OPERATION_SPECS.values())


# ---------------------------------------------------------------------------
# 2. Deterministic investigation plans
# ---------------------------------------------------------------------------


def test_valid_crashloopbackoff_plan():
    intent = StructuredIntent(
        category=IntentCategory.TROUBLESHOOT,
        target_kind="Pod",
        target_name="api-0",
        namespace="prod",
        needs_rca=True,
    )
    plan = build_investigation_plan(intent, cluster_id=CLUSTER_ID, user_id=42)
    assert plan is not None
    assert plan.cluster_id == CLUSTER_ID
    assert plan.namespace == "prod"
    ops = [step.operation for step in plan.steps]
    assert ops == ["list_pods", "get_pod_events", "get_pod_logs", "get_pod_owner"]
    assert len(plan.steps) <= DEFAULT_MAX_PLAN_STEPS
    assert plan.constraints["read_only"] is True
    assert all("cluster_id" not in step.arguments for step in plan.steps)


def test_valid_pending_unschedulable_plan():
    intent = StructuredIntent(
        category=IntentCategory.SCHEDULING,
        target_kind="Pod",
        target_name="worker-1",
        namespace="staging",
    )
    plan = build_investigation_plan(intent, cluster_id=CLUSTER_ID)
    assert plan is not None
    assert [step.operation for step in plan.steps] == [
        "get_pod_scheduling_details",
        "get_node_scheduling_details",
        "get_pod_events",
    ]
    assert plan.namespace == "staging"


def test_valid_networking_plan():
    intent = StructuredIntent(
        category=IntentCategory.NETWORKING,
        namespace="ingress-ns",
    )
    plan = build_investigation_plan(intent, cluster_id=CLUSTER_ID)
    assert plan is not None
    assert [step.operation for step in plan.steps] == [
        "list_services",
        "list_ingresses",
        "list_events",
    ]


def test_valid_metrics_plan_cluster_and_pod_scopes():
    cluster_intent = StructuredIntent(category=IntentCategory.METRICS)
    cluster_plan = build_investigation_plan(cluster_intent, cluster_id=CLUSTER_ID)
    assert cluster_plan is not None
    assert [s.operation for s in cluster_plan.steps] == ["get_cluster_metrics"]
    assert cluster_plan.namespace is None

    pod_intent = StructuredIntent(
        category=IntentCategory.METRICS,
        target_kind="Pod",
        namespace="prod",
    )
    pod_plan = build_investigation_plan(pod_intent, cluster_id=CLUSTER_ID)
    assert pod_plan is not None
    assert [s.operation for s in pod_plan.steps] == ["get_pod_metrics"]
    assert pod_plan.steps[0].arguments == {"namespace": "prod"}


def test_valid_logs_plan_with_and_without_time_window():
    # Unknown namespace on pod-scoped LOGS must return None (never silently target "default").
    missing_ns_intent = StructuredIntent(
        category=IntentCategory.LOGS,
        target_kind="Pod",
        target_name="web-1",
    )
    assert build_investigation_plan(missing_ns_intent, cluster_id=CLUSTER_ID) is None

    # Explicit "default" namespace IS valid when established by intent.
    explicit_default_intent = StructuredIntent(
        category=IntentCategory.LOGS,
        target_kind="Pod",
        target_name="web-1",
        namespace="default",
    )
    recent_plan = build_investigation_plan(explicit_default_intent, cluster_id=CLUSTER_ID)
    assert recent_plan is not None
    assert recent_plan.steps[0].operation == "get_pod_logs"
    assert recent_plan.steps[0].arguments["namespace"] == "default"
    assert recent_plan.namespace == "default"

    window_intent = StructuredIntent(
        category=IntentCategory.LOGS,
        target_kind="Pod",
        target_name="web-1",
        namespace="prod",
        time_window="2026-12-19T10:00:00Z/2026-12-19T11:00:00Z",
    )
    window_plan = build_investigation_plan(window_intent, cluster_id=CLUSTER_ID)
    assert window_plan is not None
    assert window_plan.steps[0].operation == "get_pod_logs_by_time"
    assert window_plan.steps[0].arguments["start_time"] == "2026-12-19T10:00:00Z"
    assert window_plan.steps[0].arguments["end_time"] == "2026-12-19T11:00:00Z"


def test_valid_ownership_plan():
    intent = StructuredIntent(
        category=IntentCategory.RESOURCE_LOOKUP,
        target_kind="Pod",
        target_name="api-0",
        namespace="prod",
        needs_rca=False,
    )
    plan = build_investigation_plan(intent, cluster_id=CLUSTER_ID)
    assert plan is not None
    assert [step.operation for step in plan.steps] == ["get_pod_owner"]
    assert plan.steps[0].arguments == {"pod_name": "api-0", "namespace": "prod"}


def test_general_ambiguous_and_remediation_return_no_plan():
    for category in (
        IntentCategory.GENERAL,
        IntentCategory.AMBIGUOUS,
        IntentCategory.REMEDIATION,
    ):
        intent = StructuredIntent(category=category)
        assert build_investigation_plan(intent, cluster_id=CLUSTER_ID) is None


# ---------------------------------------------------------------------------
# 3. Validation, security, and boundary enforcement
# ---------------------------------------------------------------------------


def test_unsupported_mcp_operation_rejected():
    step = InvestigationStep(operation="list_secrets", arguments={})
    with pytest.raises(PlanValidationError, match="ALLOWED_OPERATIONS"):
        validate_operation_step(step)


@pytest.mark.parametrize(
    "op",
    ["delete_pod", "patch_deployment", "restart_pod", "scale_deployment", "exec_pod"],
)
def test_destructive_or_remediation_operation_rejected(op: str):
    step = InvestigationStep(operation=op, arguments={})
    with pytest.raises(PlanValidationError, match="destructive"):
        validate_operation_step(step)


def test_missing_required_arguments_rejected():
    step = InvestigationStep(operation="get_pod_logs", arguments={"namespace": "prod"})
    with pytest.raises(PlanValidationError, match="missing required"):
        validate_operation_step(step)


def test_unsupported_arguments_and_cluster_id_arg_rejected():
    step_extra = InvestigationStep(
        operation="list_pods",
        arguments={"namespace": "prod", "label_selector": "app=web"},
    )
    with pytest.raises(PlanValidationError, match="unsupported"):
        validate_operation_step(step_extra)

    step_cluster = InvestigationStep(
        operation="list_pods",
        arguments={"cluster_id": CLUSTER_ID},
    )
    with pytest.raises(PlanValidationError, match="cluster_id"):
        validate_operation_step(step_cluster)


def test_incorrect_argument_types_rejected():
    bad_tail_bool = InvestigationStep(
        operation="get_pod_logs",
        arguments={"pod_name": "api-0", "namespace": "prod", "tail_lines": True},
    )
    with pytest.raises(PlanValidationError, match="not bool"):
        validate_operation_step(bad_tail_bool)

    bad_tail_str = InvestigationStep(
        operation="get_pod_logs",
        arguments={"pod_name": "api-0", "namespace": "prod", "tail_lines": "100"},
    )
    with pytest.raises(PlanValidationError, match="int"):
        validate_operation_step(bad_tail_str)

    bad_ts = InvestigationStep(
        operation="list_events_by_time",
        arguments={"namespace": None, "start_time": "yesterday", "end_time": "now"},
    )
    with pytest.raises(PlanValidationError, match="ISO-8601"):
        validate_operation_step(bad_ts)


def test_invalid_namespace_and_scope_mismatch_rejected():
    bad_ns = InvestigationStep(
        operation="list_pods",
        arguments={"namespace": "PROD/../kube-system"},
    )
    with pytest.raises(PlanValidationError, match="Invalid Kubernetes namespace"):
        validate_operation_step(bad_ns)

    mismatched = InvestigationStep(
        operation="list_pods",
        arguments={"namespace": "kube-system"},
    )
    with pytest.raises(PlanValidationError, match="conflicts with expected namespace"):
        validate_operation_step(mismatched, expected_namespace="prod")


def test_duplicate_operations_rejected_unless_distinct_targets():
    dup_plan = InvestigationPlan(
        objective="Check pods twice",
        cluster_id=CLUSTER_ID,
        namespace="prod",
        steps=[
            InvestigationStep(operation="get_pod_events", arguments={"pod_name": "api-0", "namespace": "prod"}),
            InvestigationStep(operation="get_pod_events", arguments={"pod_name": "api-0", "namespace": "prod"}),
        ],
    )
    with pytest.raises(PlanValidationError, match="Duplicate"):
        validate_investigation_plan(dup_plan)

    distinct_plan = InvestigationPlan(
        objective="Check two pods",
        cluster_id=CLUSTER_ID,
        namespace="prod",
        steps=[
            InvestigationStep(operation="get_pod_events", arguments={"pod_name": "api-0", "namespace": "prod"}),
            InvestigationStep(operation="get_pod_events", arguments={"pod_name": "api-1", "namespace": "prod"}),
        ],
    )
    assert validate_investigation_plan(distinct_plan) is distinct_plan


def test_max_step_limit_enforced():
    steps = [
        InvestigationStep(operation="get_pod_events", arguments={"pod_name": f"api-{i}", "namespace": "prod"})
        for i in range(6)
    ]
    plan = InvestigationPlan(
        objective="Too many steps",
        cluster_id=CLUSTER_ID,
        namespace="prod",
        steps=steps,
    )
    with pytest.raises(PlanValidationError, match="max_steps=5"):
        validate_investigation_plan(plan, max_steps=5)


def test_missing_cluster_context_and_no_local_fallback():
    intent = StructuredIntent(category=IntentCategory.METRICS)

    with pytest.raises(MissingClusterContextError, match="local-cluster fallback is disabled"):
        build_investigation_plan(intent, cluster_id=None)

    with pytest.raises(MissingClusterContextError, match="cannot be blank"):
        build_investigation_plan(intent, cluster_id="   ")

    # Explicit opt-out keeps cluster_id as None (never fabricates "local").
    optional_plan = build_investigation_plan(
        intent,
        cluster_id=None,
        require_cluster_id=False,
    )
    assert optional_plan is not None
    assert optional_plan.cluster_id is None
    assert optional_plan.cluster_id != "local"


# ---------------------------------------------------------------------------
# 4. Phase 3C.2 mandatory namespace safety for all 5 pod-scoped operations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pod_op",
    sorted(
        [
            "get_pod_owner",
            "get_pod_logs",
            "get_pod_logs_by_time",
            "get_pod_events",
            "get_pod_scheduling_details",
        ]
    ),
)
def test_pod_scoped_operations_reject_missing_namespace_and_accept_explicit(pod_op: str):
    assert pod_op in POD_SCOPED_OPERATIONS

    # Missing namespace key rejected
    with pytest.raises(PlanValidationError, match="explicit 'namespace'"):
        validate_operation_step(
            InvestigationStep(operation=pod_op, arguments={"pod_name": "api-0"})
        )

    # Explicit None namespace rejected
    with pytest.raises(PlanValidationError, match="explicit 'namespace'"):
        validate_operation_step(
            InvestigationStep(operation=pod_op, arguments={"pod_name": "api-0", "namespace": None})
        )

    # Manually constructed plan cannot bypass namespace validation
    manual_plan = InvestigationPlan(
        objective="Manual bypass attempt",
        cluster_id=CLUSTER_ID,
        steps=[InvestigationStep(operation=pod_op, arguments={"pod_name": "api-0"})],
    )
    with pytest.raises(PlanValidationError, match="explicit 'namespace'"):
        validate_investigation_plan(manual_plan)

    # Explicit "prod" and explicit "default" are both accepted
    validate_operation_step(
        InvestigationStep(operation=pod_op, arguments={"pod_name": "api-0", "namespace": "prod"})
    )
    validate_operation_step(
        InvestigationStep(operation=pod_op, arguments={"pod_name": "api-0", "namespace": "default"})
    )


def test_cluster_wide_namespace_optional_ops_remain_valid_without_namespace():
    for op in ("list_pods", "list_events", "list_deployments", "list_services", "list_ingresses", "get_pod_metrics"):
        validate_operation_step(InvestigationStep(operation=op, arguments={}))
        validate_operation_step(InvestigationStep(operation=op, arguments={"namespace": None}))


def test_troubleshoot_without_namespace_uses_cluster_wide_ops_only():
    intent = StructuredIntent(
        category=IntentCategory.TROUBLESHOOT,
        target_kind="Pod",
        target_name="api-0",
        namespace=None,
    )
    plan = build_investigation_plan(intent, cluster_id=CLUSTER_ID)
    assert plan is not None
    ops = [step.operation for step in plan.steps]
    assert ops == ["list_pods", "list_events"]
    assert all(op not in POD_SCOPED_OPERATIONS for op in ops)


# ---------------------------------------------------------------------------
# 5. AST-based MCP contract consistency against app/mcp/server.py
# ---------------------------------------------------------------------------


def _extract_mcp_tool_contracts():
    import ast
    from pathlib import Path

    server_path = Path("app/mcp/server.py")
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    contracts = {}

    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        is_tool = any(
            isinstance(dec, ast.Call)
            and isinstance(dec.func, ast.Attribute)
            and dec.func.attr == "tool"
            for dec in node.decorator_list
        )
        if not is_tool:
            continue

        args = node.args.args
        defaults = node.args.defaults
        num_required = len(args) - len(defaults)
        required = set()
        optional = set()
        arg_types = {}
        nullable = set()
        has_default_ns_literal = False

        for idx, arg in enumerate(args):
            name = arg.arg
            if idx < num_required:
                required.add(name)
            else:
                optional.add(name)
                default_node = defaults[idx - num_required]
                if name == "namespace" and isinstance(default_node, ast.Constant) and default_node.value == "default":
                    has_default_ns_literal = True

            ann = ast.unparse(arg.annotation) if arg.annotation else ""
            if "None" in ann:
                nullable.add(name)
            if "int" in ann:
                arg_types[name] = int
            elif "str" in ann:
                arg_types[name] = str

        contracts[node.name] = {
            "required": frozenset(required),
            "optional": frozenset(optional),
            "arg_types": arg_types,
            "nullable": frozenset(nullable),
            "requires_explicit_namespace": has_default_ns_literal,
        }

    return contracts


def _assert_specs_match_contracts(specs, contracts):
    assert frozenset(specs.keys()) == frozenset(contracts.keys())
    for op, spec in specs.items():
        actual = contracts[op]
        assert spec.required == actual["required"], f"{op} required mismatch: {spec.required} != {actual['required']}"
        assert spec.optional == actual["optional"], f"{op} optional mismatch: {spec.optional} != {actual['optional']}"
        assert spec.arg_types == actual["arg_types"], f"{op} arg_types mismatch: {spec.arg_types} != {actual['arg_types']}"
        assert spec.nullable == actual["nullable"], f"{op} nullable mismatch: {spec.nullable} != {actual['nullable']}"
        assert spec.requires_explicit_namespace == actual["requires_explicit_namespace"], (
            f"{op} requires_explicit_namespace mismatch"
        )


def test_operation_specs_match_mcp_server_ast_contracts():
    contracts = _extract_mcp_tool_contracts()
    assert len(contracts) == 15
    _assert_specs_match_contracts(OPERATION_SPECS, contracts)


def test_deliberately_mismatched_spec_fails_contract_consistency():
    from dataclasses import replace

    contracts = _extract_mcp_tool_contracts()
    broken = dict(OPERATION_SPECS)
    broken["get_pod_logs"] = replace(
        broken["get_pod_logs"],
        optional=broken["get_pod_logs"].optional | frozenset({"bogus_arg"}),
    )
    with pytest.raises(AssertionError, match="optional mismatch"):
        _assert_specs_match_contracts(broken, contracts)
