"""Batch 3 Phase 3C.2: Integration tests for InvestigationPlan inside LangGraph & MCP workflow.

Pure mocks and isolated fixtures — no live Kubernetes, MCP, database, Chroma, or LLM calls.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app.langgraph import graph as graph_module
from app.langgraph.schemas import IntentCategory, InvestigationPlan, StructuredIntent
from app.langgraph.state import AgentState

CLUSTER_A = "11111111-1111-4111-8111-111111111111"
CLUSTER_B = "22222222-2222-4222-8222-222222222222"


def _make_state(question: str, **extra) -> AgentState:
    state: AgentState = {"question": question, "messages": []}
    state.update(extra)
    return state


def test_agent_state_has_optional_investigation_plan_and_18_fields():
    annotations = AgentState.__annotations__
    assert "structured_intent" in annotations
    assert "investigation_plan" in annotations
    assert len(annotations) == 18
    assert AgentState.__total__ is False


def test_analyze_question_attaches_validated_plan_in_single_llm_call():
    payload = json.dumps(
        {
            "analysis": "User wants to troubleshoot pod api-0 in namespace prod.",
            "structured_intent": {
                "category": "troubleshoot",
                "target_kind": "Pod",
                "target_name": "api-0",
                "namespace": "prod",
                "needs_rca": True,
            },
        }
    )
    mock_llm = AsyncMock()
    mock_llm.ainvoke.return_value = SimpleNamespace(content=payload)

    state = _make_state(
        "why is pod api-0 crashing in prod?",
        cluster_id=CLUSTER_A,
        user_id=7,
    )
    with patch.object(graph_module, "get_chat_model", return_value=mock_llm):
        result = asyncio.run(graph_module.analyze_question(state))

    assert mock_llm.ainvoke.await_count == 1
    assert isinstance(result["structured_intent"], StructuredIntent)
    assert isinstance(result["investigation_plan"], InvestigationPlan)
    plan = result["investigation_plan"]
    assert plan.cluster_id == CLUSTER_A
    assert plan.namespace == "prod"
    assert [step.operation for step in plan.steps] == [
        "list_pods",
        "get_pod_events",
        "get_pod_logs",
        "get_pod_owner",
    ]


def test_analyze_question_missing_cluster_skips_plan_without_local_fallback():
    payload = json.dumps(
        {
            "analysis": "User asks for cluster metrics.",
            "structured_intent": {"category": "metrics"},
        }
    )
    mock_llm = AsyncMock()
    mock_llm.ainvoke.return_value = SimpleNamespace(content=payload)

    state = _make_state("show cluster metrics")
    with patch.object(graph_module, "get_chat_model", return_value=mock_llm):
        result = asyncio.run(graph_module.analyze_question(state))

    assert mock_llm.ainvoke.await_count == 1
    assert isinstance(result["structured_intent"], StructuredIntent)
    assert "investigation_plan" not in result
    assert "error" not in result


def test_analyze_question_missing_intent_does_not_crash_or_attach_plan():
    mock_llm = AsyncMock()
    mock_llm.ainvoke.return_value = SimpleNamespace(content="Plain text analysis only.")

    state = _make_state("list pods in prod", cluster_id=CLUSTER_A, user_id=7)
    with patch.object(graph_module, "get_chat_model", return_value=mock_llm):
        result = asyncio.run(graph_module.analyze_question(state))

    assert result["analysis"] == "Plain text analysis only."
    assert "structured_intent" not in result
    assert "investigation_plan" not in result
    assert "error" not in result


def test_build_safe_investigation_plan_catches_planner_errors():
    bad_intent = StructuredIntent(
        category=IntentCategory.TROUBLESHOOT,
        namespace="INVALID/../NS",
    )
    state = _make_state("troubleshoot", cluster_id=CLUSTER_A, user_id=7)
    assert graph_module._build_safe_investigation_plan(state, bad_intent) is None


def test_resolve_active_investigation_plan_blocks_cross_cluster_mismatch():
    plan_for_a = graph_module._build_safe_investigation_plan(
        _make_state("metrics", cluster_id=CLUSTER_A, user_id=7),
        StructuredIntent(category=IntentCategory.METRICS),
    )
    assert plan_for_a is not None

    # Same cluster succeeds
    same_state = _make_state(
        "metrics",
        cluster_id=CLUSTER_A,
        investigation_plan=plan_for_a,
    )
    assert graph_module._resolve_active_investigation_plan(same_state) is plan_for_a

    # Different cluster rejected
    other_state = _make_state(
        "metrics",
        cluster_id=CLUSTER_B,
        investigation_plan=plan_for_a,
    )
    assert graph_module._resolve_active_investigation_plan(other_state) is None

    # Missing request cluster rejected
    missing_state = _make_state("metrics", investigation_plan=plan_for_a)
    assert graph_module._resolve_active_investigation_plan(missing_state) is None


def test_route_question_unchanged_with_investigation_plan_attached():
    plan = graph_module._build_safe_investigation_plan(
        _make_state("metrics", cluster_id=CLUSTER_A, user_id=7),
        StructuredIntent(category=IntentCategory.METRICS),
    )
    assert plan is not None

    without_plan = graph_module.route_question(_make_state("what is a DaemonSet?"))
    with_plan = graph_module.route_question(
        _make_state("what is a DaemonSet?", investigation_plan=plan)
    )
    assert without_plan == with_plan
    assert without_plan["route"] == "general"


# ---------------------------------------------------------------------------
# Plan-driven MCP execution integration tests (_execute_investigation_plan)
# ---------------------------------------------------------------------------


def test_execute_plan_invokes_operations_in_order_at_most_once():
    calls = []

    async def fake_call_mcp_tool(server_url, tool_name, arguments):
        calls.append((tool_name, dict(arguments)))
        return SimpleNamespace(
            is_error=False,
            structured_content={"result": {"ok": tool_name}},
        )

    plan = graph_module._build_safe_investigation_plan(
        _make_state("crash", cluster_id=CLUSTER_A, user_id=7),
        StructuredIntent(
            category=IntentCategory.TROUBLESHOOT,
            target_kind="Pod",
            target_name="api-0",
            namespace="prod",
            needs_rca=True,
        ),
    )
    assert plan is not None

    with patch.object(
        graph_module,
        "parse_mcp_result",
        side_effect=lambda raw: raw.structured_content["result"],
    ):
        ctx = asyncio.run(
            graph_module._execute_investigation_plan(
                plan,
                state=_make_state("crash", cluster_id=CLUSTER_A, user_id=7),
                call_mcp_tool=fake_call_mcp_tool,
            )
        )

    assert ctx is not None
    assert ctx["mode"] == "plan_driven"
    assert ctx["cluster_id"] == CLUSTER_A
    assert [c[0] for c in calls] == [
        "list_pods",
        "get_pod_events",
        "get_pod_logs",
        "get_pod_owner",
    ]
    assert len(calls) == len(set((c[0], json.dumps(c[1], sort_keys=True)) for c in calls))
    assert all(step["status"] == "collected" for step in ctx["steps_executed"])


def test_execute_plan_rejects_invalid_and_cross_cluster_plans_without_calling_mcp():
    calls = []

    async def fake_call_mcp_tool(server_url, tool_name, arguments):
        calls.append(tool_name)
        return SimpleNamespace(is_error=False, structured_content={"result": []})

    valid_plan_a = graph_module._build_safe_investigation_plan(
        _make_state("metrics", cluster_id=CLUSTER_A, user_id=7),
        StructuredIntent(category=IntentCategory.METRICS),
    )
    assert valid_plan_a is not None

    # Cross-cluster mismatch must NEVER execute
    cross_ctx = asyncio.run(
        graph_module._execute_investigation_plan(
            valid_plan_a,
            state=_make_state("metrics", cluster_id=CLUSTER_B, user_id=7),
            call_mcp_tool=fake_call_mcp_tool,
        )
    )
    assert cross_ctx is None
    assert calls == []

    # Destructive / unsupported operation must NEVER execute
    from app.langgraph.schemas import InvestigationStep
    unsafe_plan = InvestigationPlan(
        objective="Unsafe",
        cluster_id=CLUSTER_A,
        steps=[InvestigationStep(operation="delete_pod", arguments={"pod_name": "api-0"})],
    )
    assert (
        asyncio.run(
            graph_module._execute_investigation_plan(
                unsafe_plan,
                state=_make_state("delete", cluster_id=CLUSTER_A, user_id=7),
                call_mcp_tool=fake_call_mcp_tool,
            )
        )
        is None
    )
    assert calls == []

    # Pod-scoped operation missing namespace must NEVER execute (no silent "default")
    missing_ns_plan = InvestigationPlan(
        objective="Missing NS",
        cluster_id=CLUSTER_A,
        steps=[InvestigationStep(operation="get_pod_logs", arguments={"pod_name": "api-0"})],
    )
    assert (
        asyncio.run(
            graph_module._execute_investigation_plan(
                missing_ns_plan,
                state=_make_state("logs", cluster_id=CLUSTER_A, user_id=7),
                call_mcp_tool=fake_call_mcp_tool,
            )
        )
        is None
    )
    assert calls == []


def test_execute_plan_handles_errors_exceptions_and_empty_results_safely():
    async def fake_call_mcp_tool(server_url, tool_name, arguments):
        if tool_name == "list_pods":
            return SimpleNamespace(is_error=False, structured_content={"result": []})
        if tool_name == "get_pod_events":
            return SimpleNamespace(
                is_error=True,
                structured_content={"error": "RBAC denied"},
            )
        if tool_name == "get_pod_logs":
            raise TimeoutError("agent timeout")
        return SimpleNamespace(is_error=False, structured_content={"result": {"owner": "deploy/api"}})

    plan = graph_module._build_safe_investigation_plan(
        _make_state("crash", cluster_id=CLUSTER_A, user_id=7),
        StructuredIntent(
            category=IntentCategory.TROUBLESHOOT,
            target_kind="Pod",
            target_name="api-0",
            namespace="prod",
            needs_rca=True,
        ),
    )
    assert plan is not None

    with patch.object(
        graph_module,
        "parse_mcp_result",
        side_effect=lambda raw: raw.structured_content["error"] if raw.is_error else raw.structured_content["result"],
    ):
        ctx = asyncio.run(
            graph_module._execute_investigation_plan(
                plan,
                state=_make_state("crash", cluster_id=CLUSTER_A, user_id=7),
                call_mcp_tool=fake_call_mcp_tool,
            )
        )

    assert ctx is not None
    statuses = [s["status"] for s in ctx["steps_executed"]]
    assert statuses == ["empty", "error", "error", "collected"]


# ---------------------------------------------------------------------------
# Phase 3C.2 Final Hardening tests (bounded serialization & synthesis error)
# ---------------------------------------------------------------------------


def test_serialize_plan_context_truncates_large_output_with_explicit_metadata():
    large_logs = "ERROR line\n" * 1200  # > 8,000 chars
    raw_ctx = {
        "mode": "plan_driven",
        "objective": "Inspect api-0 logs",
        "cluster_id": CLUSTER_A,
        "namespace": "prod",
        "target_resources": ["Pod/api-0"],
        "steps_executed": [
            {
                "step": 1,
                "operation": "get_pod_logs",
                "arguments": {"pod_name": "api-0", "namespace": "prod"},
                "rationale": "Check startup errors",
                "status": "collected",
                "data": large_logs,
            },
            {
                "step": 2,
                "operation": "get_pod_events",
                "arguments": {"pod_name": "api-0", "namespace": "prod"},
                "rationale": "Check events",
                "status": "error",
                "error": "RBAC forbidden",
            },
        ],
    }

    bounded = graph_module._serialize_plan_context_for_prompt(raw_ctx, max_step_chars=500)
    assert bounded["cluster_id"] == CLUSTER_A
    assert bounded["namespace"] == "prod"
    assert bounded["truncated_steps"] == 1

    log_step = bounded["steps_executed"][0]
    assert log_step["operation"] == "get_pod_logs"
    assert log_step["arguments"] == {"pod_name": "api-0", "namespace": "prod"}
    assert log_step["status"] == "collected"
    assert log_step["truncated"] is True
    assert log_step["original_char_count"] == len(large_logs)
    assert len(log_step["data"]) == 500

    err_step = bounded["steps_executed"][1]
    assert err_step["status"] == "error"
    assert err_step["error"] == "RBAC forbidden"
    assert "truncated" not in err_step


def test_serialize_plan_context_preserves_normal_payload_without_truncation():
    raw_ctx = {
        "mode": "plan_driven",
        "objective": "Check pods",
        "cluster_id": CLUSTER_A,
        "namespace": "prod",
        "target_resources": [],
        "steps_executed": [
            {
                "step": 1,
                "operation": "list_pods",
                "arguments": {"namespace": "prod"},
                "rationale": "Inspect pods",
                "status": "collected",
                "data": [{"name": "api-0", "status": "Running"}],
            }
        ],
    }

    bounded = graph_module._serialize_plan_context_for_prompt(raw_ctx)
    assert "truncated_steps" not in bounded
    step = bounded["steps_executed"][0]
    assert "truncated" not in step
    assert step["data"] == [{"name": "api-0", "status": "Running"}]


def test_mcp_response_distinguishes_synthesis_failure_from_retrieval_failure():
    plan = graph_module._build_safe_investigation_plan(
        _make_state("metrics", cluster_id=CLUSTER_A, user_id=7),
        StructuredIntent(category=IntentCategory.METRICS),
    )
    assert plan is not None

    state = _make_state(
        "show cluster metrics",
        cluster_id=CLUSTER_A,
        user_id=7,
        investigation_plan=plan,
    )
    collected_ctx = {
        "mode": "plan_driven",
        "objective": plan.objective,
        "cluster_id": CLUSTER_A,
        "namespace": None,
        "target_resources": [],
        "steps_executed": [
            {
                "step": 1,
                "operation": "get_cluster_metrics",
                "arguments": {},
                "rationale": "Collect cluster metrics",
                "status": "collected",
                "data": {"nodes": 3},
            }
        ],
    }

    mock_llm = AsyncMock()
    mock_llm.ainvoke.side_effect = RuntimeError("Bearer secret-token-value")

    with (
        patch.object(
            graph_module,
            "_execute_investigation_plan",
            AsyncMock(return_value=collected_ctx),
        ),
        patch.object(graph_module, "get_chat_model", return_value=mock_llm),
    ):
        result = asyncio.run(graph_module.mcp_response(state))

    assert result["error"] == "Unable to synthesize Kubernetes investigation response."
    assert result["error_message"] == "Plan response synthesis failed: RuntimeError"
    assert "secret-token-value" not in result["error_message"]
    assert result["context"]["steps_executed"][0]["status"] == "collected"
