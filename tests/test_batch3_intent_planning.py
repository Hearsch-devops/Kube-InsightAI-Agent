"""Batch 3 Phase 3B: StructuredIntent extraction and AgentState integration tests.

All tests use mocked LLM responses and do not require live LLM, database, Chroma,
MCP, or Kubernetes connectivity.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from app.langgraph import graph as graph_module
from app.langgraph.schemas import IntentCategory, StructuredIntent
from app.langgraph.state import AgentState


def _make_state(question: str, **extra) -> AgentState:
    state: AgentState = {"question": question, "messages": []}
    state.update(extra)
    return state


# ---------------------------------------------------------------------------
# 1. AgentState contract
# ---------------------------------------------------------------------------


def test_agent_state_includes_optional_structured_intent_and_preserves_existing_fields():
    annotations = AgentState.__annotations__
    expected_existing = {
        "messages",
        "cluster_id",
        "user_id",
        "question",
        "analysis",
        "route",
        "remediation_proposal",
        "requested_pod",
        "requested_namespace",
        "investigation_intent",
        "ownership_intent",
        "context",
        "sources",
        "answer",
        "error",
        "error_message",
    }
    assert expected_existing.issubset(set(annotations.keys()))
    assert "structured_intent" in annotations
    assert len(annotations) == 17
    assert AgentState.__total__ is False


# ---------------------------------------------------------------------------
# 2. _extract_analysis_and_intent parser/validator scenarios
# ---------------------------------------------------------------------------


def test_extract_valid_json_with_all_fields():
    raw = json.dumps(
        {
            "analysis": "User wants to investigate CrashLoopBackOff on pod api-0 in prod.",
            "structured_intent": {
                "category": "troubleshoot",
                "target_kind": "Pod",
                "target_name": "api-0",
                "namespace": "prod",
                "time_window": "last 30m",
                "needs_rca": True,
                "ambiguity_reason": None,
            },
        }
    )
    analysis, intent = graph_module._extract_analysis_and_intent(raw)
    assert analysis == "User wants to investigate CrashLoopBackOff on pod api-0 in prod."
    assert isinstance(intent, StructuredIntent)
    assert intent.category == IntentCategory.TROUBLESHOOT
    assert intent.target_kind == "Pod"
    assert intent.target_name == "api-0"
    assert intent.namespace == "prod"
    assert intent.time_window == "last 30m"
    assert intent.needs_rca is True


def test_extract_valid_json_in_markdown_fence_with_optional_fields_omitted():
    raw = (
        "```json\n"
        '{"analysis": "User is asking a general Kubernetes question.", '
        '"structured_intent": {"category": "general"}}\n'
        "```"
    )
    analysis, intent = graph_module._extract_analysis_and_intent(raw)
    assert analysis == "User is asking a general Kubernetes question."
    assert isinstance(intent, StructuredIntent)
    assert intent.category == IntentCategory.GENERAL
    assert intent.target_kind is None
    assert intent.target_name is None
    assert intent.namespace is None
    assert intent.time_window is None
    assert intent.needs_rca is False
    assert intent.ambiguity_reason is None


def test_extract_invalid_json_preserves_text_without_fabricating_intent():
    raw = "User wants to check pod logs in staging."
    analysis, intent = graph_module._extract_analysis_and_intent(raw)
    assert analysis == raw
    assert intent is None


def test_extract_unsupported_category_rejects_intent_and_preserves_analysis():
    raw = json.dumps(
        {
            "analysis": "User asks to inspect cluster nodes.",
            "structured_intent": {"category": "unsupported_magic_category"},
        }
    )
    analysis, intent = graph_module._extract_analysis_and_intent(raw)
    assert analysis == "User asks to inspect cluster nodes."
    assert intent is None


def test_extract_unexpected_extra_fields_rejected_without_fabricating_intent():
    raw = json.dumps(
        {
            "analysis": "User checks service routing.",
            "structured_intent": {
                "category": "networking",
                "api_token": "should-not-be-here",
            },
        }
    )
    analysis, intent = graph_module._extract_analysis_and_intent(raw)
    assert analysis == "User checks service routing."
    assert intent is None


def test_extract_missing_required_fields_rejected():
    raw = json.dumps(
        {
            "analysis": "User mentions pod api-0.",
            "structured_intent": {"target_name": "api-0"},
        }
    )
    analysis, intent = graph_module._extract_analysis_and_intent(raw)
    assert analysis == "User mentions pod api-0."
    assert intent is None


def test_extract_empty_response_returns_empty_analysis_and_no_intent():
    for raw in ("", "   \n\t  "):
        analysis, intent = graph_module._extract_analysis_and_intent(raw)
        assert analysis == ""
        assert intent is None


def test_extract_pydantic_validation_failure_preserves_analysis():
    raw = json.dumps(
        {
            "analysis": "User wants RCA on checkout pod.",
            "structured_intent": {
                "category": "troubleshoot",
                "needs_rca": {"invalid": "type"},
            },
        }
    )
    analysis, intent = graph_module._extract_analysis_and_intent(raw)
    assert analysis == "User wants RCA on checkout pod."
    assert intent is None


# ---------------------------------------------------------------------------
# 3. analyze_question node behavior (single LLM call, safe fallback)
# ---------------------------------------------------------------------------


def test_analyze_question_success_sets_structured_intent_in_single_llm_call():
    payload = json.dumps(
        {
            "analysis": "User wants recent logs for pod web-1 in namespace default.",
            "structured_intent": {
                "category": "logs",
                "target_kind": "Pod",
                "target_name": "web-1",
                "namespace": "default",
                "needs_rca": False,
            },
        }
    )
    mock_llm = AsyncMock()
    mock_llm.ainvoke.return_value = SimpleNamespace(content=payload)

    with patch.object(graph_module, "get_chat_model", return_value=mock_llm):
        result = asyncio.run(
            graph_module.analyze_question(_make_state("show logs for pod web-1 in default"))
        )

    assert mock_llm.ainvoke.await_count == 1
    assert result["question"] == "show logs for pod web-1 in default"
    assert result["analysis"] == "User wants recent logs for pod web-1 in namespace default."
    assert isinstance(result["structured_intent"], StructuredIntent)
    assert result["structured_intent"].category == IntentCategory.LOGS
    assert "error" not in result


def test_analyze_question_malformed_json_preserves_analysis_and_omits_intent():
    plain_text = "User is asking why pods in prod are restarting."
    mock_llm = AsyncMock()
    mock_llm.ainvoke.return_value = SimpleNamespace(content=plain_text)

    with patch.object(graph_module, "get_chat_model", return_value=mock_llm):
        result = asyncio.run(
            graph_module.analyze_question(_make_state("why are pods in prod restarting?"))
        )

    assert mock_llm.ainvoke.await_count == 1
    assert result["analysis"] == plain_text
    assert "structured_intent" not in result
    assert "error" not in result


def test_analyze_question_llm_timeout_or_exception_returns_error_without_intent():
    mock_llm = AsyncMock()
    mock_llm.ainvoke.side_effect = TimeoutError("upstream timeout")

    with patch.object(graph_module, "get_chat_model", return_value=mock_llm):
        result = asyncio.run(
            graph_module.analyze_question(_make_state("list pods in default"))
        )

    assert mock_llm.ainvoke.await_count == 1
    assert result["analysis"] == ""
    assert result["error"] == "Unable to analyze the question."
    assert "structured_intent" not in result


# ---------------------------------------------------------------------------
# 4. Routing invariance: route_question ignores structured_intent in Phase 3B
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "question,conflicting_category,expected_route",
    [
        ("list pods in prod", IntentCategory.GENERAL, "mcp"),
        ("what is a Kubernetes ConfigMap?", IntentCategory.TROUBLESHOOT, "general"),
        ("restart pod api-0 in prod", IntentCategory.GENERAL, "remediation"),
    ],
)
def test_route_question_unchanged_with_or_without_structured_intent(
    question: str,
    conflicting_category: IntentCategory,
    expected_route: str,
):
    state_without = _make_state(question)
    state_with = _make_state(
        question,
        structured_intent=StructuredIntent(category=conflicting_category),
    )

    result_without = graph_module.route_question(state_without)
    result_with = graph_module.route_question(state_with)

    assert result_without["route"] == expected_route
    assert result_with["route"] == expected_route
    assert result_without == result_with
