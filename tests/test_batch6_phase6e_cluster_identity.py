"""Regression tests for Batch 6 Phase 6E backend canonical cluster identity and ordering."""

import ast
import asyncio
import logging
import re
import types
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

from fastapi import HTTPException

ROUTES_PATH = Path(__file__).resolve().parent.parent / "app" / "api" / "routes.py"


def _load_enforce_helper():
    """Load _enforce_canonical_cluster_id directly from routes.py without DB imports."""
    source = ROUTES_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(ROUTES_PATH))
    func_node = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_enforce_canonical_cluster_id"
    )
    module_ast = ast.Module(body=[func_node], type_ignores=[])
    namespace = {
        "HTTPException": HTTPException,
        "logger": logging.getLogger("test_phase6e_cluster_identity"),
    }
    exec(compile(module_ast, str(ROUTES_PATH), "exec"), namespace)
    return namespace["_enforce_canonical_cluster_id"]


def _load_chat_route_harness():
    """Load the actual async chat() route function from routes.py with mocked dependencies."""
    source = ROUTES_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(ROUTES_PATH))
    helper_node = next(
        n for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == "_enforce_canonical_cluster_id"
    )
    chat_node = next(
        n for n in tree.body
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "chat"
    )
    chat_node.decorator_list = []

    class FakeMetric:
        def __init__(self):
            self.calls = []
        def labels(self, **kwargs):
            self.calls.append(kwargs)
            return self
        def inc(self):
            return None
        def time(self):
            return nullcontext()

    class FakeHumanMessage:
        def __init__(self, content):
            self.content = content

    class FakeChatResponse:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class FakeHistoryRecord:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class FakeModel:
        def __init__(self, data):
            self._data = data
        def model_dump(self, mode="json"):
            return dict(self._data)

    # Track calls and verify ordering
    events = []
    history_records = []
    builder_inputs = []

    def fake_persist(proposal, requested_by, cluster_id):
        events.append(("persist_remediation_proposal", cluster_id))
        return {
            "id": 99,
            "action": proposal.get("action"),
            "notification_message": "Proposal persisted.",
        }

    class FakeDB:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def add(self, obj):
            events.append(("history_add", getattr(obj, "cluster_id", None)))
            history_records.append(obj)
        def commit(self):
            events.append(("history_commit", None))
        def scalars(self, stmt):
            return types.SimpleNamespace(all=lambda: [])

    def fake_build_timeline(state, **kwargs):
        events.append(("build_timeline", state.get("cluster_id")))
        builder_inputs.append(("timeline", dict(state)))
        return FakeModel({"cluster_id": state.get("cluster_id")})

    def fake_build_explorer(state, **kwargs):
        events.append(("build_explorer", state.get("cluster_id")))
        return {"cluster_id": state.get("cluster_id")}

    def fake_build_trace(state, **kwargs):
        events.append(("build_trace", state.get("cluster_id")))
        return FakeModel({"cluster_id": state.get("cluster_id")})

    fake_graph = MagicMock()
    fake_graph.ainvoke = AsyncMock()

    # Intercept lazy imports inside chat()
    import builtins
    real_import = builtins.__import__

    fake_modules = {
        "app.langgraph.graph": types.SimpleNamespace(graph=fake_graph),
        "app.langgraph.timeline": types.SimpleNamespace(build_investigation_timeline=fake_build_timeline),
        "app.langgraph.evidence_explorer": types.SimpleNamespace(build_evidence_explorer_payload=fake_build_explorer),
        "app.langgraph.traceability": types.SimpleNamespace(build_investigation_trace=fake_build_trace),
    }

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name in fake_modules:
            return fake_modules[name]
        return real_import(name, globals, locals, fromlist, level)

    ns = {
        "__builtins__": {**builtins.__dict__, "__import__": fake_import},
        "re": re,
        "logging": logging,
        "logger": logging.getLogger("test_phase6e_chat_route"),
        "HTTPException": HTTPException,
        "HumanMessage": FakeHumanMessage,
        "ChatResponse": FakeChatResponse,
        "ChatRequest": types.SimpleNamespace,
        "User": object,
        "Depends": lambda x=None: x,
        "get_current_user": lambda: None,
        "oauth2_scheme": lambda: "",
        "SessionLocal": FakeDB,
        "InvestigationHistory": FakeHistoryRecord,
        "get_cluster": MagicMock(),
        "ClusterNotFoundError": type("ClusterNotFoundError", (Exception,), {}),
        "ClusterAccessDeniedError": type("ClusterAccessDeniedError", (Exception,), {}),
        "ClusterRevokedError": type("ClusterRevokedError", (Exception,), {}),
        "AGENT_RUN_DURATION": FakeMetric(),
        "AGENT_RUNS": FakeMetric(),
        "AGENT_ERRORS": FakeMetric(),
        "persist_remediation_proposal": MagicMock(side_effect=fake_persist),
    }

    module_ast = ast.Module(body=[helper_node, chat_node], type_ignores=[])
    exec(compile(module_ast, str(ROUTES_PATH), "exec"), ns)

    return types.SimpleNamespace(
        chat=ns["chat"],
        graph=fake_graph,
        get_cluster=ns["get_cluster"],
        persist_remediation_proposal=ns["persist_remediation_proposal"],
        events=events,
        history_records=history_records,
        builder_inputs=builder_inputs,
    )


class TestCanonicalClusterIdentity(unittest.TestCase):
    def setUp(self):
        self.enforce = _load_enforce_helper()

    def test_missing_cluster_id_uses_canonical_target(self):
        state = {"question": "list pods", "route": "mcp"}
        out = self.enforce(state, "cluster-canonical-123")
        self.assertEqual(out["cluster_id"], "cluster-canonical-123")
        self.assertNotIn("cluster_id", state)

    def test_none_and_blank_cluster_id_use_canonical_target(self):
        for value in (None, "", "   "):
            out = self.enforce({"cluster_id": value}, "cluster-canonical-123")
            self.assertEqual(out["cluster_id"], "cluster-canonical-123")

    def test_matching_cluster_id_is_accepted(self):
        out = self.enforce(
            {"cluster_id": "cluster-canonical-123", "answer": "ok"},
            "cluster-canonical-123",
        )
        self.assertEqual(out["cluster_id"], "cluster-canonical-123")
        self.assertEqual(out["answer"], "ok")

    def test_conflicting_cluster_id_is_rejected(self):
        with self.assertRaises(HTTPException) as ctx:
            self.enforce(
                {"cluster_id": "cluster-other-999", "answer": "bad"},
                "cluster-canonical-123",
            )
        self.assertEqual(ctx.exception.status_code, 500)
        self.assertIn("mismatch", ctx.exception.detail.lower())

    def test_missing_canonical_target_is_rejected(self):
        with self.assertRaises(HTTPException) as ctx:
            self.enforce({"cluster_id": "cluster-a"}, "")
        self.assertEqual(ctx.exception.status_code, 500)

    def test_routes_py_no_longer_uses_setdefault_for_cluster_id(self):
        source = ROUTES_PATH.read_text(encoding="utf-8")
        self.assertNotIn(
            'b4_state.setdefault("cluster_id", target_cluster_id)',
            source,
        )
        self.assertIn("_enforce_canonical_cluster_id(", source)
        self.assertIn("cluster_id=target_cluster.id", source)


class TestChatRouteIdentityOrdering(unittest.TestCase):
    def _make_user(self):
        return types.SimpleNamespace(id=1, username="admin", role="admin", is_active=True)

    def _make_cluster(self, cluster_id="cluster-a", connection_method="local"):
        return types.SimpleNamespace(id=cluster_id, connection_method=connection_method)

    def _make_request(self, message="check pod", cluster_id="cluster-a"):
        return types.SimpleNamespace(message=message, cluster_id=cluster_id)

    def test_conflicting_identity_prevents_proposal_persistence_and_history(self):
        h = _load_chat_route_harness()
        h.get_cluster.return_value = self._make_cluster("cluster-a", "local")
        h.graph.ainvoke.return_value = {
            "cluster_id": "cluster-b",
            "answer": "conflicting result",
            "route": "remediation",
            "remediation_proposal": {"action": "restart_deployment", "namespace": "default"},
        }

        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(h.chat(self._make_request(), self._make_user(), "tok"))

        self.assertEqual(ctx.exception.status_code, 500)
        self.assertIn("mismatch", ctx.exception.detail.lower())
        h.persist_remediation_proposal.assert_not_called()
        self.assertEqual(len(h.history_records), 0)
        self.assertEqual(h.events, [])

    def test_missing_graph_cluster_id_is_normalized_downstream(self):
        h = _load_chat_route_harness()
        h.get_cluster.return_value = self._make_cluster("cluster-a", "local")
        h.graph.ainvoke.return_value = {
            "answer": "ok",
            "route": "mcp",
            "namespace": "default",
        }

        resp = asyncio.run(h.chat(self._make_request(), self._make_user(), "tok"))
        self.assertEqual(resp.response, "ok")
        self.assertEqual(resp.timeline["cluster_id"], "cluster-a")
        self.assertEqual(resp.evidence_explorer["cluster_id"], "cluster-a")
        self.assertEqual(resp.investigation_trace["cluster_id"], "cluster-a")
        self.assertEqual(len(h.history_records), 1)
        self.assertEqual(h.history_records[0].cluster_id, "cluster-a")

    def test_matching_graph_cluster_id_persists_proposal_and_history(self):
        h = _load_chat_route_harness()
        h.get_cluster.return_value = self._make_cluster("cluster-a", "local")
        h.graph.ainvoke.return_value = {
            "cluster_id": "cluster-a",
            "answer": "proposal ready",
            "route": "remediation",
            "remediation_proposal": {"action": "restart_deployment", "namespace": "prod"},
        }

        resp = asyncio.run(h.chat(self._make_request(), self._make_user(), "tok"))
        self.assertIn("Proposal persisted.", resp.response)
        h.persist_remediation_proposal.assert_called_once()
        self.assertEqual(h.persist_remediation_proposal.call_args.kwargs["cluster_id"], "cluster-a")
        self.assertEqual(len(h.history_records), 1)

    def test_invalid_graph_result_type_fails_closed(self):
        for bad_result in (None, "not-a-dict", ["list"]):
            h = _load_chat_route_harness()
            h.get_cluster.return_value = self._make_cluster("cluster-a", "local")
            h.graph.ainvoke.return_value = bad_result

            with self.assertRaises(HTTPException) as ctx:
                asyncio.run(h.chat(self._make_request(), self._make_user(), "tok"))

            self.assertEqual(ctx.exception.status_code, 500)
            self.assertIn("invalid", ctx.exception.detail.lower())
            h.persist_remediation_proposal.assert_not_called()
            self.assertEqual(len(h.history_records), 0)
            self.assertEqual(h.events, [])

    def test_remote_cluster_remediation_restriction_remains_intact(self):
        h = _load_chat_route_harness()
        h.get_cluster.return_value = self._make_cluster("cluster-remote-1", "agent")
        h.graph.ainvoke.return_value = {
            "cluster_id": "cluster-remote-1",
            "answer": "remote analysis",
            "route": "remediation",
            "remediation_proposal": {"action": "restart_deployment", "namespace": "prod"},
        }

        resp = asyncio.run(
            h.chat(
                self._make_request(cluster_id="cluster-remote-1"),
                self._make_user(),
                "tok",
            )
        )
        h.persist_remediation_proposal.assert_not_called()
        self.assertIsNone(resp.remediation_proposal)
        self.assertIn("Remote-cluster remediation is not supported yet", resp.response)
        self.assertEqual(len(h.history_records), 1)
        self.assertEqual(h.history_records[0].cluster_id, "cluster-remote-1")


if __name__ == "__main__":
    unittest.main()
