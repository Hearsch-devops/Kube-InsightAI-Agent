"""Unit tests for executor hardening: PROTECTED_NAMESPACES and direct user_cluster_bindings check."""

import ast
import os
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

EXECUTOR_PATH = Path(__file__).resolve().parent.parent / "app" / "executor" / "main.py"


class _FakeHTTPException(Exception):
    def __init__(self, status_code: int, detail: str = ""):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class _FakeColumn:
    def __eq__(self, other):
        return ("eq", other)


class _FakeBindingModel:
    user_id = _FakeColumn()
    cluster_id = _FakeColumn()


class _FakeSelect:
    def where(self, *args):
        return self


def _load_executor_helpers():
    source = EXECUTOR_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(EXECUTOR_PATH))
    target_nodes = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "DEFAULT_PROTECTED_NAMESPACES":
                    target_nodes.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in (
            "get_protected_namespaces",
            "enforce_unprotected_namespace",
            "enforce_executor_cluster_binding",
        ):
            target_nodes.append(node)

    ns = {
        "os": os,
        "uuid": uuid,
        "HTTPException": _FakeHTTPException,
        "Session": object,
        "User": object,
        "RemediationProposal": object,
        "UserClusterBinding": _FakeBindingModel,
        "select": lambda model: _FakeSelect(),
    }
    exec(compile(ast.Module(body=target_nodes, type_ignores=[]), str(EXECUTOR_PATH), "exec"), ns)
    return ns


class _FakeDB:
    def __init__(self, binding):
        self._binding = binding
        self.scalar_calls = 0

    def scalar(self, stmt):
        self.scalar_calls += 1
        return self._binding


class TestExecutorHardening(unittest.TestCase):
    def setUp(self):
        self.ns = _load_executor_helpers()

    def test_default_protected_namespaces_blocked(self):
        enforce = self.ns["enforce_unprotected_namespace"]
        for ns_name in (
            "kube-system",
            "KUBE-SYSTEM",
            "kube-public",
            "kube-node-lease",
            "kube-insightaiv2",
            "kube-insightai-ca-signer",
        ):
            with self.assertRaises(_FakeHTTPException) as ctx:
                enforce(ns_name)
            self.assertEqual(ctx.exception.status_code, 403)
            self.assertIn("protected namespace", ctx.exception.detail.lower())

    def test_blank_namespace_returns_400(self):
        enforce = self.ns["enforce_unprotected_namespace"]
        for bad in (None, "", "   "):
            with self.assertRaises(_FakeHTTPException) as ctx:
                enforce(bad)
            self.assertEqual(ctx.exception.status_code, 400)

    def test_extra_protected_namespaces_are_additive(self):
        get_ns = self.ns["get_protected_namespaces"]
        enforce = self.ns["enforce_unprotected_namespace"]
        with patch.dict(os.environ, {"EXECUTOR_EXTRA_PROTECTED_NAMESPACES": "prod-core, ingress-nginx"}):
            protected = get_ns()
            self.assertIn("kube-system", protected)
            self.assertIn("prod-core", protected)
            self.assertIn("ingress-nginx", protected)
            with self.assertRaises(_FakeHTTPException) as ctx:
                enforce("prod-core")
            self.assertEqual(ctx.exception.status_code, 403)

    def test_regular_namespace_allowed(self):
        self.ns["enforce_unprotected_namespace"]("sandbox-test")

    def test_cluster_binding_missing_or_invalid_cluster_id_fails_closed(self):
        enforce = self.ns["enforce_executor_cluster_binding"]
        user = types.SimpleNamespace(id=7, role="admin")
        for bad_cluster_id in (None, "", "not-a-uuid"):
            proposal = types.SimpleNamespace(cluster_id=bad_cluster_id)
            with self.assertRaises(_FakeHTTPException) as ctx:
                enforce(_FakeDB(None), user, proposal)
            self.assertEqual(ctx.exception.status_code, 403)

    def test_cluster_binding_rejects_absent_or_user_role(self):
        enforce = self.ns["enforce_executor_cluster_binding"]
        user = types.SimpleNamespace(id=7, role="admin")
        cid = uuid.uuid4()
        proposal = types.SimpleNamespace(cluster_id=cid)

        for binding in (None, types.SimpleNamespace(role="user")):
            db = _FakeDB(binding)
            with self.assertRaises(_FakeHTTPException) as ctx:
                enforce(db, user, proposal)
            self.assertEqual(ctx.exception.status_code, 403)
            self.assertEqual(db.scalar_calls, 1)

    def test_cluster_binding_allows_approver_and_admin(self):
        enforce = self.ns["enforce_executor_cluster_binding"]
        user = types.SimpleNamespace(id=7, role="admin")
        cid = str(uuid.uuid4())
        proposal = types.SimpleNamespace(cluster_id=cid)

        for role in ("approver", "admin"):
            db = _FakeDB(types.SimpleNamespace(role=role))
            enforce(db, user, proposal)
            self.assertEqual(db.scalar_calls, 1)

    def test_both_endpoints_enforce_guards_before_claim(self):
        source = EXECUTOR_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(EXECUTOR_PATH))
        for fn_name in ("execute_pod_deletion", "execute_deployment_deletion"):
            fn = next(
                n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn_name
            )
            calls = [
                n.func.id
                for n in ast.walk(fn)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            ]
            # Order check using source lines
            fn_src = ast.get_source_segment(source, fn)
            ns_pos = fn_src.index("enforce_unprotected_namespace(")
            bind_pos = fn_src.index("enforce_executor_cluster_binding(")
            claim_pos = fn_src.index("claim_proposal_for_execution(")
            self.assertLess(ns_pos, claim_pos, f"{fn_name} must check namespace before claim")
            self.assertLess(bind_pos, claim_pos, f"{fn_name} must check cluster binding before claim")
            self.assertIn("enforce_unprotected_namespace", calls)
            self.assertIn("enforce_executor_cluster_binding", calls)


if __name__ == "__main__":
    unittest.main()
