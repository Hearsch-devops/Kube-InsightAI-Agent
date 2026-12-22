"""Regression tests for Batch 6 Phase 6E backend canonical cluster identity."""

import ast
import logging
import unittest
from pathlib import Path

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
        self.assertIn(
            "_enforce_canonical_cluster_id(",
            source,
        )
        self.assertIn("cluster_id=target_cluster.id", source)


if __name__ == "__main__":
    unittest.main()
