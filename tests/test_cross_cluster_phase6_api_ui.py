"""Phase 6 security and UI contract tests for Cross-Cluster Intelligence API and dashboard."""

from __future__ import annotations

import ast
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROUTE_FILE = ROOT / "app" / "api" / "cross_cluster_routes.py"
JS_FILE = ROOT / "frontend" / "dashboard" / "cross-cluster.js"
CSS_FILE = ROOT / "frontend" / "dashboard" / "cross-cluster.css"


class TestPhase6ApiAndUI(unittest.TestCase):
    def test_route_module_parses_flag_defaults_false_and_enforces_dual_auth(self):
        src = ROUTE_FILE.read_text(encoding="utf-8")
        ast.parse(src)
        self.assertIn('CROSS_CLUSTER_INTELLIGENCE_ENABLED", "false"', src)
        self.assertIn("HTTP_503_SERVICE_UNAVAILABLE", src)
        self.assertIn("HTTP_404_NOT_FOUND", src)
        self.assertIn("Cluster resource not found.", src)
        # Dual-cluster auth must authorize both cluster_a_id and cluster_b_id.
        self.assertIn("_authorize_cluster(db, body.cluster_a_id, current_user)", src)
        self.assertIn("_authorize_cluster(db, body.cluster_b_id, current_user)", src)
        self.assertIn('"autonomous_remediation": False', src)
        self.assertIn('"read_only": True', src)

    def test_cross_cluster_js_syntax_and_safe_dom(self):
        js = JS_FILE.read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("?.", js)
        self.assertNotIn("??", js)
        self.assertIn("SYNTHETIC TEST DATA", js)
        self.assertIn("STALE SNAPSHOT", js)
        self.assertIn("Autonomous remediation is disabled.", js)
        if shutil.which("node") is not None:
            res = subprocess.run(
                ["node", "--check", str(JS_FILE)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_pearl_white_css_tokens_present(self):
        css = CSS_FILE.read_text(encoding="utf-8")
        for cls in (
            ".cc-pill--synthetic",
            ".cc-pill--critical",
            ".cc-pill--partial",
            ".cc-pill--stale",
            ".cc-finding-row",
            ".cc-explainer-box",
        ):
            self.assertIn(cls, css)


if __name__ == "__main__":
    unittest.main()
