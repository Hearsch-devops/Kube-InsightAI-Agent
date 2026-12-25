"""Static & AST contract tests for Phase B Incident Lifecycle & Governance."""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROUTES_PATH = ROOT / "app" / "api" / "incident_routes.py"
PANEL_JS_PATH = ROOT / "frontend" / "dashboard" / "incidents-panel.js"


class TestPhaseBIncidentLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.routes = ROUTES_PATH.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.routes, filename=str(ROUTES_PATH))
        cls.panel_js = PANEL_JS_PATH.read_text(encoding="utf-8")

    def test_lifecycle_endpoint_present_and_typed(self) -> None:
        self.assertIn("class LifecycleTransitionRequest", self.routes)
        self.assertIn('@router.post("/incidents/{incident_id}/lifecycle")', self.routes)
        self.assertIn("update_incident_lifecycle(", self.routes)
        # Ensure schema, cluster, and same-cluster incident guards are invoked
        fn_node = next(
            n
            for n in self.tree.body
            if isinstance(n, ast.AsyncFunctionDef) and n.name == "api_update_incident_lifecycle"
        )
        src = ast.get_source_segment(self.routes, fn_node) or ""
        self.assertIn("_require_schema(db)", src)
        self.assertIn("_require_cluster(db, payload.cluster_id, current_user)", src)
        self.assertIn("get_authorized_incident(", src)
        self.assertIn("status_code=403", src)
        self.assertIn("status_code=404", src)
        self.assertIn("status_code=409", src)

    def test_panel_js_phase_b_controls(self) -> None:
        for snippet in [
            "ALLOWED_LIFECYCLE_TRANSITIONS",
            "/lifecycle",
            "/confirm",
            "/retract",
            "/knowledge/eligibility",
            "/knowledge/promote",
            "/api/incident-knowledge/",
            "/stale",
            "/supersede",
        ]:
            self.assertIn(snippet, self.panel_js)

    def test_direct_resolved_excluded_from_lifecycle_dropdown(self) -> None:
        # In the JS transition map, mitigating must not transition directly to resolved.
        self.assertIn('mitigating: ["investigating", "open", "closed"]', self.panel_js)

    def test_severity_remains_deferred(self) -> None:
        self.assertNotIn('params.set("severity"', self.panel_js)
        self.assertNotIn("inc.severity", self.panel_js)


if __name__ == "__main__":
    unittest.main()
