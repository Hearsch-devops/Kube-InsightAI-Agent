"""Static & AST contract tests for Phase C Incident summary & related endpoints."""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROUTES_PATH = ROOT / "app" / "api" / "incident_routes.py"
PANEL_JS_PATH = ROOT / "frontend" / "dashboard" / "incidents-panel.js"


class TestPhaseCIncidentSummaryRelated(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.routes = ROUTES_PATH.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.routes, filename=str(ROUTES_PATH))
        cls.panel_js = PANEL_JS_PATH.read_text(encoding="utf-8")

    def test_summary_route_registered_before_dynamic_incident_id(self) -> None:
        summary_pos = self.routes.index('@router.get("/incidents/summary")')
        detail_pos = self.routes.index('@router.get("/incidents/{incident_id}")')
        self.assertLess(summary_pos, detail_pos)

    def test_summary_endpoint_security_guards(self) -> None:
        fn_node = next(
            n
            for n in self.tree.body
            if isinstance(n, ast.AsyncFunctionDef) and n.name == "api_incident_summary"
        )
        src = ast.get_source_segment(self.routes, fn_node) or ""
        self.assertIn("_require_schema(db)", src)
        self.assertIn("_require_cluster(db, cluster_id, current_user)", src)
        self.assertIn("Incident.cluster_id == cluster.id", src)
        self.assertIn("by_lifecycle_status", src)

    def test_related_endpoint_security_guards(self) -> None:
        fn_node = next(
            n
            for n in self.tree.body
            if isinstance(n, ast.AsyncFunctionDef) and n.name == "api_related_incidents"
        )
        src = ast.get_source_segment(self.routes, fn_node) or ""
        self.assertIn("_require_schema(db)", src)
        self.assertIn("_require_cluster(db, cluster_id, current_user)", src)
        self.assertIn("get_authorized_incident(", src)
        self.assertIn("retrieve_related_incidents(", src)
        self.assertIn("status_code=404", src)

    def test_panel_js_wires_summary_and_related(self) -> None:
        self.assertIn("/api/incidents/summary?", self.panel_js)
        self.assertIn("/related?", self.panel_js)
        self.assertIn("fetchSummary", self.panel_js)
        self.assertIn("fetchRelated", self.panel_js)
        self.assertIn("by_lifecycle_status", self.panel_js)

    def test_severity_still_deferred(self) -> None:
        self.assertNotIn('params.set("severity"', self.panel_js)
        self.assertNotIn("inc.severity", self.panel_js)


if __name__ == "__main__":
    unittest.main()
