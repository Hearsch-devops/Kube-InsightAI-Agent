"""Static contract tests for Phase A Incident Intelligence UI integration."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML_PATH = ROOT / "frontend" / "dashboard" / "dashboard.html"
DASHBOARD_JS_PATH = ROOT / "frontend" / "dashboard" / "dashboard.js"
PANEL_JS_PATH = ROOT / "frontend" / "dashboard" / "incidents-panel.js"
PANEL_CSS_PATH = ROOT / "frontend" / "dashboard" / "incidents-panel.css"


class TestPhaseAIncidentUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = HTML_PATH.read_text(encoding="utf-8")
        cls.dashboard_js = DASHBOARD_JS_PATH.read_text(encoding="utf-8")
        cls.panel_js = PANEL_JS_PATH.read_text(encoding="utf-8")
        cls.panel_css = PANEL_CSS_PATH.read_text(encoding="utf-8")

    def test_ai_intelligence_tab_order(self) -> None:
        marker = '<p class="nav-label">AI INTELLIGENCE</p>'
        start = self.html.index(marker)
        block = self.html[start : start + 1400]
        pages = re.findall(r'data-page="([^"]+)"', block)
        self.assertEqual(
            pages[:4],
            ["ai-assistant", "incidents", "llm-config", "rag-config"],
        )

    def test_preserved_ids_and_new_section(self) -> None:
        for required_id in [
            'id="ragConfigNavBtn"',
            'id="incidentsNavBtn"',
            'id="incidentsPage"',
            'id="incidentsContainer"',
            'id="ragConfigPage"',
            'id="llmConfigPage"',
            'id="assistantPanel"',
        ]:
            self.assertIn(required_id, self.html)

    def test_assets_loaded(self) -> None:
        self.assertIn("incidents-panel.css", self.html)
        self.assertIn("incidents-panel.js", self.html)

    def test_all_six_lifecycle_states_exposed(self) -> None:
        for state in [
            "open",
            "investigating",
            "mitigating",
            "resolved",
            "closed",
            "reopened",
        ]:
            self.assertIn(f'"{state}"', self.panel_js)
            self.assertIn(f".status-{state}", self.panel_css)

    def test_severity_deferred(self) -> None:
        # Ensure severity is not used as a query param, filter, or table badge
        self.assertNotIn('params.set("severity"', self.panel_js)
        self.assertNotIn("inc.severity", self.panel_js)

    def test_phase_a_endpoints_only(self) -> None:
        self.assertIn("/api/incidents?", self.panel_js)
        self.assertIn('apiFetch("/api/incidents", {', self.panel_js)
        self.assertIn("/verify`", self.panel_js)
        # Phase B/C endpoints must NOT be called yet
        self.assertNotIn("/confirm", self.panel_js)
        self.assertNotIn("/retract", self.panel_js)
        self.assertNotIn("/lifecycle", self.panel_js)
        self.assertNotIn("/knowledge/promote", self.panel_js)

    def test_dashboard_js_wiring(self) -> None:
        self.assertIn('page === "incidents"', self.dashboard_js)
        self.assertIn("function showIncidents()", self.dashboard_js)
        self.assertIn("window.KubeIncidentsPanel.loadIncidentsPage", self.dashboard_js)
        self.assertGreaterEqual(
            self.dashboard_js.count('incidentsPage?.classList.add("hidden");'),
            10,
        )


if __name__ == "__main__":
    unittest.main()
