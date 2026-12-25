"""Static contract tests for Stage B4 Specialist Intelligence UI (stdlib unittest)."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PANEL_JS = ROOT / "frontend" / "dashboard" / "incidents-panel.js"
PANEL_CSS = ROOT / "frontend" / "dashboard" / "incidents-panel.css"


class TestStageB4SpecialistUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.js = PANEL_JS.read_text(encoding="utf-8")
        cls.css = PANEL_CSS.read_text(encoding="utf-8")

    def test_exact_ai_evolution_endpoints(self) -> None:
        self.assertIn('"/api/v1/ai-evolution/status"', self.js)
        self.assertIn('"/api/v1/ai-evolution/investigations/multi-agent"', self.js)

    def test_feature_flag_fails_closed(self) -> None:
        self.assertIn("multiAgentEnabled: false", self.js)
        self.assertIn("Disabled (AI_EVOLUTION_MULTI_AGENT_ENABLED=false)", self.js)
        self.assertIn("Human verification required", self.js)

    def test_all_six_specialist_statuses_styled(self) -> None:
        for st in ("succeeded", "partial", "failed", "timed_out", "cancelled", "skipped"):
            self.assertIn(f".st-{st}", self.css)

    def test_renders_status_conflicts_and_evidence_refs(self) -> None:
        for marker in (
            "specialist_executions",
            "probable_root_cause",
            "confidence_justification",
            "incomplete_evidence",
            "kvi-spec-conflict",
            "resource_uid",
            "mcp_operation",
            "supporting_evidence_refs",
            "persisted_investigation_id",
        ):
            self.assertIn(marker, self.js)

    def test_severity_remains_deferred_on_incident_filters(self) -> None:
        self.assertNotIn('params.set("severity"', self.js)
        self.assertNotIn("inc.severity", self.js)


if __name__ == "__main__":
    unittest.main()
