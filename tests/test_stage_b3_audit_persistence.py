"""Static & AST contract tests for Stage B3 AuditEvent & incident_investigations persistence."""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROUTES_PATH = ROOT / "app" / "api" / "ai_evolution_routes.py"


class TestStageB3AuditPersistence(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = ROUTES_PATH.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.src, filename=str(ROUTES_PATH))

    def test_multi_agent_body_accepts_optional_incident_id(self) -> None:
        body_node = next(
            n for n in self.tree.body if isinstance(n, ast.ClassDef) and n.name == "MultiAgentInvestigationBody"
        )
        body_src = ast.get_source_segment(self.src, body_node) or ""
        self.assertIn("incident_id: str | None = Field(default=None", body_src)
        self.assertIn('extra="forbid"', body_src)

    def test_route_validates_schema_and_same_cluster_incident(self) -> None:
        fn_node = next(
            n for n in self.tree.body if isinstance(n, ast.FunctionDef) and n.name == "run_multi_agent_investigation"
        )
        fn_src = ast.get_source_segment(self.src, fn_node) or ""
        self.assertIn("if not config.multi_agent_enabled:", fn_src)
        self.assertIn("_incident_memory_schema_ready(", fn_src)
        self.assertIn("get_authorized_incident(", fn_src)
        self.assertIn("status.HTTP_404_NOT_FOUND", fn_src)
        self.assertIn("_persist_multi_agent_run(", fn_src)

    def test_helper_emits_audit_event_and_preserves_provenance(self) -> None:
        fn_node = next(
            n for n in self.tree.body if isinstance(n, ast.FunctionDef) and n.name == "_persist_multi_agent_run"
        )
        fn_src = ast.get_source_segment(self.src, fn_node) or ""
        self.assertIn("IncidentInvestigation(", fn_src)
        self.assertIn("AuditEvent(", fn_src)
        self.assertIn('"multi_agent_investigation_run"', fn_src)
        self.assertIn('"human_verification_required": True', fn_src)
        self.assertIn('"rca_provenance": "llm_classified"', fn_src)
        # Never mark AI output as operator_confirmed or auto-resolve lifecycle status
        self.assertNotIn("operator_confirmed", fn_src)
        self.assertNotIn("lifecycle_status", fn_src)


if __name__ == "__main__":
    unittest.main()
