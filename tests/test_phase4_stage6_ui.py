"""Stage 6 unit tests for Phase 4 Pearl White Remediation Lifecycle UI."""

from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_JS = ROOT / "frontend" / "dashboard" / "dashboard.js"
DASHBOARD_CSS = ROOT / "frontend" / "dashboard" / "dashboard-pearl-v2.css"


class TestPhase4Stage6FrontendUI(unittest.TestCase):
    def test_dashboard_js_syntax_valid(self):
        if shutil.which("node") is None:
            self.skipTest("node CLI not available")
        ver = subprocess.run(
            ["node", "-p", "process.versions.node.split('.')[0]"],
            capture_output=True,
            text=True,
        )
        if ver.returncode == 0 and ver.stdout.strip().isdigit():
            major = int(ver.stdout.strip())
            if major < 14:
                self.skipTest(
                    f"node {major} lacks ES2020 optional chaining (?.) / nullish coalescing (??) used in dashboard.js; requires node >= 14"
                )
        res = subprocess.run(
            ["node", "--check", str(DASHBOARD_JS)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_phase4_lifecycle_ui_hooks_and_no_autonomous_claims(self):
        js = DASHBOARD_JS.read_text(encoding="utf-8")
        for token in (
            "PHASE4_REMEDIATION_ACTIONS",
            "Approve (Stage 1)",
            "Approve (Stage 2)",
            "Propose Rollback",
            "Audit History",
            "rollback-proposal",
            "/api/remediation/proposals/${proposalId}/history",
            "approval_binding_hash",
            "verification_evidence",
            "Automatic rollback is disabled.",
        ):
            self.assertIn(token, js)
        # Ensure card rendering uses textContent safely (no innerHTML in createRemediationCard)
        card_start = js.index("function createRemediationCard(")
        card_end = js.index("function createRemediationButton(")
        card_body = js[card_start:card_end]
        self.assertNotIn("innerHTML", card_body)

    def test_pearl_white_css_classes_present(self):
        css = DASHBOARD_CSS.read_text(encoding="utf-8")
        for cls in (
            ".rem-card-v2",
            ".rem-pill--verified",
            ".rem-pill--verification_failed",
            ".rem-pill--awaiting_second_approval",
            ".rem-evidence-box",
            ".rem-history-slot",
        ):
            self.assertIn(cls, css)


if __name__ == "__main__":
    unittest.main()
