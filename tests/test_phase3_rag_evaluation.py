"""Unit tests for Phase 3 RAG evaluation upgrades: probe fallback, isolation, and persistence."""

import ast
import types
import unittest
from pathlib import Path

RAG_ROUTES_PATH = Path(__file__).resolve().parent.parent / "app" / "api" / "rag_routes.py"
MIGRATION_PATH = (
    Path(__file__).resolve().parent.parent
    / "alembic"
    / "versions"
    / "20261225_0008_rag_evaluation_runs.py"
)
GRANTS_PATH = (
    Path(__file__).resolve().parent.parent
    / "database"
    / "security"
    / "10_rag_evaluation_grants_REVIEW_ONLY.sql"
)


def _load_probe_helpers():
    source = RAG_ROUTES_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(RAG_ROUTES_PATH))
    nodes = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "_GENERIC_DOC_TITLES":
                    nodes.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in (
            "_humanize_source_stem",
            "_build_eval_probe_query",
        ):
            nodes.append(node)
    ns = {"Any": object}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(RAG_ROUTES_PATH), "exec"), ns)
    return ns


class TestPhase3RagEvaluation(unittest.TestCase):
    def setUp(self):
        self.ns = _load_probe_helpers()

    def test_humanize_source_stem(self):
        fn = self.ns["_humanize_source_stem"]
        self.assertEqual(fn("docs/oom_killed-runbook.md"), "oom killed runbook")
        self.assertEqual(fn("C:\\runbooks\\crash_loop.md"), "crash loop")
        self.assertEqual(fn("bare_filename"), "bare filename")

    def test_generic_or_blank_title_falls_back_to_filename_stem(self):
        fn = self.ns["_build_eval_probe_query"]
        for generic in ("", "   ", "README", "Runbook", "Troubleshooting:", "Untitled"):
            doc = types.SimpleNamespace(
                title=generic,
                source_identifier="runbooks/ingress_502-debug.md",
            )
            self.assertEqual(fn(doc, {}), "ingress 502 debug")

    def test_duplicate_titles_are_disambiguated_with_stem(self):
        fn = self.ns["_build_eval_probe_query"]
        doc = types.SimpleNamespace(
            title="Pod CrashLoopBackOff",
            source_identifier="runbooks/payments_api_oom.md",
        )
        self.assertEqual(
            fn(doc, {"pod crashloopbackoff": 2}),
            "Pod CrashLoopBackOff payments api oom",
        )

    def test_unique_descriptive_title_is_preserved(self):
        fn = self.ns["_build_eval_probe_query"]
        doc = types.SimpleNamespace(
            title="Redis Eviction Policy Guide",
            source_identifier="runbooks/redis.md",
        )
        self.assertEqual(fn(doc, {"redis eviction policy guide": 1}), "Redis Eviction Policy Guide")

    def test_per_query_isolation_uses_query_leaks_not_cumulative(self):
        src = RAG_ROUTES_PATH.read_text(encoding="utf-8")
        self.assertIn("query_leaks = 0", src)
        self.assertIn('"isolation": "Pass" if query_leaks == 0 else "Leak detected"', src)
        self.assertIn('@router.get("/evaluation/history")', src)

    def test_migration_0008_and_least_privilege_sql(self):
        mig = MIGRATION_PATH.read_text(encoding="utf-8")
        self.assertIn('revision: str = "20261225_0008"', mig)
        self.assertIn('down_revision: str | None = "20261224_0007"', mig)
        self.assertIn('"rag_evaluation_runs"', mig)
        self.assertIn("def downgrade()", mig)

        sql = GRANTS_PATH.read_text(encoding="utf-8")
        self.assertIn("GRANT SELECT, INSERT ON TABLE public.rag_evaluation_runs TO kube_insightai_app;", sql)
        # Ensure no UPDATE/DELETE granted to app role
        grant_lines = [ln for ln in sql.splitlines() if ln.strip().upper().startswith("GRANT ")]
        self.assertTrue(grant_lines)
        for ln in grant_lines:
            self.assertNotIn("UPDATE", ln.upper())
            self.assertNotIn("DELETE", ln.upper())


def _load_missing_table_helper():
    source = RAG_ROUTES_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(RAG_ROUTES_PATH))
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_is_missing_table_error"
    ]

    class _FakeProgrammingError(Exception):
        def __init__(self, msg="", orig=None):
            super().__init__(msg)
            self.orig = orig

    class _FakeOperationalError(Exception):
        def __init__(self, msg="", orig=None):
            super().__init__(msg)
            self.orig = orig

    ns = {
        "ProgrammingError": _FakeProgrammingError,
        "OperationalError": _FakeOperationalError,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(RAG_ROUTES_PATH), "exec"), ns)
    return ns


class TestRagRoutesHardening(unittest.TestCase):
    def test_no_broad_except_exception_in_rag_routes(self):
        src = RAG_ROUTES_PATH.read_text(encoding="utf-8")
        self.assertNotIn("except Exception", src)

    def test_run_rag_evaluation_scopes_query_to_allowed_set(self):
        src = RAG_ROUTES_PATH.read_text(encoding="utf-8")
        self.assertIn("allowed_uuids", src)
        self.assertIn("RagDocument.cluster_id.in_(allowed_uuids)", src)
        self.assertIn(".where(scope_filter)", src)

    def test_is_missing_table_error_classification(self):
        ns = _load_missing_table_helper()
        fn = ns["_is_missing_table_error"]
        ProgErr = ns["ProgrammingError"]
        OperErr = ns["OperationalError"]

        class UndefinedTable(Exception):
            sqlstate = "42P01"

        class InsufficientPrivilege(Exception):
            sqlstate = "42501"

        self.assertTrue(fn(ProgErr("err", orig=UndefinedTable("relation does not exist"))))
        self.assertTrue(fn(OperErr("no such table: rag_evaluation_runs")))
        self.assertTrue(fn(ProgErr('relation "public.rag_evaluation_runs" does not exist')))
        self.assertFalse(fn(ProgErr("permission denied", orig=InsufficientPrivilege("permission denied"))))
        self.assertFalse(fn(OperErr("connection reset by peer")))
        self.assertFalse(fn(RuntimeError("no such table: fake")))


if __name__ == "__main__":
    unittest.main()
