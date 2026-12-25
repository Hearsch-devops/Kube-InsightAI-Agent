"""Stage 4 unit & negative security tests for rollback_deployment."""

from __future__ import annotations

import ast
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXECUTOR_MAIN_PATH = ROOT / "app" / "executor" / "main.py"
REMEDIATION_ROUTES_PATH = ROOT / "app" / "api" / "remediation_routes.py"
RBAC_PATH = ROOT / "kubernetes-manifests" / "execution-rbac.yaml"


def _load_rollback_helpers():
    source = EXECUTOR_MAIN_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(EXECUTOR_MAIN_PATH))
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name
        in (
            "validate_rollback_params",
            "find_owned_replicaset_for_revision",
            "_template_spec_to_patch_dict",
        )
    ]

    class _FakeHTTPException(Exception):
        def __init__(self, status_code: int, detail: str):
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail

    ns = {"HTTPException": _FakeHTTPException, "client": types.SimpleNamespace(AppsV1Api=object)}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(EXECUTOR_MAIN_PATH), "exec"), ns)
    return ns


def _make_rs(name, owner_name, owner_uid, revision, template_labels=None):
    return types.SimpleNamespace(
        metadata=types.SimpleNamespace(
            name=name,
            owner_references=[
                types.SimpleNamespace(
                    kind="Deployment",
                    name=owner_name,
                    uid=owner_uid,
                )
            ],
            annotations={"deployment.kubernetes.io/revision": str(revision)},
        ),
        spec=types.SimpleNamespace(
            template=types.SimpleNamespace(
                to_dict=lambda: {
                    "metadata": {"labels": dict(template_labels or {"app": "web", "pod-template-hash": "abc123"})},
                    "spec": {"containers": [{"name": "web", "image": "web:v1"}]},
                }
            )
        ),
    )


class TestPhase4Stage4Rollback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ns = _load_rollback_helpers()

    def test_validate_rollback_params_accepts_positive_revision_and_rejects_bad_input(self):
        fn = self.ns["validate_rollback_params"]
        http_exc = self.ns["HTTPException"]
        self.assertEqual(fn({"target_revision": "3"}), "3")
        self.assertEqual(fn({"target_revision": 2, "parent_proposal_id": 10, "parent_action": "scale_deployment"}), "2")

        for bad in (
            None,
            {},
            {"target_revision": None},
            {"target_revision": True},
            {"target_revision": "0"},
            {"target_revision": "-2"},
            {"target_revision": "latest"},
            {"target_revision": "2", "patch": {"arbitrary": True}},
        ):
            with self.assertRaises(http_exc) as ctx:
                fn(bad)
            self.assertEqual(ctx.exception.status_code, 400)

    def test_find_owned_replicaset_enforces_exact_deployment_uid(self):
        fn = self.ns["find_owned_replicaset_for_revision"]
        fake_apps = types.SimpleNamespace(
            list_namespaced_replica_set=lambda namespace: types.SimpleNamespace(
                items=[
                    _make_rs("web-other", "web", "uid-OTHER-DEP", "2"),
                    _make_rs("web-rev2", "web", "uid-TRUE-DEP", "2"),
                    _make_rs("web-rev3", "web", "uid-TRUE-DEP", "3"),
                ]
            )
        )
        matched = fn(
            fake_apps,
            namespace="apps",
            deployment_name="web",
            deployment_uid="uid-TRUE-DEP",
            target_revision="2",
        )
        self.assertIsNotNone(matched)
        self.assertEqual(matched.metadata.name, "web-rev2")

        missing = fn(
            fake_apps,
            namespace="apps",
            deployment_name="web",
            deployment_uid="uid-TRUE-DEP",
            target_revision="99",
        )
        self.assertIsNone(missing)

    def test_template_patch_strips_pod_template_hash(self):
        fn = self.ns["_template_spec_to_patch_dict"]
        rs = _make_rs("web-rev2", "web", "uid-1", "2")
        patch = fn(rs.spec.template)
        self.assertNotIn("pod-template-hash", patch["metadata"]["labels"])
        self.assertEqual(patch["metadata"]["labels"]["app"], "web")

    def test_executor_routes_and_rbac_stage4_contracts(self):
        main_src = EXECUTOR_MAIN_PATH.read_text(encoding="utf-8")
        ast.parse(main_src, filename=str(EXECUTOR_MAIN_PATH))
        self.assertIn('@app.post("/execute/deployment-rollback")', main_src)
        self.assertIn('expected_action="rollback_deployment"', main_src)
        self.assertIn("previous_revision", main_src)
        self.assertIn("resulting_revision", main_src)

        rr_src = REMEDIATION_ROUTES_PATH.read_text(encoding="utf-8")
        ast.parse(rr_src, filename=str(REMEDIATION_ROUTES_PATH))
        self.assertIn('"/execute/deployment-rollback"', rr_src)

        rbac = RBAC_PATH.read_text(encoding="utf-8")
        self.assertIn("- replicasets", rbac)
        self.assertIn("- list", rbac)
        self.assertNotIn("- update", rbac)


if __name__ == "__main__":
    unittest.main()
