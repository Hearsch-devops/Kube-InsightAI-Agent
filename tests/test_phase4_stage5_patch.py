"""Stage 5 unit & negative security-injection tests for controlled patch_deployment."""

from __future__ import annotations

import ast
import re
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXECUTOR_MAIN_PATH = ROOT / "app" / "executor" / "main.py"
REMEDIATION_ROUTES_PATH = ROOT / "app" / "api" / "remediation_routes.py"


def _load_patch_helpers():
    source = EXECUTOR_MAIN_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(EXECUTOR_MAIN_PATH))
    assign_names = {
        "_K8S_CONTAINER_NAME_RE",
        "_K8S_QUANTITY_RE",
        "_ENV_KEY_RE",
        "_FORBIDDEN_ENV_SUBSTRINGS",
    }
    fn_names = {
        "validate_controlled_patch_params",
        "_build_container_patch_body",
        "_verify_container_spec_applied",
    }
    nodes = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in assign_names:
                    nodes.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in fn_names:
            nodes.append(node)

    class _FakeHTTPException(Exception):
        def __init__(self, status_code: int, detail: str):
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail

    ns = {"_re": re, "HTTPException": _FakeHTTPException}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(EXECUTOR_MAIN_PATH), "exec"), ns)
    return ns


class TestPhase4Stage5ControlledPatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ns = _load_patch_helpers()

    def test_valid_resources_and_env_patch_accepted(self):
        fn = self.ns["validate_controlled_patch_params"]
        build = self.ns["_build_container_patch_body"]
        validated = fn(
            {
                "container_name": "app",
                "resources": {
                    "requests": {"cpu": "200m", "memory": "256Mi"},
                    "limits": {"cpu": "500m", "memory": "512Mi"},
                },
                "env": {"LOG_LEVEL": "info", "MAX_WORKERS": "4"},
            }
        )
        body = build(validated)
        c = body["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(c["name"], "app")
        self.assertEqual(c["resources"]["limits"]["memory"], "512Mi")
        self.assertEqual(c["env"], [{"name": "LOG_LEVEL", "value": "info"}, {"name": "MAX_WORKERS", "value": "4"}])

    def test_arbitrary_and_security_sensitive_patches_rejected(self):
        fn = self.ns["validate_controlled_patch_params"]
        http_exc = self.ns["HTTPException"]
        for bad in (
            None,
            {},
            {"container_name": "app"},  # empty patch
            {"container_name": "app", "image": "evil:latest"},
            {"container_name": "app", "securityContext": {"privileged": True}},
            {"container_name": "app", "command": ["/bin/sh"]},
            {"container_name": "app", "patch": [{"op": "replace"}]},
            {"container_name": "app", "resources": {"claims": []}},
            {"container_name": "app", "resources": {"limits": {"nvidia.com/gpu": "1"}}},
            {"container_name": "app", "resources": {"limits": {"memory": "not-a-qty"}}},
            {"container_name": "app", "env": {"DB_PASSWORD": "leaked"}},
            {"container_name": "app", "env": {"API_KEY": "abc"}},
            {"container_name": "app", "env": {"LD_PRELOAD": "/tmp/x.so"}},
            {"container_name": "app", "env": {"BAD_OBJ": {"secretKeyRef": "x"}}},
            {"container_name": "INVALID_NAME", "env": {"LOG_LEVEL": "debug"}},
        ):
            with self.assertRaises(http_exc) as ctx:
                fn(bad)
            self.assertEqual(ctx.exception.status_code, 400)

    def test_verify_container_spec_applied(self):
        verify = self.ns["_verify_container_spec_applied"]
        validated = {
            "container_name": "app",
            "resources": {"limits": {"memory": "512Mi"}},
            "env": {"LOG_LEVEL": "info"},
        }
        dep_ok = types.SimpleNamespace(
            spec=types.SimpleNamespace(
                template=types.SimpleNamespace(
                    spec=types.SimpleNamespace(
                        containers=[
                            types.SimpleNamespace(
                                name="app",
                                resources=types.SimpleNamespace(limits={"memory": "512Mi"}, requests={}),
                                env=[types.SimpleNamespace(name="LOG_LEVEL", value="info")],
                            )
                        ]
                    )
                )
            )
        )
        ok, mismatches = verify(dep_ok, validated)
        self.assertTrue(ok)
        self.assertEqual(mismatches, [])

        dep_bad = types.SimpleNamespace(
            spec=types.SimpleNamespace(
                template=types.SimpleNamespace(
                    spec=types.SimpleNamespace(
                        containers=[
                            types.SimpleNamespace(
                                name="app",
                                resources=types.SimpleNamespace(limits={"memory": "256Mi"}, requests={}),
                                env=[types.SimpleNamespace(name="LOG_LEVEL", value="warn")],
                            )
                        ]
                    )
                )
            )
        )
        ok2, mismatches2 = verify(dep_bad, validated)
        self.assertFalse(ok2)
        self.assertEqual(len(mismatches2), 2)

    def test_executor_and_routes_wire_patch_deployment(self):
        main_src = EXECUTOR_MAIN_PATH.read_text(encoding="utf-8")
        ast.parse(main_src, filename=str(EXECUTOR_MAIN_PATH))
        self.assertIn('@app.post("/execute/deployment-patch")', main_src)
        self.assertIn('expected_action="patch_deployment"', main_src)
        self.assertIn("_verify_container_spec_applied(", main_src)

        rr_src = REMEDIATION_ROUTES_PATH.read_text(encoding="utf-8")
        ast.parse(rr_src, filename=str(REMEDIATION_ROUTES_PATH))
        self.assertIn('"/execute/deployment-patch"', rr_src)


if __name__ == "__main__":
    unittest.main()
