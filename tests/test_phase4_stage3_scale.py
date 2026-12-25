"""Stage 3 unit & negative security tests for scale_deployment."""

from __future__ import annotations

import ast
import importlib.util
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
LIFECYCLE_PATH = ROOT / "app" / "services" / "remediation_lifecycle.py"
VERIFICATION_PATH = ROOT / "app" / "executor" / "verification.py"
EXECUTOR_MAIN_PATH = ROOT / "app" / "executor" / "main.py"
REMEDIATION_ROUTES_PATH = ROOT / "app" / "api" / "remediation_routes.py"


def _load_verification():
    lc_spec = importlib.util.spec_from_file_location(
        "app.services.remediation_lifecycle", LIFECYCLE_PATH
    )
    lc_mod = importlib.util.module_from_spec(lc_spec)
    sys.modules["app.services.remediation_lifecycle"] = lc_mod
    lc_spec.loader.exec_module(lc_mod)

    v_spec = importlib.util.spec_from_file_location(
        "app.executor.verification", VERIFICATION_PATH
    )
    v_mod = importlib.util.module_from_spec(v_spec)
    sys.modules["app.executor.verification"] = v_mod
    v_spec.loader.exec_module(v_mod)
    return lc_mod, v_mod


def _load_scale_helpers():
    source = EXECUTOR_MAIN_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(EXECUTOR_MAIN_PATH))
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in ("get_scale_replica_bounds", "validate_scale_replicas")
    ]

    class _FakeHTTPException(Exception):
        def __init__(self, status_code: int, detail: str):
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail

    ns = {"os": os, "HTTPException": _FakeHTTPException}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(EXECUTOR_MAIN_PATH), "exec"), ns)
    return ns


def _fake_dep(desired=5, updated=5, available=5, ready=5, uid="uid-dep-s3", gen=8, obs_gen=8):
    return types.SimpleNamespace(
        metadata=types.SimpleNamespace(uid=uid, generation=gen, annotations={"deployment.kubernetes.io/revision": "4"}),
        spec=types.SimpleNamespace(replicas=desired, template=types.SimpleNamespace(metadata=types.SimpleNamespace(annotations={}))),
        status=types.SimpleNamespace(
            observed_generation=obs_gen,
            updated_replicas=updated,
            available_replicas=available,
            ready_replicas=ready,
            unavailable_replicas=max(0, desired - available),
            conditions=[],
        ),
    )


class _FakeAppsV1:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def read_namespaced_deployment(self, name, namespace):
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return self._responses[idx]


class _FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, secs):
        self.t += float(secs)


class TestPhase4Stage3Scale(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lc, cls.ver = _load_verification()
        cls.scale_ns = _load_scale_helpers()
        cls.proposal = types.SimpleNamespace(
            id=202,
            cluster_id="11111111-1111-1111-1111-111111111111",
            namespace="apps",
            resource_kind="Deployment",
            resource_name="checkout-api",
            target_uid="uid-dep-s3",
            action="scale_deployment",
            pre_state={"spec_summary": {"replicas": 2}},
        )

    def test_validate_scale_replicas_bounds_and_types(self):
        fn = self.scale_ns["validate_scale_replicas"]
        http_exc = self.scale_ns["HTTPException"]
        with mock.patch.dict(os.environ, {"EXECUTOR_SCALE_MIN_REPLICAS": "1", "EXECUTOR_SCALE_MAX_REPLICAS": "10"}):
            self.assertEqual(fn({"replicas": 1}), 1)
            self.assertEqual(fn({"replicas": 5}), 5)
            self.assertEqual(fn({"replicas": 10}), 10)
            for bad in (
                None,
                {},
                {"replicas": 0},
                {"replicas": 11},
                {"replicas": -1},
                {"replicas": True},
                {"replicas": 3.5},
                {"replicas": "3"},
                {"replicas": 3, "extra": "inject"},
            ):
                with self.assertRaises(http_exc) as ctx:
                    fn(bad)
                self.assertEqual(ctx.exception.status_code, 400)

    def test_scale_verification_converges_only_when_desired_and_available_match(self):
        apps = _FakeAppsV1(
            [
                _fake_dep(desired=2, updated=2, available=2, ready=2, obs_gen=7),
                _fake_dep(desired=5, updated=3, available=3, ready=3, obs_gen=8),
                _fake_dep(desired=5, updated=5, available=5, ready=5, obs_gen=8),
            ]
        )
        clock = _FakeClock()
        ev = self.ver.verify_deployment_rollout(
            apps,
            self.proposal,
            expected_uid="uid-dep-s3",
            min_generation=8,
            expected_replicas=5,
            policy=self.lc.VerificationPolicy(timeout_seconds=30, poll_interval_seconds=5, max_attempts=6),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.now,
        )
        self.assertEqual(ev.outcome, "verified")
        self.assertEqual(ev.attempts, 3)

    def test_scale_verification_fails_on_timeout_when_replicas_short(self):
        apps = _FakeAppsV1([_fake_dep(desired=5, updated=5, available=3, ready=3, obs_gen=8)])
        clock = _FakeClock()
        ev = self.ver.verify_deployment_rollout(
            apps,
            self.proposal,
            expected_uid="uid-dep-s3",
            min_generation=8,
            expected_replicas=5,
            policy=self.lc.VerificationPolicy(timeout_seconds=10, poll_interval_seconds=5, max_attempts=3),
            sleep_fn=clock.sleep,
            monotonic_fn=clock.now,
        )
        self.assertEqual(ev.outcome, "verification_failed")

    def test_executor_and_routes_enforce_stage3_controls(self):
        main_src = EXECUTOR_MAIN_PATH.read_text(encoding="utf-8")
        ast.parse(main_src, filename=str(EXECUTOR_MAIN_PATH))
        self.assertIn('@app.post("/execute/deployment-scale")', main_src)
        self.assertIn('expected_action="scale_deployment"', main_src)
        self.assertIn("validate_scale_replicas(", main_src)
        self.assertIn("expected_replicas=target_replicas", main_src)

        rr_src = REMEDIATION_ROUTES_PATH.read_text(encoding="utf-8")
        ast.parse(rr_src, filename=str(REMEDIATION_ROUTES_PATH))
        self.assertIn('"/execute/deployment-scale"', rr_src)
        self.assertIn("is_phase4_exec = is_phase4_action(proposal.action)", rr_src)


if __name__ == "__main__":
    unittest.main()
