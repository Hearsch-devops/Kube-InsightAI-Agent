"""Unit tests wrapping the static ADR-AUTH-03-A1 Batch 4 Kubernetes manifest validator."""

from __future__ import annotations

import unittest
from pathlib import Path

from scripts.validate_auth03_a1_batch4_manifests import validate_manifests


class TestBatch4KubernetesManifests(unittest.TestCase):
    def test_all_batch4_manifest_invariants_pass(self) -> None:
        manifests_root = Path(__file__).resolve().parent.parent / "kubernetes-manifests"
        errors = validate_manifests(manifests_root)
        self.assertEqual(errors, [], msg="\n".join(errors))


if __name__ == "__main__":
    unittest.main()
