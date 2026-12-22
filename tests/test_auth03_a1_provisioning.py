"""Offline tests for AUTH-03-A1 CA signer provisioning, custody, and bootstrap invariants.

Uses only Python stdlib (plus openssl CLI for bootstrap script tests).
Never contacts Kubernetes, PostgreSQL, or Jenkins.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestAuth03A1ProvisioningContracts(unittest.TestCase):
    def test_signer_main_entrypoint_exists_and_fails_closed(self) -> None:
        signer_main = REPO_ROOT / "app" / "signer" / "main.py"
        self.assertTrue(signer_main.is_file(), "app/signer/main.py is missing")
        src = signer_main.read_text(encoding="utf-8")
        self.assertIn("SIGNER_CLIENT_CA_CERT_PATH", src)
        self.assertIn("SIGNER_ALLOWED_CALLER_CNS", src)
        self.assertIn("CASignerService.from_env()", src)
        self.assertIn("create_signer_app(", src)

    def test_jenkinsfile_never_puts_ca_key_in_app_namespace(self) -> None:
        jf = (REPO_ROOT / "Jenkinsfile").read_text(encoding="utf-8")
        self.assertNotIn("kube-insightai-agent-ca \\\n", jf)
        for m in re.finditer(
            r"kubectl create secret generic\s+(\S+).*?-n\s+(\S+)(.*?)\|\s*kubectl apply",
            jf,
            re.S,
        ):
            sec, ns, body = m.group(1), m.group(2), m.group(3)
            if ns == "kube-insightaiv2":
                self.assertNotIn("ca.key", body, f"{ns}/{sec} must not contain ca.key")
                self.assertNotIn("AGENT_CA_KEY", body, f"{ns}/{sec} must not use AGENT_CA_KEY")

    def test_jenkinsfile_provisions_all_required_secrets_with_hygiene(self) -> None:
        jf = (REPO_ROOT / "Jenkinsfile").read_text(encoding="utf-8")
        expected = [
            ("kube-insightai-ca-private-key", "kube-insightai-ca-signer"),
            ("kube-insightai-signer-server-tls", "kube-insightai-ca-signer"),
            ("kube-insightai-signer-db-credentials", "kube-insightai-ca-signer"),
            ("kube-insightai-signer-client-tls", "kube-insightaiv2"),
            ("kube-insightai-executor-db-credentials", "kube-insightaiv2"),
        ]
        for secret_name, namespace in expected:
            self.assertRegex(
                jf,
                rf"kubectl create secret generic\s+{re.escape(secret_name)}\s+\\\s*\n\s*-n\s+{re.escape(namespace)}\b",
                msg=f"Missing Jenkinsfile provisioning for {namespace}/{secret_name}",
            )
        self.assertIn("kubernetes-manifests/ca-signer/deployment.yaml", jf)
        self.assertIn("kubectl rollout status deployment/kube-insightai-ca-signer", jf)

    def test_signer_sql_least_privilege_attributes(self) -> None:
        sql = (REPO_ROOT / "database" / "security" / "05_provision_svc_ca_signer.sql").read_text(
            encoding="utf-8"
        )
        for attr in (
            "LOGIN",
            "NOINHERIT",
            "NOSUPERUSER",
            "NOCREATEDB",
            "NOCREATEROLE",
            "NOREPLICATION",
            "NOBYPASSRLS",
        ):
            self.assertIn(attr, sql)
        self.assertNotIn("ALL PRIVILEGES", sql.upper())

    def test_bootstrap_script_idempotency_and_cert_properties(self) -> None:
        script = REPO_ROOT / "scripts" / "bootstrap_signer_mtls.sh"
        self.assertTrue(script.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "mtls"
            res = subprocess.run(
                ["bash", str(script), "--out-dir", str(out_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

            # Check private key permissions (0600)
            for key_name in ("ca.key", "tls.key", "server-tls.key"):
                mode = (out_dir / key_name).stat().st_mode & 0o777
                self.assertEqual(mode, 0o600, f"{key_name} mode was {oct(mode)}")

            # Verify client CN and EKU
            client_text = subprocess.run(
                ["openssl", "x509", "-in", str(out_dir / "tls.crt"), "-noout", "-text"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIn("CN = enrollment-authority", client_text)
            self.assertIn("TLS Web Client Authentication", client_text)

            # Verify server SAN and EKU
            server_text = subprocess.run(
                ["openssl", "x509", "-in", str(out_dir / "server-tls.crt"), "-noout", "-text"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIn(
                "DNS:kube-insightai-ca-signer.kube-insightai-ca-signer.svc.cluster.local",
                server_text,
            )
            self.assertIn("TLS Web Server Authentication", server_text)

            # Re-running without --rotate must NOT overwrite existing CA material
            before_ca = (out_dir / "ca.crt").read_bytes()
            res2 = subprocess.run(
                ["bash", str(script), "--out-dir", str(out_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stdout + res2.stderr)
            self.assertEqual((out_dir / "ca.crt").read_bytes(), before_ca)


if __name__ == "__main__":
    unittest.main()
