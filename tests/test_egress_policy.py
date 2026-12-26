"""Unit tests for the lean centralized outbound egress policy layer."""

from __future__ import annotations

import json
import logging
import os
import unittest
from dataclasses import dataclass
from unittest.mock import patch

from app.security.egress_policy import (
    POLICY_VERSION,
    EgressPolicyViolation,
    apply_egress_policy,
    sanitize_texts_for_egress,
)


@dataclass
class _FakeMessage:
    content: str
    role: str = "user"

    def model_copy(self, update: dict | None = None) -> "_FakeMessage":
        data = {"content": self.content, "role": self.role}
        if update:
            data.update(update)
        return _FakeMessage(**data)


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


class TestEgressPolicy(unittest.TestCase):
    def _capture_logs(self) -> tuple[logging.Logger, _ListHandler]:
        lgr = logging.getLogger("app.security.egress_policy")
        lgr.setLevel(logging.INFO)
        handler = _ListHandler()
        lgr.addHandler(handler)
        self.addCleanup(lgr.removeHandler, handler)
        return lgr, handler

    def test_clean_k8s_log_allowed_unchanged(self) -> None:
        _, handler = self._capture_logs()
        raw = "2026-12-26T08:52:50Z INFO pod/kube-insightaiv2-agent-5768df888b-j8724 port=8000 status=200 ready=1/1"
        out, decision = apply_egress_policy(raw, kind="llm", provider="primary")
        self.assertEqual(out, raw)
        self.assertEqual(decision.classification, "INTERNAL")
        self.assertEqual(decision.decision, "allow")
        self.assertEqual(decision.redaction_counts, {})
        self.assertEqual(decision.policy_version, POLICY_VERSION)
        self.assertTrue(len(decision.content_sha256) == 64)
        self.assertTrue(any("llm_egress_audit" in m for m in handler.messages))

    def test_secret_pem_dsn_jwt_query_and_k8s_secret_redacted(self) -> None:
        _, handler = self._capture_logs()
        raw = "\n".join(
            [
                "apiVersion: v1",
                "kind: Secret",
                "metadata:",
                "  name: db-creds",
                "data:",
                "  password: c3VwZXItc2VjcmV0LXZhbHVl",
                "DATABASE_URL=postgresql+psycopg://admin:MySuperSecretPw@db:5432/app",
                "GET https://example.com/hook?api_key=MY_QUERY_TOKEN_999&foo=bar",
                "Authorization: Bearer abcdef1234567890",
                "-----BEGIN RSA PRIVATE KEY-----",
                "MIIEowIBAAKCAQEAfakekeymaterial",
                "-----END RSA PRIVATE KEY-----",
                "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            ]
        )
        out, decision = apply_egress_policy(raw, kind="llm", provider="primary")
        self.assertEqual(decision.classification, "RESTRICTED")
        self.assertEqual(decision.decision, "redact_and_send")
        for forbidden in [
            "c3VwZXItc2VjcmV0LXZhbHVl",
            "MySuperSecretPw",
            "MY_QUERY_TOKEN_999",
            "abcdef1234567890",
            "MIIEowIBAAKCAQEAfakekeymaterial",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ]:
            self.assertNotIn(forbidden, out)
            for msg in handler.messages:
                self.assertNotIn(forbidden, msg)

        audit_line = next(m for m in handler.messages if m.startswith("llm_egress_audit "))
        parsed = json.loads(audit_line.removeprefix("llm_egress_audit "))
        self.assertEqual(parsed["classification"], "RESTRICTED")
        self.assertEqual(parsed["provider"], "primary")
        self.assertGreater(parsed["redaction_counts"].get("secret", 0), 0)

    def test_kubeconfig_and_sensitive_env_value_stripped(self) -> None:
        raw = (
            "    client-key-data: LS0tLS1CRUdJTi1GQUtFLQ==\n"
            "  - name: LLMFOUNDRY_TOKEN\n"
            "    value: super-secret-inline-token\n"
        )
        out, decision = apply_egress_policy(raw, kind="llm", provider="primary")
        self.assertNotIn("LS0tLS1CRUdJTi1GQUtFLQ==", out)
        self.assertNotIn("super-secret-inline-token", out)
        self.assertEqual(decision.classification, "RESTRICTED")
        self.assertGreaterEqual(decision.redaction_counts.get("sensitive_config", 0), 2)

    def test_pii_stable_placeholders_and_luhn_check(self) -> None:
        # 4111-1111-1111-1111 passes Luhn; 4111-1111-1111-1112 fails Luhn.
        raw = (
            "Owner alice@example.com failed login; notify Alice@Example.com and bob@example.com. "
            "Phone +1-555-234-5678 retry. Card 4111-1111-1111-1111 vs ID 4111-1111-1111-1112."
        )
        out, decision = apply_egress_policy(raw, kind="llm", provider="primary")
        self.assertEqual(decision.classification, "RESTRICTED")  # Luhn-valid card
        self.assertNotIn("alice@example.com", out.lower())
        self.assertNotIn("bob@example.com", out.lower())
        self.assertNotIn("555-234-5678", out)
        self.assertNotIn("4111-1111-1111-1111", out)
        self.assertIn("[EMAIL_1]", out)
        self.assertEqual(out.count("[EMAIL_1]"), 2)  # case-insensitive stable placeholder
        self.assertIn("[EMAIL_2]", out)
        self.assertIn("[PHONE_1]", out)
        self.assertIn("[CARD_1]", out)
        self.assertIn("4111-1111-1111-1112", out)  # non-Luhn ID preserved

    def test_email_only_is_confidential(self) -> None:
        out, decision = apply_egress_policy("Alert sent to ops@example.com", kind="llm", provider="primary")
        self.assertEqual(decision.classification, "CONFIDENTIAL")
        self.assertEqual(decision.decision, "redact_and_send")
        self.assertIn("[EMAIL_1]", out)

    def test_block_restricted_when_enabled(self) -> None:
        _, handler = self._capture_logs()
        with patch.dict(os.environ, {"AI_EGRESS_BLOCK_RESTRICTED": "true"}):
            with self.assertRaises(EgressPolicyViolation):
                apply_egress_policy("api_key=sk-1234567890abcdefghijklmn", kind="llm", provider="primary")
        audit_line = next(m for m in handler.messages if m.startswith("llm_egress_audit "))
        parsed = json.loads(audit_line.removeprefix("llm_egress_audit "))
        self.assertEqual(parsed["decision"], "block")
        self.assertNotIn("sk-1234567890abcdefghijklmn", audit_line)

    def test_audit_mode_does_not_mutate_payload(self) -> None:
        raw = "Contact ops@example.com"
        with patch.dict(os.environ, {"AI_EGRESS_POLICY_MODE": "audit"}):
            out, decision = apply_egress_policy(raw, kind="llm", provider="primary")
        self.assertEqual(out, raw)
        self.assertEqual(decision.decision, "audit_only")
        self.assertEqual(decision.classification, "CONFIDENTIAL")
        self.assertEqual(decision.redaction_counts, {"pii_email": 1})

    def test_message_objects_and_embedding_texts_not_mutated_in_place(self) -> None:
        orig_msg = _FakeMessage(content="api_key=sk-abcdefghijklmnopqrstuvwxyz123456")
        sanitized, _ = apply_egress_policy([orig_msg], kind="llm", provider="primary")
        self.assertIn("sk-abcdefghijklmnopqrstuvwxyz123456", orig_msg.content)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz123456", sanitized[0].content)

        texts = ["healthy pod", "email dev@example.com"]
        san_texts, decision = sanitize_texts_for_egress(texts, provider="gemini")
        self.assertEqual(texts[1], "email dev@example.com")
        self.assertEqual(san_texts[0], "healthy pod")
        self.assertIn("[EMAIL_1]", san_texts[1])
        self.assertEqual(decision.classification, "CONFIDENTIAL")


if __name__ == "__main__":
    unittest.main()
