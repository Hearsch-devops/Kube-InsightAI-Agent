"""Lean outbound data-egress policy layer for LLM and embedding requests.

Zero database schema changes. Zero external dependencies beyond the standard
library and the existing ``app.rag.security.redact_sensitive_text`` helper.

Pipeline (deterministic, per outbound call):
  1. Structural K8s/kubeconfig secret stripping.
  2. Unified credential/secret/DSN/PEM/JWT/query-param redaction.
  3. Typed PII masking with stable per-request placeholders
     (``[EMAIL_1]``, ``[PHONE_1]``, ``[CARD_1]`` with Luhn validation).
  4. Data classification (``INTERNAL`` / ``CONFIDENTIAL`` / ``RESTRICTED``).
  5. Optional hard-block when ``AI_EGRESS_BLOCK_RESTRICTED=true``.
  6. Metadata-only structured JSON audit log (SHA-256 of REDACTED payload only;
     zero raw text, secrets, or PII ever written to logs).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any

# Load app/rag/security.py directly without executing app/rag/__init__.py,
# which eagerly imports embeddings and app/database.py (requiring DATABASE_URL).
import importlib.util as _ilu
from pathlib import Path as _Path

_sec_path = _Path(__file__).resolve().parent.parent / "rag" / "security.py"
_spec = _ilu.spec_from_file_location("_kube_insightai_rag_security", _sec_path)
assert _spec is not None and _spec.loader is not None
_mod = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
redact_sensitive_text = _mod.redact_sensitive_text

logger = logging.getLogger(__name__)

POLICY_VERSION = "1.0"

# ---------------------------------------------------------------------------
# Additional structural & credential patterns beyond app.rag.security
# ---------------------------------------------------------------------------
_KUBECONFIG_FIELD_RE = re.compile(
    r"(?im)^([ \t]*(?:client-key-data|client-certificate-data|certificate-authority-data|"
    r"id-token|refresh-token|auth-provider)\s*:\s*)([^\n]+)"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|token|access[_-]?token|secret|password|sig|signature)=)([^&\s\"']+)"
)
_SENSITIVE_ENV_VALUE_RE = re.compile(
    r"(?im)(name\s*:\s*[\"']?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ENCRYPTION_KEY|DSN|DATABASE_URL)[A-Z0-9_]*[\"']?\s*\n"
    r"[ \t]*value\s*:\s*)([^\n]+)"
)

# ---------------------------------------------------------------------------
# Typed PII recognizers (conservative to avoid corrupting K8s logs/timestamps)
# ---------------------------------------------------------------------------
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
# Matches formatted international/US phones like +1-555-234-5678, (555) 234-5678, 555-234-5678
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9.\-:/])(?:\+\d{1,3}[\s.\-]?)?(?:\(\d{2,4}\)[\s.\-]?|\d{3}[\s.\-])\d{3}[\s.\-]\d{4}(?![A-Za-z0-9.\-:/])"
)
# Matches 13-19 digit candidates (with optional single space/dash separators) validated via Luhn
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

_REDACTED_MARKER_RE = re.compile(
    r"\[REDACTED_(?:PRIVATE_KEY|TOKEN|API_KEY|GCP_KEY|AWS_KEY_ID|GITHUB_TOKEN|JWT|PASSWORD|SECRET|K8S_SECRET_DATA)\]"
)


class EgressPolicyViolation(RuntimeError):
    """Raised when ``AI_EGRESS_BLOCK_RESTRICTED=true`` and a RESTRICTED payload is intercepted."""


@dataclass
class EgressDecision:
    """Metadata-only outcome of evaluating an outbound payload."""

    classification: str  # INTERNAL | CONFIDENTIAL | RESTRICTED
    decision: str  # allow | redact_and_send | audit_only | block
    redaction_counts: dict[str, int] = field(default_factory=dict)
    content_sha256: str = ""
    policy_version: str = POLICY_VERSION


def _policy_mode() -> str:
    raw = (os.getenv("AI_EGRESS_POLICY_MODE") or "enforce").strip().lower()
    if raw in {"enforce", "audit", "off"}:
        return raw
    return "enforce"


def _block_restricted() -> bool:
    raw = (os.getenv("AI_EGRESS_BLOCK_RESTRICTED") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _luhn_valid(number_str: str) -> bool:
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse = digits[::-1]
    for idx, d in enumerate(reverse):
        if idx % 2 == 1:
            doubled = d * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += d
    return checksum % 10 == 0


class _SanitizerContext:
    """Per-request state tracking stable placeholders and aggregate redaction counts."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = {}
        self.placeholders: dict[tuple[str, str], str] = {}
        self.type_seq: dict[str, int] = {}
        self.has_restricted = False
        self.has_confidential = False

    def inc(self, category: str, n: int = 1) -> None:
        if n > 0:
            self.counts[category] = self.counts.get(category, 0) + n

    def placeholder(self, category: str, raw_value: str) -> str:
        key = (category, raw_value)
        existing = self.placeholders.get(key)
        if existing is not None:
            return existing
        seq = self.type_seq.get(category, 0) + 1
        self.type_seq[category] = seq
        token = f"[{category}_{seq}]"
        self.placeholders[key] = token
        return token


def _sanitize_string(text: str, ctx: _SanitizerContext) -> str:
    if not text:
        return text

    # 1. Structural K8s / kubeconfig sensitive fields
    def _sub_kubeconfig(match: re.Match[str]) -> str:
        ctx.inc("sensitive_config")
        ctx.has_restricted = True
        return f"{match.group(1)}[REDACTED_KUBECONFIG_DATA]"

    out = _KUBECONFIG_FIELD_RE.sub(_sub_kubeconfig, text)

    def _sub_env(match: re.Match[str]) -> str:
        val = match.group(2).strip()
        if val.startswith("[REDACTED_"):
            return match.group(0)
        ctx.inc("sensitive_config")
        ctx.has_restricted = True
        return f"{match.group(1)}[REDACTED_SECRET]"

    out = _SENSITIVE_ENV_VALUE_RE.sub(_sub_env, out)

    # 2. Existing unified secret/PEM/DSN/JWT/K8s Secret redaction
    before_markers = len(_REDACTED_MARKER_RE.findall(out))
    out = redact_sensitive_text(out)
    after_markers = len(_REDACTED_MARKER_RE.findall(out))
    if after_markers > before_markers:
        ctx.inc("secret", after_markers - before_markers)
        ctx.has_restricted = True

    # 3. URL query-string credential parameters
    def _sub_query(match: re.Match[str]) -> str:
        val = match.group(2)
        if val.startswith("[REDACTED_"):
            return match.group(0)
        ctx.inc("secret")
        ctx.has_restricted = True
        return f"{match.group(1)}[REDACTED_TOKEN]"

    out = _QUERY_SECRET_RE.sub(_sub_query, out)

    # 4. Typed PII: credit cards (Luhn-checked)
    def _sub_card(match: re.Match[str]) -> str:
        raw_val = match.group(0)
        if not _luhn_valid(raw_val):
            return raw_val
        ctx.inc("pii_card")
        ctx.has_restricted = True
        return ctx.placeholder("CARD", "".join(ch for ch in raw_val if ch.isdigit()))

    out = _CARD_CANDIDATE_RE.sub(_sub_card, out)

    # 5. Typed PII: emails (stable per-request placeholder)
    def _sub_email(match: re.Match[str]) -> str:
        raw_val = match.group(0)
        ctx.inc("pii_email")
        ctx.has_confidential = True
        return ctx.placeholder("EMAIL", raw_val.lower())

    out = _EMAIL_RE.sub(_sub_email, out)

    # 6. Typed PII: phone numbers (stable per-request placeholder)
    def _sub_phone(match: re.Match[str]) -> str:
        raw_val = match.group(0)
        ctx.inc("pii_phone")
        ctx.has_confidential = True
        return ctx.placeholder("PHONE", "".join(ch for ch in raw_val if ch.isdigit()))

    out = _PHONE_RE.sub(_sub_phone, out)

    return out


def _sanitize_obj(obj: Any, ctx: _SanitizerContext) -> Any:
    if isinstance(obj, str):
        return _sanitize_string(obj, ctx)
    if isinstance(obj, list):
        return [_sanitize_obj(item, ctx) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_sanitize_obj(item, ctx) for item in obj)
    if isinstance(obj, dict):
        return {k: _sanitize_obj(v, ctx) for k, v in obj.items()}
    # LangChain BaseMessage-like object (never mutate caller's instance)
    if hasattr(obj, "content"):
        content = getattr(obj, "content")
        new_content = _sanitize_obj(content, ctx)
        if new_content is content or new_content == content:
            return obj
        if hasattr(obj, "model_copy"):
            return obj.model_copy(update={"content": new_content})
        if hasattr(obj, "copy"):
            return obj.copy(update={"content": new_content})
    return obj


def _extract_hashable_text(obj: Any) -> str:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, (list, tuple)):
        return "\n".join(_extract_hashable_text(item) for item in obj)
    if isinstance(obj, dict):
        return json.dumps({str(k): _extract_hashable_text(v) for k, v in sorted(obj.items())}, sort_keys=True)
    if hasattr(obj, "content"):
        return _extract_hashable_text(getattr(obj, "content"))
    return ""


def _emit_audit_log(kind: str, provider: str, decision: EgressDecision) -> None:
    try:
        record = {
            "event": "llm_egress_audit",
            "policy_version": decision.policy_version,
            "kind": kind,
            "provider": provider or "unknown",
            "classification": decision.classification,
            "decision": decision.decision,
            "redaction_counts": decision.redaction_counts,
            "content_sha256": decision.content_sha256,
        }
        logger.info("llm_egress_audit %s", json.dumps(record, sort_keys=True))
    except Exception:
        pass


def apply_egress_policy(
    payload: Any,
    *,
    kind: str = "llm",
    provider: str = "unknown",
) -> tuple[Any, EgressDecision]:
    """Evaluate and sanitize an outbound LLM or embedding payload.

    Returns ``(payload_to_send, decision)``.
    Raises ``EgressPolicyViolation`` only when ``AI_EGRESS_BLOCK_RESTRICTED=true``
    and ``AI_EGRESS_POLICY_MODE=enforce`` on a ``RESTRICTED`` payload.
    """
    mode = _policy_mode()
    if mode == "off":
        return payload, EgressDecision(classification="INTERNAL", decision="allow")

    ctx = _SanitizerContext()
    sanitized = _sanitize_obj(payload, ctx)

    if ctx.has_restricted:
        classification = "RESTRICTED"
    elif ctx.has_confidential:
        classification = "CONFIDENTIAL"
    else:
        classification = "INTERNAL"

    redacted_hash = hashlib.sha256(
        _extract_hashable_text(sanitized).encode("utf-8", errors="ignore")
    ).hexdigest()

    if mode == "audit":
        decision = EgressDecision(
            classification=classification,
            decision="audit_only",
            redaction_counts=dict(ctx.counts),
            content_sha256=redacted_hash,
        )
        _emit_audit_log(kind, provider, decision)
        return payload, decision

    if ctx.has_restricted and _block_restricted():
        decision = EgressDecision(
            classification=classification,
            decision="block",
            redaction_counts=dict(ctx.counts),
            content_sha256=redacted_hash,
        )
        _emit_audit_log(kind, provider, decision)
        raise EgressPolicyViolation(
            f"Blocked outbound {kind} request to '{provider}': "
            f"classification={classification} categories={sorted(ctx.counts.keys())}"
        )

    action = "redact_and_send" if ctx.counts else "allow"
    decision = EgressDecision(
        classification=classification,
        decision=action,
        redaction_counts=dict(ctx.counts),
        content_sha256=redacted_hash,
    )
    _emit_audit_log(kind, provider, decision)
    return sanitized, decision


def sanitize_texts_for_egress(
    texts: list[str],
    *,
    provider: str = "unknown",
) -> tuple[list[str], EgressDecision]:
    """Convenience helper for embedding batch inputs."""
    sanitized, decision = apply_egress_policy(texts, kind="embedding", provider=provider)
    return list(sanitized), decision