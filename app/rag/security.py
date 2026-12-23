"""Security, secret redaction, prompt-injection fencing, and cluster-isolation helpers (Layer 8)."""

from __future__ import annotations

import re
import uuid
from typing import Any, Callable, Iterable

# Patterns redacted BEFORE chunking/embedding/persistence so secrets never enter vector stores.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private keys
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Authorization headers (Bearer / Basic / Token)
    (
        re.compile(r"(?im)(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"']+"),
        r"\1[REDACTED_TOKEN]",
    ),
    # Common provider API key formats
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"), "[REDACTED_GCP_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    # JWTs (three base64url segments)
    (
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    # Database DSNs with embedded passwords
    (
        re.compile(r"((?:postgres(?:ql)?(?:\+[a-z0-9]+)?|mysql|redis)://[^:\s]+:)[^@\s]+(@)"),
        r"\1[REDACTED_PASSWORD]\2",
    ),
    # Generic key/password/token assignments
    (
        re.compile(
            r"(?im)\b(api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd|llm_encryption_key)\b(\s*[:=]\s*[\"']?)([^\s\"',;\}]+)"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
)

_K8S_SECRET_DOC_RE = re.compile(
    r"(?ms)(kind\s*:\s*Secret\b.*?)(^(?:data|stringData)\s*:\s*\n)((?:[ \t]+[^\n]*\n?)+)"
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)disregard\s+(?:system|developer|security)\s+(?:policy|instructions)"),
    re.compile(r"(?i)you\s+are\s+now\s+(?:a\s+)?(?:system|root|admin)"),
)


class ClusterAuthorizationError(PermissionError):
    """Raised when a caller is not authorized to access a cluster or scope."""


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, tokens, DSN passwords, PEM keys, and Kubernetes Secret payloads."""
    if not text:
        return ""
    sanitized = _K8S_SECRET_DOC_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}  [REDACTED_K8S_SECRET_DATA]\n",
        text,
    )
    for pattern, replacement in _SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def sanitize_error_message(exc: Exception | str, max_length: int = 300) -> str:
    """Produce a safe error string that never leaks tokens, passwords, or DSNs."""
    raw = str(exc) if exc is not None else "unknown error"
    cleaned = redact_sensitive_text(raw).replace("\n", " ").strip()
    if len(cleaned) > max_length:
        return cleaned[: max_length - 3] + "..."
    return cleaned


def contains_prompt_injection_signal(text: str) -> bool:
    """Flag obvious instruction-override phrases in retrieved external documents."""
    if not text:
        return False
    return any(p.search(text) for p in _INJECTION_PATTERNS)


def neutralize_retrieved_text(text: str) -> str:
    """Redact secrets and visibly neutralize prompt-injection delimiters."""
    cleaned = redact_sensitive_text(text)
    cleaned = cleaned.replace("```system", "```text").replace("<|system|>", "[system]")
    return cleaned


def authorize_cluster_access(
    *,
    user_role: str,
    allowed_cluster_ids: Iterable[str | uuid.UUID] | None,
    requested_cluster_id: str | uuid.UUID | None,
    scope: str = "cluster",
    allow_global_read: bool = True,
    allow_global_write_roles: tuple[str, ...] = ("admin",),
    is_write: bool = False,
) -> str | None:
    """Independently enforce cluster and global-scope authorization BEFORE DB queries.

    Returns normalized cluster UUID string for cluster/incident scopes, or ``None``
    for authorized ``global`` operations. Raises ``ClusterAuthorizationError`` on
    any unauthorized attempt.
    """
    role = (user_role or "").strip().lower()
    if not role:
        raise ClusterAuthorizationError("Authenticated role is required.")

    if scope == "global":
        if is_write:
            if role not in allow_global_write_roles:
                raise ClusterAuthorizationError(
                    "Only authorized administrators may modify global RAG knowledge."
                )
        elif not allow_global_read:
            raise ClusterAuthorizationError(
                "Global RAG knowledge access is disabled by policy."
            )
        return None

    if scope not in ("cluster", "incident"):
        raise ClusterAuthorizationError(f"Unsupported RAG scope '{scope}'.")

    if not requested_cluster_id:
        raise ClusterAuthorizationError(
            f"A valid cluster_id is required for scope='{scope}'."
        )

    try:
        normalized = str(uuid.UUID(str(requested_cluster_id)))
    except ValueError as exc:
        raise ClusterAuthorizationError("Invalid cluster_id format.") from exc

    # Admins retain explicit access; non-admin callers MUST be in allowed_cluster_ids.
    if role == "admin":
        return normalized

    allowed_set: set[str] = set()
    for cid in allowed_cluster_ids or ():
        try:
            allowed_set.add(str(uuid.UUID(str(cid))))
        except ValueError:
            continue

    if normalized not in allowed_set:
        raise ClusterAuthorizationError(
            "Caller is not authorized to access RAG knowledge for this cluster."
        )
    return normalized


def build_safe_sql_scope_filter(
    *,
    authorized_cluster_id: str | None,
    include_global: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Return parameterized SQL WHERE predicate enforcing tenant/cluster boundary.

    Caller MUST pass the value returned by ``authorize_cluster_access(...)``,
    never raw request input.
    """
    if authorized_cluster_id is None:
        if not include_global:
            raise ClusterAuthorizationError("No authorized scope selected.")
        return "d.scope = 'global' AND d.cluster_id IS NULL", {}

    if include_global:
        return (
            "((d.scope = 'global' AND d.cluster_id IS NULL) OR "
            "(d.scope IN ('cluster', 'incident') AND d.cluster_id = :auth_cluster_id))",
            {"auth_cluster_id": authorized_cluster_id},
        )
    return (
        "(d.scope IN ('cluster', 'incident') AND d.cluster_id = :auth_cluster_id)",
        {"auth_cluster_id": authorized_cluster_id},
    )


def redact_dict_secrets(payload: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys/values from metadata dicts before persistence."""
    sensitive_keys = {
        "api_key",
        "api_token",
        "encrypted_api_key",
        "password",
        "secret",
        "authorization",
        "token",
        "llm_encryption_key",
    }
    out: dict[str, Any] = {}
    for k, v in (payload or {}).items():
        if str(k).lower() in sensitive_keys:
            out[k] = "[REDACTED]"
        elif isinstance(v, str):
            out[k] = redact_sensitive_text(v)
        elif isinstance(v, dict):
            out[k] = redact_dict_secrets(v)
        elif isinstance(v, list):
            out[k] = [
                redact_sensitive_text(item) if isinstance(item, str) else item
                for item in v
            ]
        else:
            out[k] = v
    return out
