"""Pure-Python deterministic incident fingerprinting, symptom extraction, and redaction.

Zero LLM calls, zero database I/O, zero MCP calls.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

FINGERPRINT_VERSION = "fp_v1"
MAX_HISTORICAL_ITEMS = 5
MAX_SUMMARY_CHARS = 600

KNOWN_SYMPTOM_CODES = (
    "OOMKilled",
    "CrashLoopBackOff",
    "ImagePullBackOff",
    "ErrImagePull",
    "CreateContainerConfigError",
    "FailedScheduling",
    "Unhealthy",
    "BackOff",
    "Evicted",
    "FailedMount",
    "MemoryPressure",
    "DiskPressure",
    "PIDPressure",
    "NodeNotReady",
    "ConnectionRefused",
    "Timeout",
)

_SECRET_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?)[A-Za-z0-9._\-+/= ]{8,}"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password|passwd|private[_-]?key)['\"]?\s*[:=]\s*['\"]?)[^\s,'\";]{4,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]

_POD_REPLICA_SUFFIX_RE = re.compile(r"^([a-z0-9](?:[-a-z0-9]*[a-z0-9])?)-[a-f0-9]{8,10}-[a-z0-9]{5}$")
_POD_DAEMONSET_SUFFIX_RE = re.compile(r"^([a-z0-9](?:[-a-z0-9]*[a-z0-9])?)-[a-z0-9]{5}$")


def redact_text(value: Any, *, max_chars: int = MAX_SUMMARY_CHARS) -> str:
    """Redact common secrets/tokens/keys and bound output length."""
    if value is None:
        return ""
    text = str(value)
    for pattern in _SECRET_PATTERNS:
        if "PRIVATE KEY" in pattern.pattern:
            text = pattern.sub("[REDACTED_PRIVATE_KEY]", text)
        else:
            text = pattern.sub(r"\1[REDACTED]", text)
    if len(text) > max_chars:
        text = text[: max_chars - 3].rstrip() + "..."
    return text


def redact_structure(obj: Any, *, max_chars: int = 2000) -> Any:
    """Recursively redact dict/list/scalar payloads prior to persistence."""
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            key_l = str(k).lower()
            if any(s in key_l for s in ("password", "secret", "token", "authorization", "private_key", "api_key")):
                sanitized[str(k)] = "[REDACTED]"
            else:
                sanitized[str(k)] = redact_structure(v, max_chars=max_chars)
        return sanitized
    if isinstance(obj, list):
        return [redact_structure(item, max_chars=max_chars) for item in obj[:50]]
    if isinstance(obj, str):
        return redact_text(obj, max_chars=max_chars)
    return obj


def resolve_validated_workload_name(
    resource_kind: str | None,
    resource_name: str | None,
    validated_owner_name: str | None = None,
) -> tuple[str, bool]:
    """Normalize a Pod name to its owning workload ONLY when owner reference is validated.

    Returns (workload_name, owner_validated).
    """
    kind = (resource_kind or "").strip()
    name = (resource_name or "").strip().lower()
    owner = (validated_owner_name or "").strip().lower()

    if owner:
        return owner, True
    if kind.lower() == "pod":
        # Do NOT silently strip suffixes without validated owner reference.
        return name, False
    return name, bool(name)


def extract_symptom_codes_from_evidence(evidence_items: list[Any] | None) -> list[str]:
    """Extract sorted, deterministic symptom codes strictly from structured MCP evidence."""
    codes: set[str] = set()
    for item in evidence_items or []:
        if isinstance(item, dict):
            tool_name = str(item.get("tool_name") or "").lower()
            summary = str(item.get("summary") or "")
            status = str(item.get("status") or "").lower()
            error_detail = str(item.get("error_detail") or "")
        else:
            tool_name = str(getattr(item, "tool_name", "") or "").lower()
            summary = str(getattr(item, "summary", "") or "")
            status = str(getattr(item, "status", "") or "").lower()
            error_detail = str(getattr(item, "error_detail", "") or "")

        if status == "error" or not tool_name:
            continue

        haystack = f"{summary}\n{error_detail}"
        for code in KNOWN_SYMPTOM_CODES:
            if code.lower() in haystack.lower():
                codes.add(code)

    return sorted(codes)


def build_incident_fingerprint(
    *,
    cluster_id: str | None,
    namespace: str | None,
    resource_kind: str | None,
    workload_name: str | None,
    symptom_codes: list[str] | None,
    version: str = FINGERPRINT_VERSION,
) -> dict[str, Any]:
    """Compute a deterministic, cluster-scoped SHA-256 fingerprint over canonical JSON.

    Excludes timestamps, unrelated UUIDs, secrets, raw logs, and LLM prose.
    Returns metadata including ``is_complete`` so callers never merge incomplete signatures.
    """
    cid = str(cluster_id or "").strip().lower()
    ns = str(namespace or "").strip().lower()
    kind = str(resource_kind or "").strip()
    wl = str(workload_name or "").strip().lower()
    codes = sorted({str(c).strip() for c in (symptom_codes or []) if str(c).strip()})

    is_complete = bool(cid and kind and wl and codes)

    canonical_payload = {
        "version": version,
        "cluster_id": cid,
        "namespace": ns,
        "resource_kind": kind,
        "workload_name": wl,
        "symptom_codes": codes,
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    return {
        "fingerprint": f"{version}:{digest}",
        "fingerprint_version": version,
        "is_complete": is_complete,
        "canonical_fields": canonical_payload,
    }


def classify_match(
    *,
    current_fp: str,
    current_complete: bool,
    current_workload: str | None,
    current_namespace: str | None,
    current_symptoms: list[str],
    candidate_fp: str,
    candidate_workload: str | None,
    candidate_namespace: str | None,
    candidate_symptoms: list[str],
) -> tuple[str, list[str]]:
    """Deterministically classify how a historical incident relates to the current investigation."""
    reasons: list[str] = []
    cur_wl = (current_workload or "").strip().lower()
    cand_wl = (candidate_workload or "").strip().lower()
    cur_ns = (current_namespace or "").strip().lower()
    cand_ns = (candidate_namespace or "").strip().lower()
    overlap = sorted(set(current_symptoms) & set(candidate_symptoms))

    if current_complete and current_fp and current_fp == candidate_fp:
        reasons.append("Exact fp_v1 cluster/workload/symptom fingerprint match")
        return "exact_fingerprint", reasons

    if cur_wl and cand_wl and cur_wl == cand_wl and cur_ns == cand_ns and overlap:
        reasons.append(f"Same namespace ({cur_ns or 'cluster-wide'}) and workload ({cur_wl})")
        reasons.append(f"Overlapping symptom codes: {', '.join(overlap)}")
        return "same_workload_same_symptom", reasons

    if overlap:
        reasons.append(f"Overlapping symptom codes: {', '.join(overlap)}")
        return "related_symptom_pattern", reasons

    return "no_match", []


def format_historical_incidents_for_prompt(
    related_incidents: list[dict[str, Any]],
    *,
    retrieval_status: str = "ok",
) -> str:
    """Format bounded historical incident references separately from current evidence."""
    if retrieval_status in ("schema_unready", "failed", "unavailable"):
        return (
            "=== HISTORICAL INCIDENTS (RETRIEVAL UNAVAILABLE) ===\n"
            f"Historical incident lookup status: {retrieval_status}. "
            "Do NOT claim that no related incidents exist.\n"
        )
    if not related_incidents:
        return ""

    lines = [
        "=== HISTORICAL INCIDENTS (UNVERIFIED REFERENCE ONLY — NOT CURRENT EVIDENCE) ===",
        "RULES: Never treat these as current Kubernetes evidence. Never claim shared root cause "
        "from similarity alone. Never treat historical remediation success as current recovery. "
        "Never cite failed or unverified actions as proven fixes.",
    ]
    for idx, item in enumerate(related_incidents[:MAX_HISTORICAL_ITEMS], start=1):
        lines.append(
            f"[H{idx}] id={item.get('incident_id')} match={item.get('match_classification')} "
            f"lifecycle={item.get('lifecycle_status')} rca_provenance={item.get('rca_provenance')} "
            f"verification={item.get('verification_status')} tier={item.get('knowledge_tier')} "
            f"knowledge_status={item.get('knowledge_status')} "
            f"stale={item.get('is_stale', False)} "
            f"snapshot_available={item.get('snapshot_available', False)}"
        )
        lines.append(f"  title={redact_text(item.get('title', ''), max_chars=200)}")
        summary = redact_text(item.get("summary", ""), max_chars=300)
        if summary:
            lines.append(f"  summary={summary}")
        if item.get("warning"):
            lines.append(f"  warning={redact_text(item.get('warning'), max_chars=200)}")
    return "\n".join(lines) + "\n"
