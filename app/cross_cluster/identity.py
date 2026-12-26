"""Canonical workload identity, stable resource refs, and full SHA-256 evidence digests."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Mapping

from app.cross_cluster.contracts import IdentityConfidence, ResourceIdentity

_SEGMENT_INVALID_RE = re.compile(r"[^a-z0-9._-]+")
_MULTI_DASH_RE = re.compile(r"-{2,}")
_MAX_KEY_LEN = 253


def _normalize_segment(value: str | None) -> str:
    if not value:
        return ""
    cleaned = str(value).strip().lower()
    cleaned = _SEGMENT_INVALID_RE.sub("-", cleaned)
    cleaned = _MULTI_DASH_RE.sub("-", cleaned).strip("-")
    return cleaned


def build_workload_key(
    *,
    kind: str,
    name: str,
    labels: Mapping[str, str] | None = None,
) -> tuple[str, IdentityConfidence]:
    """Compute canonical workload_key and IdentityConfidence.

    Precedence:
    1. label_standard: app.kubernetes.io/name (+ part-of, instance, component with '-' placeholders).
    2. label_legacy: app label only (heuristic medium confidence).
    3. name_only: kind/name fallback (candidate only; never confirmed equivalence).
    """
    lbl = labels or {}
    std_name = _normalize_segment(lbl.get("app.kubernetes.io/name"))
    if std_name:
        part_of = _normalize_segment(lbl.get("app.kubernetes.io/part-of")) or "-"
        instance = _normalize_segment(lbl.get("app.kubernetes.io/instance")) or "-"
        component = _normalize_segment(lbl.get("app.kubernetes.io/component")) or "-"
        key = f"std/{part_of}/{std_name}/{instance}/{component}"
        return key[:_MAX_KEY_LEN], IdentityConfidence.LABEL_STANDARD

    legacy_app = _normalize_segment(lbl.get("app"))
    if legacy_app:
        key = f"legacy/{legacy_app}"
        return key[:_MAX_KEY_LEN], IdentityConfidence.LABEL_LEGACY

    norm_kind = _normalize_segment(kind) or "unknown"
    norm_name = _normalize_segment(name) or "unknown"
    key = f"name/{norm_kind}/{norm_name}"
    return key[:_MAX_KEY_LEN], IdentityConfidence.NAME_ONLY


def build_resource_ref(
    *,
    cluster_id: str,
    namespace: str,
    kind: str,
    name: str,
) -> str:
    """Stable cluster-scoped resource reference invariant across snapshots."""
    return f"{cluster_id}/{namespace}/{kind}/{name}"


def build_resource_identity(
    *,
    cluster_id: str,
    namespace: str,
    kind: str,
    name: str,
    local_uid: str | None = None,
    labels: Mapping[str, str] | None = None,
) -> ResourceIdentity:
    workload_key, confidence = build_workload_key(kind=kind, name=name, labels=labels)
    return ResourceIdentity(
        cluster_id=str(cluster_id),
        namespace=str(namespace),
        kind=str(kind),
        name=str(name),
        local_uid=str(local_uid) if local_uid else None,
        workload_key=workload_key,
        identity_confidence=confidence,
    )


def build_evidence_ids(
    *,
    snapshot_id: str,
    cluster_id: str,
    source_operation: str,
    resource_ref: str,
    item_index: int,
) -> tuple[str, str]:
    """Return (full_64_hex_evidence_digest, shortened_display_evidence_id).

    All collision/integrity checks must use the full 64-hex evidence_digest.
    """
    payload = {
        "snapshot_id": str(snapshot_id),
        "cluster_id": str(cluster_id),
        "source_operation": str(source_operation),
        "resource_ref": str(resource_ref),
        "item_index": int(item_index),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    digest = hashlib.sha256(raw).hexdigest()
    return digest, f"ev-{digest[:16]}"
