"""Canonical JSON serialization, dual snapshot hashes, and keyed HMAC-SHA-256 value fingerprinting."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from app.cross_cluster.contracts import (
    ClusterSnapshot,
    FingerprintKeyConfig,
)


def to_canonical_primitive(obj: Any) -> Any:
    """Recursively convert frozen dataclasses, enums, and tuples to canonical JSON-safe types."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: to_canonical_primitive(getattr(obj, f.name)) for f in fields(obj)}
    if isinstance(obj, (tuple, list)):
        return [to_canonical_primitive(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): to_canonical_primitive(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    return str(obj)


def canonical_json_bytes(payload: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes with sorted keys and compact separators."""
    return json.dumps(
        to_canonical_primitive(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sha256_hex(payload: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_value_fingerprint(
    canonical_value: Any,
    key_config: FingerprintKeyConfig | None,
) -> tuple[str | None, str | None]:
    """Compute in-memory keyed HMAC-SHA-256 digest over canonicalized values.

    Returns (hex_digest, key_version) or (None, None) when no platform key is configured.
    Never logs or persists raw values or key bytes.
    """
    if key_config is None:
        return None, None
    digest = hmac.new(
        key_config.key_bytes,
        canonical_json_bytes(canonical_value),
        hashlib.sha256,
    ).hexdigest()
    return digest, key_config.key_version


def _strip_volatile_provenance(item: Any, *, include_cluster_identity: bool) -> dict[str, Any]:
    raw = to_canonical_primitive(item)
    if isinstance(raw, dict):
        prov = raw.get("provenance")
        if isinstance(prov, dict):
            prov = {
                k: v
                for k, v in prov.items()
                if k
                not in (
                    "evidence_digest",
                    "evidence_id",
                    "snapshot_id",
                    "collected_at",
                )
            }
            if not include_cluster_identity:
                prov.pop("cluster_id", None)
                prov.pop("data_source", None)
            raw["provenance"] = prov
        ident = raw.get("identity")
        if isinstance(ident, dict) and not include_cluster_identity:
            ident = {k: v for k, v in ident.items() if k not in ("cluster_id", "local_uid")}
            raw["identity"] = ident
    return raw


def compute_snapshot_hashes(
    *,
    schema_version: str,
    cluster_id: str,
    data_source: str,
    kubernetes_version: str | None,
    overall_status: str,
    manifest: tuple[Any, ...],
    workloads: tuple[Any, ...],
    config_maps: tuple[Any, ...],
    security_policies: tuple[Any, ...],
    events: tuple[Any, ...],
) -> tuple[str, str]:
    """Compute (content_hash, state_fingerprint).

    - content_hash: snapshot-specific (includes cluster_id, data_source, manifest statuses).
      Excludes snapshot_id, collected_at, latency_ms, evidence_digest, evidence_id.
    - state_fingerprint: cluster-agnostic comparable state (excludes cluster_id, data_source,
      local_uid, snapshot_id, collected_at, latency_ms, evidence_digest, evidence_id).
    """
    norm_manifest = []
    for m in manifest:
        d = to_canonical_primitive(m)
        d.pop("latency_ms", None)
        d.pop("collected_at", None)
        norm_manifest.append(d)

    content_payload = {
        "schema_version": schema_version,
        "cluster_id": cluster_id,
        "data_source": data_source,
        "kubernetes_version": kubernetes_version,
        "overall_status": overall_status,
        "manifest": norm_manifest,
        "workloads": [_strip_volatile_provenance(w, include_cluster_identity=True) for w in workloads],
        "config_maps": [_strip_volatile_provenance(c, include_cluster_identity=True) for c in config_maps],
        "security_policies": [
            _strip_volatile_provenance(s, include_cluster_identity=True) for s in security_policies
        ],
        "events": [_strip_volatile_provenance(e, include_cluster_identity=True) for e in events],
    }

    state_payload = {
        "schema_version": schema_version,
        "kubernetes_version": kubernetes_version,
        "overall_status": overall_status,
        "workloads": [_strip_volatile_provenance(w, include_cluster_identity=False) for w in workloads],
        "config_maps": [_strip_volatile_provenance(c, include_cluster_identity=False) for c in config_maps],
        "security_policies": [
            _strip_volatile_provenance(s, include_cluster_identity=False) for s in security_policies
        ],
    }

    return sha256_hex(content_payload), sha256_hex(state_payload)


def is_snapshot_stale(snapshot: ClusterSnapshot, now: datetime | None = None) -> bool:
    """Orthogonal freshness check; never mutates overall_status or section outcomes."""
    ts = snapshot.collected_at.replace("Z", "+00:00")
    collected_dt = datetime.fromisoformat(ts)
    if collected_dt.tzinfo is None:
        collected_dt = collected_dt.replace(tzinfo=timezone.utc)
    ref_now = now or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    age_seconds = (ref_now - collected_dt).total_seconds()
    return age_seconds > float(snapshot.max_age_seconds)
