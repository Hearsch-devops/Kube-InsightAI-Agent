"""Trusted loader for synthetic cross-cluster fixtures (tests only).

Never imported by production code under app/.
Always enforces DataSource.SYNTHETIC_FIXTURE regardless of JSON content.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.cross_cluster import (
    ClusterSnapshot,
    CollectionStatus,
    DataSource,
    FingerprintKeyConfig,
    build_snapshot_from_raw,
)

FIXTURE_DIR = Path(__file__).resolve().parent


def load_raw_fixture(filename: str) -> dict[str, Any]:
    """Load fixture JSON and strip any untrusted provenance fields."""
    data = json.loads((FIXTURE_DIR / filename).read_text(encoding="utf-8"))
    # Strip any caller/fixture-supplied provenance so JSON can never claim live status.
    data.pop("data_source", None)
    data.pop("fingerprint_key", None)
    return data


def load_synthetic_snapshot(
    filename: str,
    *,
    cluster_id: str,
    key_config: FingerprintKeyConfig | None = None,
    snapshot_id: str | None = None,
    collected_at: str | None = None,
    max_age_seconds: int = 900,
) -> ClusterSnapshot:
    """Build an immutable ClusterSnapshot strictly stamped as SYNTHETIC_FIXTURE."""
    raw = load_raw_fixture(filename)
    return build_snapshot_from_raw(
        cluster_id=cluster_id,
        data_source=DataSource.SYNTHETIC_FIXTURE,
        raw_workloads=raw.get("workloads"),
        raw_config_maps=raw.get("config_maps"),
        raw_security_policies=raw.get("security_policies"),
        raw_events=raw.get("events"),
        kubernetes_version=raw.get("kubernetes_version"),
        workloads_status=CollectionStatus(raw.get("workloads_status", "complete")),
        config_maps_status=CollectionStatus(raw.get("config_maps_status", "complete")),
        security_policies_status=CollectionStatus(raw.get("security_policies_status", "complete")),
        events_status=CollectionStatus(raw.get("events_status", "complete")),
        key_config=key_config,
        snapshot_id=snapshot_id,
        collected_at=collected_at,
        max_age_seconds=max_age_seconds,
    )
