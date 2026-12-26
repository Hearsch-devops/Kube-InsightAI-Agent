"""Phase 5: Pure cross-cluster incident correlation and snapshot trend analysis.

Strictly read-only, deeply immutable, zero DB mutations, zero numerical health scores.
Correlates incidents strictly across distinct cluster_ids.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Sequence

from app.cross_cluster.contracts import ClusterSnapshot, IdentityConfidence


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass(frozen=True, slots=True)
class CrossClusterIncidentRef:
    cluster_id: str
    incident_id: str
    workload_key: str
    identity_confidence: IdentityConfidence
    signature: str
    first_seen_at: str
    event_reasons: tuple[str, ...] = ()
    image: str | None = None
    config_fingerprint: str | None = None


@dataclass(frozen=True, slots=True)
class IncidentCorrelationRecord:
    """Immutable cross-cluster correlation record (association-friendly, no mutation)."""

    workload_key: str
    cluster_ids: tuple[str, ...]
    incidents: tuple[CrossClusterIncidentRef, ...]
    correlation_score: float
    shared_factors: tuple[str, ...]
    time_window_start: str
    time_window_end: str
    candidate_only: bool


@dataclass(frozen=True, slots=True)
class SnapshotTrendSummary:
    """Immutable historical trend summary for a workload (no numerical health score)."""

    cluster_id: str
    workload_key: str
    snapshot_count: int
    content_hash_changes: int
    first_collected_at: str | None
    last_collected_at: str | None
    restart_delta: int | None
    ready_replica_delta: int | None


def correlate_cross_cluster_incidents(
    incidents: Sequence[CrossClusterIncidentRef],
    *,
    max_time_delta_seconds: int = 3600,
    min_score: float = 0.4,
) -> tuple[IncidentCorrelationRecord, ...]:
    """Correlate similar incidents across DISTINCT clusters within a bounded time window."""
    results: list[IncidentCorrelationRecord] = []
    n = len(incidents)
    for i in range(n):
        for j in range(i + 1, n):
            a = incidents[i]
            b = incidents[j]
            # Strictly cross-cluster only.
            if a.cluster_id == b.cluster_id:
                continue
            ta = _parse_iso(a.first_seen_at)
            tb = _parse_iso(b.first_seen_at)
            dt_sec = abs((ta - tb).total_seconds())
            if dt_sec > float(max_time_delta_seconds):
                continue

            shared: list[str] = []
            score = 0.0

            if a.workload_key == b.workload_key:
                shared.append(f"workload_key:{a.workload_key}")
                score += 0.4
            if a.signature and a.signature == b.signature:
                shared.append(f"signature:{a.signature}")
                score += 0.25
            ev_jac = _jaccard(set(a.event_reasons), set(b.event_reasons))
            if ev_jac > 0:
                common_ev = ",".join(sorted(set(a.event_reasons) & set(b.event_reasons)))
                shared.append(f"event_reasons:{common_ev}")
                score += 0.2 * ev_jac
            if a.image and a.image == b.image:
                shared.append(f"image:{a.image}")
                score += 0.1
            if a.config_fingerprint and a.config_fingerprint == b.config_fingerprint:
                shared.append("config_fingerprint_match")
                score += 0.05

            score = round(min(1.0, score), 3)
            if score < min_score or not shared:
                continue

            t_start = min(ta, tb).isoformat().replace("+00:00", "Z")
            t_end = max(ta, tb).isoformat().replace("+00:00", "Z")
            candidate_only = IdentityConfidence.NAME_ONLY in (
                a.identity_confidence,
                b.identity_confidence,
            )
            results.append(
                IncidentCorrelationRecord(
                    workload_key=a.workload_key if a.workload_key == b.workload_key else "mixed",
                    cluster_ids=tuple(sorted((a.cluster_id, b.cluster_id))),
                    incidents=(a, b),
                    correlation_score=score,
                    shared_factors=tuple(shared),
                    time_window_start=t_start,
                    time_window_end=t_end,
                    candidate_only=candidate_only,
                )
            )

    results.sort(key=lambda r: (-r.correlation_score, r.time_window_start))
    return tuple(results)


def analyze_snapshot_history(
    snapshots: Sequence[ClusterSnapshot],
    *,
    workload_key: str,
) -> SnapshotTrendSummary:
    """Summarize drift frequency and workload deltas over time for a single cluster."""
    if not snapshots:
        return SnapshotTrendSummary(
            cluster_id="",
            workload_key=workload_key,
            snapshot_count=0,
            content_hash_changes=0,
            first_collected_at=None,
            last_collected_at=None,
            restart_delta=None,
            ready_replica_delta=None,
        )

    ordered = sorted(snapshots, key=lambda s: _parse_iso(s.collected_at))
    cluster_id = ordered[0].cluster_id
    hash_changes = sum(
        1
        for prev, curr in zip(ordered, ordered[1:])
        if prev.content_hash != curr.content_hash
    )

    def _find_wl(snap: ClusterSnapshot):
        matches = [w for w in snap.workloads if w.identity.workload_key == workload_key]
        return matches[0] if len(matches) == 1 else None

    first_wl = _find_wl(ordered[0])
    last_wl = _find_wl(ordered[-1])
    restart_delta = (
        last_wl.restart_count_total - first_wl.restart_count_total
        if (first_wl and last_wl and first_wl.restart_count_total is not None and last_wl.restart_count_total is not None)
        else None
    )
    ready_delta = (
        last_wl.ready_replicas - first_wl.ready_replicas
        if (first_wl and last_wl and first_wl.ready_replicas is not None and last_wl.ready_replicas is not None)
        else None
    )

    return SnapshotTrendSummary(
        cluster_id=cluster_id,
        workload_key=workload_key,
        snapshot_count=len(ordered),
        content_hash_changes=hash_changes,
        first_collected_at=ordered[0].collected_at,
        last_collected_at=ordered[-1].collected_at,
        restart_delta=restart_delta,
        ready_replica_delta=ready_delta,
    )
