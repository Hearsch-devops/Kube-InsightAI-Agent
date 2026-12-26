"""Phase 3: Deterministic cross-cluster workload comparison and configuration drift detection.

Pure stdlib, read-only, deeply immutable. Zero LLM calls, zero numerical health scores,
and zero secret/literal env values in findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from app.cross_cluster.contracts import (
    FAILURE_STATUSES,
    ClusterSnapshot,
    CollectionStatus,
    ConfigMapSummary,
    ContainerSpecSummary,
    DataSource,
    IdentityConfidence,
    WorkloadObservation,
)
from app.cross_cluster.hashing import is_snapshot_stale


class DriftCategory(str, Enum):
    WORKLOAD_VERSION = "workload_version"
    WORKLOAD_HEALTH = "workload_health"
    CONFIG_DRIFT = "config_drift"
    RESOURCE_SPEC = "resource_spec"
    SECURITY_CONTEXT = "security_context"
    IDENTITY = "identity"
    PLATFORM = "platform"


class DriftSeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class ComparisonStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    INCONCLUSIVE_MISSING_EVIDENCE = "inconclusive_missing_evidence"


@dataclass(frozen=True, slots=True)
class DriftFinding:
    category: DriftCategory
    severity: DriftSeverity
    field_path: str
    workload_key: str | None
    cluster_a_value: str | None
    cluster_b_value: str | None
    evidence_ids_a: tuple[str, ...]
    evidence_ids_b: tuple[str, ...]
    identity_confidence: IdentityConfidence | None = None
    candidate_only: bool = False
    note: str | None = None


@dataclass(frozen=True, slots=True)
class MissingEvidenceRecord:
    cluster_id: str
    section: str
    reason: str
    status: str


@dataclass(frozen=True, slots=True)
class ComparisonResult:
    """Immutable deterministic comparison between two ClusterSnapshots (no health_score)."""

    cluster_a_id: str
    cluster_b_id: str
    snapshot_a_id: str
    snapshot_b_id: str
    data_source_a: DataSource
    data_source_b: DataSource
    contains_synthetic_data: bool
    stale_snapshot_a: bool
    stale_snapshot_b: bool
    comparison_status: ComparisonStatus
    equivalent_state: bool
    findings: tuple[DriftFinding, ...]
    missing_evidence: tuple[MissingEvidenceRecord, ...]


def _group_by_workload_key(
    items: tuple[WorkloadObservation, ...],
) -> dict[str, list[WorkloadObservation]]:
    grouped: dict[str, list[WorkloadObservation]] = {}
    for w in items:
        grouped.setdefault(w.identity.workload_key, []).append(w)
    return grouped


def _group_cm_by_key(
    items: tuple[ConfigMapSummary, ...],
) -> dict[str, list[ConfigMapSummary]]:
    grouped: dict[str, list[ConfigMapSummary]] = {}
    for cm in items:
        key = f"{cm.identity.namespace}/{cm.identity.name}"
        grouped.setdefault(key, []).append(cm)
    return grouped


def _compare_container(
    *,
    workload_key: str,
    ca: ContainerSpecSummary,
    cb: ContainerSpecSummary,
    ev_a: tuple[str, ...],
    ev_b: tuple[str, ...],
    confidence: IdentityConfidence,
    candidate_only: bool,
    findings: list[DriftFinding],
    missing: list[MissingEvidenceRecord],
    cluster_a_id: str,
    cluster_b_id: str,
) -> None:
    prefix = f"container.{ca.name}"

    def _diff(
        cat: DriftCategory,
        sev: DriftSeverity,
        path: str,
        va: object,
        vb: object,
        note: str | None = None,
    ) -> None:
        sa = None if va is None else str(va)
        sb = None if vb is None else str(vb)
        if sa != sb:
            findings.append(
                DriftFinding(
                    category=cat,
                    severity=sev,
                    field_path=f"{prefix}.{path}",
                    workload_key=workload_key,
                    cluster_a_value=sa,
                    cluster_b_value=sb,
                    evidence_ids_a=ev_a,
                    evidence_ids_b=ev_b,
                    identity_confidence=confidence,
                    candidate_only=candidate_only,
                    note=note,
                )
            )

    _diff(DriftCategory.WORKLOAD_VERSION, DriftSeverity.WARNING, "image", ca.image, cb.image)
    _diff(
        DriftCategory.WORKLOAD_VERSION,
        DriftSeverity.WARNING,
        "image_digest",
        ca.image_digest,
        cb.image_digest,
    )
    _diff(DriftCategory.RESOURCE_SPEC, DriftSeverity.INFO, "cpu_request", ca.cpu_request, cb.cpu_request)
    _diff(DriftCategory.RESOURCE_SPEC, DriftSeverity.INFO, "memory_request", ca.memory_request, cb.memory_request)
    _diff(DriftCategory.RESOURCE_SPEC, DriftSeverity.INFO, "cpu_limit", ca.cpu_limit, cb.cpu_limit)
    _diff(DriftCategory.RESOURCE_SPEC, DriftSeverity.INFO, "memory_limit", ca.memory_limit, cb.memory_limit)
    _diff(
        DriftCategory.SECURITY_CONTEXT,
        DriftSeverity.CRITICAL if (ca.allow_privilege_escalation is False and cb.allow_privilege_escalation is True) or (ca.allow_privilege_escalation is True and cb.allow_privilege_escalation is False) else DriftSeverity.WARNING,
        "allow_privilege_escalation",
        ca.allow_privilege_escalation,
        cb.allow_privilege_escalation,
    )
    _diff(DriftCategory.SECURITY_CONTEXT, DriftSeverity.WARNING, "run_as_non_root", ca.run_as_non_root, cb.run_as_non_root)
    _diff(
        DriftCategory.SECURITY_CONTEXT,
        DriftSeverity.WARNING,
        "read_only_root_filesystem",
        ca.read_only_root_filesystem,
        cb.read_only_root_filesystem,
    )
    _diff(
        DriftCategory.SECURITY_CONTEXT,
        DriftSeverity.WARNING,
        "capabilities_add",
        ",".join(ca.capabilities_add),
        ",".join(cb.capabilities_add),
    )
    _diff(
        DriftCategory.SECURITY_CONTEXT,
        DriftSeverity.WARNING,
        "capabilities_drop",
        ",".join(ca.capabilities_drop),
        ",".join(cb.capabilities_drop),
    )

    # Env var metadata comparison (zero literal values).
    env_a = {e.name: e for e in ca.env}
    env_b = {e.name: e for e in cb.env}
    for env_name in sorted(set(env_a) | set(env_b)):
        ea = env_a.get(env_name)
        eb = env_b.get(env_name)
        if ea is None or eb is None:
            findings.append(
                DriftFinding(
                    category=DriftCategory.CONFIG_DRIFT,
                    severity=DriftSeverity.WARNING,
                    field_path=f"{prefix}.env.{env_name}",
                    workload_key=workload_key,
                    cluster_a_value="present" if ea else "absent",
                    cluster_b_value="present" if eb else "absent",
                    evidence_ids_a=ev_a,
                    evidence_ids_b=ev_b,
                    identity_confidence=confidence,
                    candidate_only=candidate_only,
                )
            )
            continue
        if (ea.source_type, ea.ref_name, ea.ref_key, ea.value_present) != (
            eb.source_type,
            eb.ref_name,
            eb.ref_key,
            eb.value_present,
        ):
            findings.append(
                DriftFinding(
                    category=DriftCategory.CONFIG_DRIFT,
                    severity=DriftSeverity.WARNING,
                    field_path=f"{prefix}.env.{env_name}.source",
                    workload_key=workload_key,
                    cluster_a_value=f"{ea.source_type.value}:{ea.ref_name or '-'}/{ea.ref_key or '-'}",
                    cluster_b_value=f"{eb.source_type.value}:{eb.ref_name or '-'}/{eb.ref_key or '-'}",
                    evidence_ids_a=ev_a,
                    evidence_ids_b=ev_b,
                    identity_confidence=confidence,
                    candidate_only=candidate_only,
                )
            )
        # Value fingerprint comparison ONLY when both sides have HMAC with identical key_version.
        if ea.value_fingerprint is not None and eb.value_fingerprint is not None:
            if ea.value_fingerprint_key_version != eb.value_fingerprint_key_version:
                missing.append(
                    MissingEvidenceRecord(
                        cluster_id=f"{cluster_a_id}|{cluster_b_id}",
                        section="env_value_fingerprint",
                        reason=f"Key version mismatch for {prefix}.env.{env_name}",
                        status="key_version_mismatch",
                    )
                )
            elif ea.value_fingerprint != eb.value_fingerprint:
                findings.append(
                    DriftFinding(
                        category=DriftCategory.CONFIG_DRIFT,
                        severity=DriftSeverity.WARNING,
                        field_path=f"{prefix}.env.{env_name}.value_fingerprint",
                        workload_key=workload_key,
                        cluster_a_value=f"hmac:{ea.value_fingerprint[:12]}",
                        cluster_b_value=f"hmac:{eb.value_fingerprint[:12]}",
                        evidence_ids_a=ev_a,
                        evidence_ids_b=ev_b,
                        identity_confidence=confidence,
                        candidate_only=candidate_only,
                        note="Value differs via keyed HMAC; literal values are never stored.",
                    )
                )


def compare_cluster_snapshots(
    snap_a: ClusterSnapshot,
    snap_b: ClusterSnapshot,
    *,
    now: datetime | None = None,
) -> ComparisonResult:
    """Deterministically compare two immutable ClusterSnapshots without false-healthy masking."""
    findings: list[DriftFinding] = []
    missing: list[MissingEvidenceRecord] = []

    stale_a = is_snapshot_stale(snap_a, now=now)
    stale_b = is_snapshot_stale(snap_b, now=now)
    contains_synthetic = (
        snap_a.data_source == DataSource.SYNTHETIC_FIXTURE
        or snap_b.data_source == DataSource.SYNTHETIC_FIXTURE
    )

    # Record missing / failed / unsupported sections explicitly.
    for snap in (snap_a, snap_b):
        for m in snap.manifest:
            if m.status in FAILURE_STATUSES or m.status in (
                CollectionStatus.UNSUPPORTED_OPERATION,
                CollectionStatus.PARTIAL,
            ):
                missing.append(
                    MissingEvidenceRecord(
                        cluster_id=snap.cluster_id,
                        section=m.section,
                        reason=m.error_summary or m.status.value,
                        status=m.status.value,
                    )
                )
            elif m.truncated:
                missing.append(
                    MissingEvidenceRecord(
                        cluster_id=snap.cluster_id,
                        section=m.section,
                        reason=f"Truncated {m.retained_item_count}/{m.original_item_count}",
                        status="truncated",
                    )
                )

    # 1. Platform Kubernetes version skew.
    if snap_a.kubernetes_version != snap_b.kubernetes_version:
        findings.append(
            DriftFinding(
                category=DriftCategory.PLATFORM,
                severity=DriftSeverity.INFO,
                field_path="kubernetes_version",
                workload_key=None,
                cluster_a_value=snap_a.kubernetes_version,
                cluster_b_value=snap_b.kubernetes_version,
                evidence_ids_a=(),
                evidence_ids_b=(),
            )
        )

    # 2. Workload comparison by canonical workload_key.
    wl_a = _group_by_workload_key(snap_a.workloads)
    wl_b = _group_by_workload_key(snap_b.workloads)
    for wkey in sorted(set(wl_a) | set(wl_b)):
        list_a = wl_a.get(wkey, [])
        list_b = wl_b.get(wkey, [])
        if len(list_a) > 1 or len(list_b) > 1:
            findings.append(
                DriftFinding(
                    category=DriftCategory.IDENTITY,
                    severity=DriftSeverity.WARNING,
                    field_path="workload_key.collision",
                    workload_key=wkey,
                    cluster_a_value=str(len(list_a)),
                    cluster_b_value=str(len(list_b)),
                    evidence_ids_a=tuple(x.provenance.evidence_id for x in list_a),
                    evidence_ids_b=tuple(x.provenance.evidence_id for x in list_b),
                    note="ambiguous_collision: multiple resources share this workload_key",
                )
            )
            continue

        wa = list_a[0] if list_a else None
        wb = list_b[0] if list_b else None
        if wa is None or wb is None:
            present = wa or wb
            findings.append(
                DriftFinding(
                    category=DriftCategory.WORKLOAD_VERSION,
                    severity=DriftSeverity.WARNING,
                    field_path="workload.presence",
                    workload_key=wkey,
                    cluster_a_value="present" if wa else "absent",
                    cluster_b_value="present" if wb else "absent",
                    evidence_ids_a=(wa.provenance.evidence_id,) if wa else (),
                    evidence_ids_b=(wb.provenance.evidence_id,) if wb else (),
                    identity_confidence=present.identity.identity_confidence if present else None,
                    candidate_only=(
                        present.identity.identity_confidence == IdentityConfidence.NAME_ONLY
                        if present
                        else False
                    ),
                )
            )
            continue

        conf = (
            IdentityConfidence.NAME_ONLY
            if IdentityConfidence.NAME_ONLY
            in (wa.identity.identity_confidence, wb.identity.identity_confidence)
            else (
                IdentityConfidence.LABEL_LEGACY
                if IdentityConfidence.LABEL_LEGACY
                in (wa.identity.identity_confidence, wb.identity.identity_confidence)
                else IdentityConfidence.LABEL_STANDARD
            )
        )
        candidate_only = conf == IdentityConfidence.NAME_ONLY
        ev_a = (wa.provenance.evidence_id,)
        ev_b = (wb.provenance.evidence_id,)

        for field, cat, sev in (
            ("desired_replicas", DriftCategory.WORKLOAD_HEALTH, DriftSeverity.WARNING),
            ("ready_replicas", DriftCategory.WORKLOAD_HEALTH, DriftSeverity.CRITICAL),
            ("updated_replicas", DriftCategory.WORKLOAD_HEALTH, DriftSeverity.WARNING),
            ("available_replicas", DriftCategory.WORKLOAD_HEALTH, DriftSeverity.CRITICAL),
            ("restart_count_total", DriftCategory.WORKLOAD_HEALTH, DriftSeverity.WARNING),
            ("rollout_status", DriftCategory.WORKLOAD_HEALTH, DriftSeverity.CRITICAL),
        ):
            va = getattr(wa, field)
            vb = getattr(wb, field)
            if va != vb:
                findings.append(
                    DriftFinding(
                        category=cat,
                        severity=sev,
                        field_path=f"workload.{field}",
                        workload_key=wkey,
                        cluster_a_value=None if va is None else str(va),
                        cluster_b_value=None if vb is None else str(vb),
                        evidence_ids_a=ev_a,
                        evidence_ids_b=ev_b,
                        identity_confidence=conf,
                        candidate_only=candidate_only,
                    )
                )

        # Compare containers by name
        cont_a = {c.name: c for c in wa.containers}
        cont_b = {c.name: c for c in wb.containers}
        for cname in sorted(set(cont_a) | set(cont_b)):
            ca = cont_a.get(cname)
            cb = cont_b.get(cname)
            if ca is None or cb is None:
                findings.append(
                    DriftFinding(
                        category=DriftCategory.WORKLOAD_VERSION,
                        severity=DriftSeverity.WARNING,
                        field_path=f"container.{cname}.presence",
                        workload_key=wkey,
                        cluster_a_value="present" if ca else "absent",
                        cluster_b_value="present" if cb else "absent",
                        evidence_ids_a=ev_a,
                        evidence_ids_b=ev_b,
                        identity_confidence=conf,
                        candidate_only=candidate_only,
                    )
                )
            else:
                _compare_container(
                    workload_key=wkey,
                    ca=ca,
                    cb=cb,
                    ev_a=ev_a,
                    ev_b=ev_b,
                    confidence=conf,
                    candidate_only=candidate_only,
                    findings=findings,
                    missing=missing,
                    cluster_a_id=snap_a.cluster_id,
                    cluster_b_id=snap_b.cluster_id,
                )

    # 3. ConfigMap metadata + optional HMAC value fingerprint comparison.
    cm_a = _group_cm_by_key(snap_a.config_maps)
    cm_b = _group_cm_by_key(snap_b.config_maps)
    for cm_key in sorted(set(cm_a) | set(cm_b)):
        la = cm_a.get(cm_key, [])
        lb = cm_b.get(cm_key, [])
        a_item = la[0] if la else None
        b_item = lb[0] if lb else None
        if a_item is None or b_item is None:
            findings.append(
                DriftFinding(
                    category=DriftCategory.CONFIG_DRIFT,
                    severity=DriftSeverity.WARNING,
                    field_path=f"configmap.{cm_key}.presence",
                    workload_key=(a_item or b_item).identity.workload_key if (a_item or b_item) else None,
                    cluster_a_value="present" if a_item else "absent",
                    cluster_b_value="present" if b_item else "absent",
                    evidence_ids_a=(a_item.provenance.evidence_id,) if a_item else (),
                    evidence_ids_b=(b_item.provenance.evidence_id,) if b_item else (),
                )
            )
            continue
        if a_item.metadata_fingerprint != b_item.metadata_fingerprint:
            findings.append(
                DriftFinding(
                    category=DriftCategory.CONFIG_DRIFT,
                    severity=DriftSeverity.WARNING,
                    field_path=f"configmap.{cm_key}.metadata_fingerprint",
                    workload_key=a_item.identity.workload_key,
                    cluster_a_value=f"meta:{a_item.metadata_fingerprint[:12]}",
                    cluster_b_value=f"meta:{b_item.metadata_fingerprint[:12]}",
                    evidence_ids_a=(a_item.provenance.evidence_id,),
                    evidence_ids_b=(b_item.provenance.evidence_id,),
                )
            )
        if a_item.value_fingerprint is not None and b_item.value_fingerprint is not None:
            if a_item.value_fingerprint_key_version != b_item.value_fingerprint_key_version:
                missing.append(
                    MissingEvidenceRecord(
                        cluster_id=f"{snap_a.cluster_id}|{snap_b.cluster_id}",
                        section="config_maps",
                        reason=f"HMAC key version mismatch for configmap.{cm_key}",
                        status="key_version_mismatch",
                    )
                )
            elif a_item.value_fingerprint != b_item.value_fingerprint:
                findings.append(
                    DriftFinding(
                        category=DriftCategory.CONFIG_DRIFT,
                        severity=DriftSeverity.WARNING,
                        field_path=f"configmap.{cm_key}.value_fingerprint",
                        workload_key=a_item.identity.workload_key,
                        cluster_a_value=f"hmac:{a_item.value_fingerprint[:12]}",
                        cluster_b_value=f"hmac:{b_item.value_fingerprint[:12]}",
                        evidence_ids_a=(a_item.provenance.evidence_id,),
                        evidence_ids_b=(b_item.provenance.evidence_id,),
                        note="Value differs via keyed HMAC; raw ConfigMap data is never stored.",
                    )
                )

    # Determine comparison_status (never claim complete when required evidence failed).
    wl_failed_a = any(
        m.required and m.status in FAILURE_STATUSES for m in snap_a.manifest
    )
    wl_failed_b = any(
        m.required and m.status in FAILURE_STATUSES for m in snap_b.manifest
    )
    if wl_failed_a or wl_failed_b:
        comp_status = ComparisonStatus.INCONCLUSIVE_MISSING_EVIDENCE
    elif missing:
        comp_status = ComparisonStatus.PARTIAL
    else:
        comp_status = ComparisonStatus.COMPLETE

    equivalent = (
        comp_status == ComparisonStatus.COMPLETE
        and len(findings) == 0
        and snap_a.state_fingerprint == snap_b.state_fingerprint
    )

    return ComparisonResult(
        cluster_a_id=snap_a.cluster_id,
        cluster_b_id=snap_b.cluster_id,
        snapshot_a_id=snap_a.snapshot_id,
        snapshot_b_id=snap_b.snapshot_id,
        data_source_a=snap_a.data_source,
        data_source_b=snap_b.data_source,
        contains_synthetic_data=contains_synthetic,
        stale_snapshot_a=stale_a,
        stale_snapshot_b=stale_b,
        comparison_status=comp_status,
        equivalent_state=equivalent,
        findings=tuple(findings),
        missing_evidence=tuple(missing),
    )
