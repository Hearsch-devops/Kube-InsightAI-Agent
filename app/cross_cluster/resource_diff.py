"""Phase 4: Deterministic Kubernetes resource-spec & pressure comparison.

Pure stdlib, read-only, deeply immutable. Never treats missing resource values as zero.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.cross_cluster.comparator import DriftCategory, DriftFinding, DriftSeverity, MissingEvidenceRecord
from app.cross_cluster.contracts import ClusterSnapshot, IdentityConfidence

_CPU_RE = re.compile(r"^(\d+(?:\.\d+)?)(n|u|m)?$")
_MEM_RE = re.compile(r"^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|K|M|G|T)?$")

_MEM_MULTIPLIERS: dict[str, float] = {
    "": 1.0,
    "K": 1_000.0,
    "M": 1_000_000.0,
    "G": 1_000_000_000.0,
    "T": 1_000_000_000_000.0,
    "Ki": 1024.0,
    "Mi": 1024.0**2,
    "Gi": 1024.0**3,
    "Ti": 1024.0**4,
}


def parse_cpu_millicores(raw: str | None) -> float | None:
    """Parse Kubernetes CPU quantity into millicores, or None if missing/invalid."""
    if not raw:
        return None
    m = _CPU_RE.match(str(raw).strip())
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2) or ""
    if unit == "m":
        return val
    if unit == "u":
        return val / 1_000.0
    if unit == "n":
        return val / 1_000_000.0
    return val * 1_000.0


def parse_memory_mib(raw: str | None) -> float | None:
    """Parse Kubernetes memory quantity into MiB, or None if missing/invalid."""
    if not raw:
        return None
    m = _MEM_RE.match(str(raw).strip())
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2) or ""
    return (val * _MEM_MULTIPLIERS[unit]) / (1024.0**2)


@dataclass(frozen=True, slots=True)
class ResourceComparisonResult:
    findings: tuple[DriftFinding, ...]
    missing_evidence: tuple[MissingEvidenceRecord, ...]


def _delta_note(unit: str, val_a: float, val_b: float) -> str:
    delta = val_b - val_a
    if val_a > 0:
        pct = (delta / val_a) * 100.0
        return f"delta={delta:+.2f}{unit} ({pct:+.1f}% vs cluster A)"
    return f"delta={delta:+.2f}{unit}"


def compare_workload_resources(
    snap_a: ClusterSnapshot,
    snap_b: ClusterSnapshot,
) -> ResourceComparisonResult:
    """Quantitatively compare CPU/memory requests/limits and restart pressure across clusters."""
    findings: list[DriftFinding] = []
    missing: list[MissingEvidenceRecord] = []

    wl_a = {}
    for w in snap_a.workloads:
        wl_a.setdefault(w.identity.workload_key, []).append(w)
    wl_b = {}
    for w in snap_b.workloads:
        wl_b.setdefault(w.identity.workload_key, []).append(w)

    for wkey in sorted(set(wl_a) & set(wl_b)):
        if len(wl_a[wkey]) != 1 or len(wl_b[wkey]) != 1:
            continue
        wa = wl_a[wkey][0]
        wb = wl_b[wkey][0]
        ev_a = (wa.provenance.evidence_id,)
        ev_b = (wb.provenance.evidence_id,)
        conf = (
            IdentityConfidence.NAME_ONLY
            if IdentityConfidence.NAME_ONLY in (wa.identity.identity_confidence, wb.identity.identity_confidence)
            else (
                IdentityConfidence.LABEL_LEGACY
                if IdentityConfidence.LABEL_LEGACY in (wa.identity.identity_confidence, wb.identity.identity_confidence)
                else IdentityConfidence.LABEL_STANDARD
            )
        )
        candidate_only = conf == IdentityConfidence.NAME_ONLY

        # Restart pressure delta
        if wa.restart_count_total is not None and wb.restart_count_total is not None:
            r_delta = wb.restart_count_total - wa.restart_count_total
            if abs(r_delta) >= 3:
                sev = DriftSeverity.CRITICAL if abs(r_delta) >= 5 else DriftSeverity.WARNING
                findings.append(
                    DriftFinding(
                        category=DriftCategory.RESOURCE_SPEC,
                        severity=sev,
                        field_path="workload.restart_pressure",
                        workload_key=wkey,
                        cluster_a_value=str(wa.restart_count_total),
                        cluster_b_value=str(wb.restart_count_total),
                        evidence_ids_a=ev_a,
                        evidence_ids_b=ev_b,
                        identity_confidence=conf,
                        candidate_only=candidate_only,
                        note=f"restart_delta={r_delta:+d}",
                    )
                )
        else:
            missing.append(
                MissingEvidenceRecord(
                    cluster_id=snap_a.cluster_id if wa.restart_count_total is None else snap_b.cluster_id,
                    section="workloads.restarts",
                    reason=f"Missing restart_count_total for {wkey}",
                    status="missing_metric",
                )
            )

        cont_a = {c.name: c for c in wa.containers}
        cont_b = {c.name: c for c in wb.containers}
        for cname in sorted(set(cont_a) & set(cont_b)):
            ca = cont_a[cname]
            cb = cont_b[cname]
            for attr, parser, unit in (
                ("cpu_request", parse_cpu_millicores, "m"),
                ("cpu_limit", parse_cpu_millicores, "m"),
                ("memory_request", parse_memory_mib, "MiB"),
                ("memory_limit", parse_memory_mib, "MiB"),
            ):
                ra = getattr(ca, attr)
                rb = getattr(cb, attr)
                va = parser(ra)
                vb = parser(rb)
                if va is None or vb is None:
                    missing.append(
                        MissingEvidenceRecord(
                            cluster_id=snap_a.cluster_id if va is None else snap_b.cluster_id,
                            section=f"workloads.{attr}",
                            reason=f"Missing or unparseable {attr} for {wkey}/{cname}",
                            status="missing_resource_spec",
                        )
                    )
                    continue
                if abs(va - vb) > 1e-6:
                    # Flag significant under-provisioning (>= 30% difference) as WARNING.
                    ratio = min(va, vb) / max(va, vb) if max(va, vb) > 0 else 1.0
                    sev = DriftSeverity.WARNING if ratio <= 0.7 else DriftSeverity.INFO
                    findings.append(
                        DriftFinding(
                            category=DriftCategory.RESOURCE_SPEC,
                            severity=sev,
                            field_path=f"container.{cname}.{attr}_quantified",
                            workload_key=wkey,
                            cluster_a_value=f"{va:g}{unit}",
                            cluster_b_value=f"{vb:g}{unit}",
                            evidence_ids_a=ev_a,
                            evidence_ids_b=ev_b,
                            identity_confidence=conf,
                            candidate_only=candidate_only,
                            note=_delta_note(unit, va, vb),
                        )
                    )

    return ResourceComparisonResult(
        findings=tuple(findings),
        missing_evidence=tuple(missing),
    )
