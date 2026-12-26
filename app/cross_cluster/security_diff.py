"""Phase 4: Deterministic cross-cluster security & policy posture comparison.

Pure stdlib, read-only, deeply immutable. Never accesses or exposes Secret values.
Never claims parity when security_policies section is unsupported or failed.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.cross_cluster.comparator import DriftCategory, DriftFinding, DriftSeverity, MissingEvidenceRecord
from app.cross_cluster.contracts import (
    FAILURE_STATUSES,
    ClusterSnapshot,
    CollectionStatus,
    SecurityPolicySummary,
)

DANGEROUS_CAPABILITIES: frozenset[str] = frozenset(
    {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "NET_RAW", "SYS_MODULE"}
)


@dataclass(frozen=True, slots=True)
class SecurityComparisonResult:
    findings: tuple[DriftFinding, ...]
    missing_evidence: tuple[MissingEvidenceRecord, ...]


def _group_policies(
    items: tuple[SecurityPolicySummary, ...],
) -> dict[str, SecurityPolicySummary]:
    return {
        f"{p.policy_kind}/{p.identity.namespace}/{p.identity.name}": p
        for p in items
    }


def compare_security_policies(
    snap_a: ClusterSnapshot,
    snap_b: ClusterSnapshot,
) -> SecurityComparisonResult:
    """Compare ServiceAccount, NetworkPolicy, metadata flags, and dangerous container capabilities."""
    findings: list[DriftFinding] = []
    missing: list[MissingEvidenceRecord] = []

    for snap in (snap_a, snap_b):
        for m in snap.manifest:
            if m.section == "security_policies" and (
                m.status in FAILURE_STATUSES
                or m.status == CollectionStatus.UNSUPPORTED_OPERATION
                or m.status == CollectionStatus.PARTIAL
            ):
                missing.append(
                    MissingEvidenceRecord(
                        cluster_id=snap.cluster_id,
                        section="security_policies",
                        reason=m.error_summary or m.status.value,
                        status=m.status.value,
                    )
                )

    pol_a = _group_policies(snap_a.security_policies)
    pol_b = _group_policies(snap_b.security_policies)
    for key in sorted(set(pol_a) | set(pol_b)):
        pa = pol_a.get(key)
        pb = pol_b.get(key)
        if pa is None or pb is None:
            present = pa or pb
            findings.append(
                DriftFinding(
                    category=DriftCategory.SECURITY_CONTEXT,
                    severity=DriftSeverity.CRITICAL,
                    field_path=f"security_policy.{key}.presence",
                    workload_key=present.identity.workload_key if present else None,
                    cluster_a_value="present" if pa else "absent",
                    cluster_b_value="present" if pb else "absent",
                    evidence_ids_a=(pa.provenance.evidence_id,) if pa else (),
                    evidence_ids_b=(pb.provenance.evidence_id,) if pb else (),
                )
            )
            continue

        ev_a = (pa.provenance.evidence_id,)
        ev_b = (pb.provenance.evidence_id,)
        if pa.service_account_name != pb.service_account_name:
            uses_default = "default" in (pa.service_account_name, pb.service_account_name)
            findings.append(
                DriftFinding(
                    category=DriftCategory.SECURITY_CONTEXT,
                    severity=DriftSeverity.CRITICAL if uses_default else DriftSeverity.WARNING,
                    field_path=f"security_policy.{key}.service_account_name",
                    workload_key=pa.identity.workload_key,
                    cluster_a_value=pa.service_account_name,
                    cluster_b_value=pb.service_account_name,
                    evidence_ids_a=ev_a,
                    evidence_ids_b=ev_b,
                    note="One cluster uses the default ServiceAccount." if uses_default else None,
                )
            )
        if pa.has_network_policy != pb.has_network_policy:
            findings.append(
                DriftFinding(
                    category=DriftCategory.SECURITY_CONTEXT,
                    severity=DriftSeverity.CRITICAL,
                    field_path=f"security_policy.{key}.has_network_policy",
                    workload_key=pa.identity.workload_key,
                    cluster_a_value=None if pa.has_network_policy is None else str(pa.has_network_policy),
                    cluster_b_value=None if pb.has_network_policy is None else str(pb.has_network_policy),
                    evidence_ids_a=ev_a,
                    evidence_ids_b=ev_b,
                )
            )
        if pa.metadata_flags != pb.metadata_flags:
            findings.append(
                DriftFinding(
                    category=DriftCategory.SECURITY_CONTEXT,
                    severity=DriftSeverity.WARNING,
                    field_path=f"security_policy.{key}.metadata_flags",
                    workload_key=pa.identity.workload_key,
                    cluster_a_value=",".join(f"{k}={v}" for k, v in pa.metadata_flags),
                    cluster_b_value=",".join(f"{k}={v}" for k, v in pb.metadata_flags),
                    evidence_ids_a=ev_a,
                    evidence_ids_b=ev_b,
                )
            )

    # Highlight dangerous Linux capabilities added on either side.
    for snap in (snap_a, snap_b):
        for w in snap.workloads:
            for c in w.containers:
                risky = sorted(cap for cap in c.capabilities_add if cap.upper() in DANGEROUS_CAPABILITIES)
                if risky:
                    is_a = snap.cluster_id == snap_a.cluster_id
                    findings.append(
                        DriftFinding(
                            category=DriftCategory.SECURITY_CONTEXT,
                            severity=DriftSeverity.CRITICAL,
                            field_path=f"container.{c.name}.dangerous_capabilities",
                            workload_key=w.identity.workload_key,
                            cluster_a_value=",".join(risky) if is_a else None,
                            cluster_b_value=",".join(risky) if not is_a else None,
                            evidence_ids_a=(w.provenance.evidence_id,) if is_a else (),
                            evidence_ids_b=(w.provenance.evidence_id,) if not is_a else (),
                            note=f"Dangerous capabilities present in cluster {snap.cluster_id}",
                        )
                    )

    return SecurityComparisonResult(
        findings=tuple(findings),
        missing_evidence=tuple(missing),
    )
