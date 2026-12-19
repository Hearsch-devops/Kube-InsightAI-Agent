"""Batch 3 Phase 3E: Evidence-grounded RCA and deterministic finding verification tests.

Deterministic fixtures and mocks only — zero live Kubernetes, DB, Chroma, or LLM calls.
"""

from __future__ import annotations

from app.langgraph.evidence import (
    build_evidence_ref_map,
    extract_claimed_evidence_refs,
    format_untrusted_evidence_block,
    normalize_legacy_context,
    normalize_mcp_step_result,
    support_classification,
    verify_finding_against_evidence,
    verify_findings_against_evidence,
)
from app.langgraph.schemas import FindingConfidence, FindingStatus, VerifiedFinding

CLUSTER_A = "11111111-1111-4111-8111-111111111111"


def _make_direct_events():
    return normalize_mcp_step_result(
        tool_name="get_pod_events",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER_A,
        data=[{"reason": "OOMKilled", "message": "Container exceeded memory limit"}],
    )


def _make_direct_logs():
    return normalize_mcp_step_result(
        tool_name="get_pod_logs",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER_A,
        data="FATAL: java.lang.OutOfMemoryError",
    )


def test_1_directly_supported_root_cause_finding():
    events = _make_direct_events()
    ref_map = build_evidence_ref_map([events])
    ref = next(iter(ref_map))

    # Explicit semantic verification enabled -> CONFIRMED / SUPPORTED / HIGH
    finding = verify_finding_against_evidence(
        finding_id="F1",
        description="Container api-0 crashed due to OOMKilled.",
        evidence_items=[events],
        supporting_refs=[ref],
        is_causal_claim=True,
        semantic_verification_performed=True,
    )
    assert isinstance(finding, VerifiedFinding)
    assert finding.status == FindingStatus.CONFIRMED
    assert support_classification(finding.status) == "SUPPORTED"
    assert finding.confidence == FindingConfidence.HIGH
    assert finding.supporting_evidence == [ref]
    assert finding.contradicting_evidence == []
    assert finding.unresolved_requirements == []

    # Default (semantic_verification_performed=False) -> capped at LIKELY / LOW
    unverified = verify_finding_against_evidence(
        finding_id="F1-unverified",
        description="Memory pressure caused application failure.",
        evidence_items=[events],
        supporting_refs=[ref],
        is_causal_claim=True,
    )
    assert unverified.status == FindingStatus.LIKELY
    assert support_classification(unverified.status) == "PARTIALLY_SUPPORTED"
    assert unverified.confidence == FindingConfidence.LOW
    assert unverified.verification_scope == "reference_validation_only"
    assert unverified.semantic_verification_performed is False


def test_2_partially_supported_finding_with_missing_companion():
    events = _make_direct_events()
    missing_logs = normalize_mcp_step_result(
        tool_name="get_pod_logs",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER_A,
        error="timeout",
    )
    ref_map = build_evidence_ref_map([events, missing_logs])
    event_ref = next(r for r in ref_map if "get_pod_events" in r)

    finding = verify_finding_against_evidence(
        finding_id="F2",
        description="Container api-0 likely hit OOMKilled.",
        evidence_items=[events, missing_logs],
        supporting_refs=[event_ref],
        is_causal_claim=True,
    )
    assert finding.status == FindingStatus.LIKELY
    assert support_classification(finding.status) == "PARTIALLY_SUPPORTED"
    assert finding.confidence == FindingConfidence.LOW
    assert finding.verification_scope == "reference_validation_only"
    assert finding.semantic_verification_performed is False
    assert any("get_pod_logs" in r for r in finding.unresolved_requirements)
    assert any("semantic entailment" in r for r in finding.unresolved_requirements)

    # When semantic verification is explicitly asserted -> MEDIUM confidence
    verified = verify_finding_against_evidence(
        finding_id="F2-verified",
        description="Container api-0 likely hit OOMKilled.",
        evidence_items=[events, missing_logs],
        supporting_refs=[event_ref],
        is_causal_claim=True,
        semantic_verification_performed=True,
    )
    assert verified.status == FindingStatus.LIKELY
    assert verified.confidence == FindingConfidence.MEDIUM
    assert len(verified.unresolved_requirements) == 1


def test_3_contradicted_finding_by_collected_evidence():
    events = _make_direct_events()
    logs = _make_direct_logs()
    refs = list(build_evidence_ref_map([events, logs]).keys())

    finding = verify_finding_against_evidence(
        finding_id="F3",
        description="Crash caused by DNS failure.",
        evidence_items=[events, logs],
        supporting_refs=[refs[0]],
        contradicting_refs=[refs[1]],
        is_causal_claim=True,
    )
    assert finding.status == FindingStatus.CONFLICTING
    assert support_classification(finding.status) == "CONTRADICTED"
    assert finding.confidence == FindingConfidence.LOW
    assert finding.contradicting_evidence == [refs[1]]


def test_4_insufficient_evidence_finding():
    finding = verify_finding_against_evidence(
        finding_id="F4",
        description="Kernel panic caused pod eviction.",
        evidence_items=[],
        supporting_refs=[],
        is_causal_claim=True,
    )
    assert finding.status == FindingStatus.UNSUPPORTED
    assert support_classification(finding.status) == "INSUFFICIENT"
    assert finding.confidence == FindingConfidence.LOW
    assert finding.supporting_evidence == []


def test_5_empty_diagnostic_results_not_proof_of_health():
    empty_events = normalize_mcp_step_result(
        tool_name="get_pod_events",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER_A,
        data=[],
    )
    ref = next(iter(build_evidence_ref_map([empty_events]).keys()))

    finding = verify_finding_against_evidence(
        finding_id="F5",
        description="Pod is completely healthy.",
        evidence_items=[empty_events],
        supporting_refs=[ref],
    )
    assert finding.status == FindingStatus.INCOMPLETE
    assert support_classification(finding.status) == "INSUFFICIENT"
    assert finding.supporting_evidence == []
    assert any("cannot support" in msg for msg in finding.unresolved_requirements)


def test_6_failed_and_skipped_mcp_operations():
    err = normalize_mcp_step_result(
        tool_name="get_pod_logs",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER_A,
        error="RBAC denied",
    )
    skipped = normalize_mcp_step_result(
        tool_name="get_pod_scheduling_details",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER_A,
        skipped_reason="Namespace omitted",
    )
    refs = list(build_evidence_ref_map([err, skipped]).keys())

    finding = verify_finding_against_evidence(
        finding_id="F6",
        description="No application errors exist.",
        evidence_items=[err, skipped],
        supporting_refs=refs,
    )
    assert finding.status == FindingStatus.INCOMPLETE
    assert support_classification(finding.status) == "INSUFFICIENT"
    assert finding.supporting_evidence == []
    assert finding.confidence == FindingConfidence.LOW


def test_7_conflicting_evidence_never_yields_confirmed():
    events = _make_direct_events()
    logs = _make_direct_logs()
    refs = list(build_evidence_ref_map([events, logs]).keys())

    finding = verify_finding_against_evidence(
        finding_id="F7",
        description="Conflicting root-cause hypothesis.",
        evidence_items=[events, logs],
        supporting_refs=[refs[0]],
        contradicting_refs=[refs[1]],
    )
    assert finding.status == FindingStatus.CONFLICTING
    assert finding.status != FindingStatus.CONFIRMED


def test_8_invalid_or_fabricated_evidence_references_rejected():
    events = _make_direct_events()
    fake_ref = "#99:fake_tool:Pod/ghost:collected"

    finding = verify_finding_against_evidence(
        finding_id="F8",
        description="Fabricated reference test.",
        evidence_items=[events],
        supporting_refs=[fake_ref],
        contradicting_refs=["#42:nonexistent:ns:collected"],
    )
    assert fake_ref not in finding.supporting_evidence
    assert "#42:nonexistent:ns:collected" not in finding.contradicting_evidence
    assert finding.status == FindingStatus.INCOMPLETE
    assert any(fake_ref in msg for msg in finding.unresolved_requirements)


def test_9_unsupported_causal_claim_and_ownership_only():
    owner = normalize_mcp_step_result(
        tool_name="get_pod_owner",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER_A,
        data={"owner": "ReplicaSet/api-123"},
    )
    pod_list = normalize_mcp_step_result(
        tool_name="list_pods",
        arguments={"namespace": "prod"},
        cluster_id=CLUSTER_A,
        data=[{"name": "api-0", "phase": "Pending"}],
    )
    refs = list(build_evidence_ref_map([owner, pod_list]).keys())

    ownership_finding = verify_finding_against_evidence(
        finding_id="F9a",
        description="ReplicaSet caused the crash.",
        evidence_items=[owner],
        supporting_refs=[refs[0]],
        is_causal_claim=True,
    )
    assert ownership_finding.status == FindingStatus.LIKELY
    assert ownership_finding.confidence == FindingConfidence.LOW
    assert any("ownership alone" in m for m in ownership_finding.unresolved_requirements)

    indirect_causal = verify_finding_against_evidence(
        finding_id="F9b",
        description="Node pressure caused Pending state.",
        evidence_items=[owner, pod_list],
        supporting_refs=[refs[1]],
        is_causal_claim=True,
    )
    assert indirect_causal.status == FindingStatus.LIKELY
    assert indirect_causal.confidence == FindingConfidence.LOW
    assert any("direct diagnostic evidence" in m for m in indirect_causal.unresolved_requirements)


def test_10_multiple_findings_referencing_different_evidence_items():
    events = _make_direct_events()
    logs = _make_direct_logs()
    refs = list(build_evidence_ref_map([events, logs]).keys())

    results = verify_findings_against_evidence(
        [
            {
                "finding_id": "F10a",
                "description": "OOMKilled event observed.",
                "supporting_refs": [refs[0]],
            },
            {
                "finding_id": "F10b",
                "description": "Java OutOfMemoryError logged.",
                "supporting_refs": [refs[1]],
            },
        ],
        [events, logs],
    )
    assert len(results) == 2
    assert results[0].finding_id == "F10a"
    assert results[0].supporting_evidence == [refs[0]]
    assert results[1].finding_id == "F10b"
    assert results[1].supporting_evidence == [refs[1]]


def test_11_legacy_rca_compatibility_and_ref_extraction():
    legacy_items = normalize_legacy_context(
        "Pod api-0 restarted due to exit code 137",
        cluster_id=CLUSTER_A,
        namespace="prod",
    )
    assert len(legacy_items) == 1
    block = format_untrusted_evidence_block(legacy_items)
    assert '"evidence_ref":' in block

    extracted = extract_claimed_evidence_refs(
        "Observed #1:get_pod_events:Pod/api-0:collected and invalid #99:ghost:x:collected."
    )
    assert extracted == [
        "#1:get_pod_events:Pod/api-0:collected",
        "#99:ghost:x:collected",
    ]


def test_12_remediation_topology_unchanged_static():
    import ast
    from pathlib import Path

    src = Path("app/langgraph/graph.py").read_text(encoding="utf-8")
    tree = ast.parse(src)

    # Confirm rca terminates at END and never edges to remediation.
    rca_targets = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_edge"
            and len(node.args) == 2
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "rca"
        ):
            target = node.args[1]
            rca_targets.append(ast.unparse(target))

    assert rca_targets == ["END"]


def test_13_unclassified_prose_refs_not_promoted_to_supporting():
    events = _make_direct_events()
    ref = next(iter(build_evidence_ref_map([events]).keys()))
    finding = verify_finding_against_evidence(
        finding_id="F13",
        description="Provisional conclusion.",
        evidence_items=[events],
        supporting_refs=[],
        cited_refs=[ref, "#99:ghost:Pod/x:collected"],
        is_causal_claim=True,
    )
    assert finding.supporting_evidence == []
    assert finding.cited_evidence == [ref]
    assert finding.status == FindingStatus.INCOMPLETE
    assert finding.confidence == FindingConfidence.LOW
    assert finding.semantic_verification_performed is False
