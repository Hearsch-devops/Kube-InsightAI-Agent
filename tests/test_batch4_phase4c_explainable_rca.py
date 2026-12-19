"""Batch 4 Phase 4C: Explainable RCA parser, validation, and fallback tests."""

from __future__ import annotations

from app.langgraph.evidence import build_evidence_ref_map, normalize_mcp_step_result
from app.langgraph.explainable_rca import (
    build_explainable_rca,
    extract_explainable_rca_trailer,
)
from app.langgraph.schemas import FindingConfidence, FindingStatus

CLUSTER = "11111111-1111-4111-8111-111111111111"


def _items():
    return [
        normalize_mcp_step_result(
            tool_name="get_pod_events",
            arguments={"pod_name": "api-0", "namespace": "prod"},
            cluster_id=CLUSTER,
            data=[{"reason": "OOMKilled"}],
        ),
        normalize_mcp_step_result(
            tool_name="get_pod_logs",
            arguments={"pod_name": "api-0", "namespace": "prod"},
            cluster_id=CLUSTER,
            data="DB timeout",
        ),
    ]


def test_valid_trailer_separates_buckets_and_caps_causal_confidence():
    items = _items()
    r1, r2 = list(build_evidence_ref_map(items).keys())
    raw = f"""## Root Cause Analysis
See {r1}.
```explainable_rca_json
{{
  "observations": [{{"observation_id": "O1", "description": "OOMKilled event", "evidence_refs": ["{r1}"]}}],
  "hypotheses": [
    {{
      "hypothesis_id": "H1",
      "description": "Memory limit exceeded",
      "supporting_refs": ["{r1}"],
      "contradicting_refs": [],
      "unclassified_refs": ["{r2}"]
    }},
    {{
      "hypothesis_id": "H2",
      "description": "Invalid ref check",
      "supporting_refs": ["#99:fake:Pod/x:collected"],
      "contradicting_refs": ["{r2}"]
    }}
  ],
  "alternative_explanations": ["Database overload"],
  "conclusion": "Provisional OOM hypothesis"
}}
```"""
    clean, parsed, err = extract_explainable_rca_trailer(raw)
    assert err is None
    assert "explainable_rca_json" not in clean
    rca = build_explainable_rca(answer_text=clean, evidence_items=items, parsed_trailer=parsed, parse_error=err)
    assert len(rca.observations) == 1
    assert len(rca.hypotheses) == 2
    h1, h2 = rca.hypotheses
    assert h1.status == FindingStatus.LIKELY
    assert h1.causal_confidence == FindingConfidence.LOW
    assert h1.supporting_refs == [r1]
    assert h1.unclassified_refs == [r2]
    assert h2.status == FindingStatus.CONFLICTING
    assert "#99:fake:Pod/x:collected" in rca.invalid_cited_refs


def test_malformed_and_missing_trailer_preserve_markdown():
    items = _items()
    bad = "Answer text\n```explainable_rca_json\n{bad json\n```"
    clean, parsed, err = extract_explainable_rca_trailer(bad)
    assert "Answer text" in clean
    assert parsed is None and err is not None
    rca = build_explainable_rca(answer_text=clean, evidence_items=items, parsed_trailer=parsed, parse_error=err)
    assert rca.is_provisional is True
    assert rca.hypotheses == []
    assert len(rca.observations) == 2
    assert any("unavailable or invalid" in lim for lim in rca.limitations)
