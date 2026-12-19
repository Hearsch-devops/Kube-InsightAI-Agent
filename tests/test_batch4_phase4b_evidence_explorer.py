"""Batch 4 Phase 4B: Evidence Explorer tests."""

from __future__ import annotations

import json

from app.langgraph.evidence import normalize_mcp_step_result
from app.langgraph.evidence_explorer import (
    MAX_EXPLORER_ITEMS,
    build_evidence_explorer_payload,
)

CLUSTER = "11111111-1111-4111-8111-111111111111"


def test_empty_and_single_item():
    empty = build_evidence_explorer_payload({}, investigation_id="i0")
    assert empty["total_items"] == 0
    assert empty["displayed_items"] == 0
    assert empty["truncation"]["truncated"] is False

    ev = normalize_mcp_step_result(
        tool_name="get_pod_events",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER,
        data=[{"reason": "BackOff"}],
    )
    one = build_evidence_explorer_payload({"evidence_items": [ev], "cluster_id": CLUSTER}, investigation_id="i1")
    assert one["total_items"] == 1
    assert one["summary"]["collected"] == 1
    assert one["items"][0]["evidence_ref"].startswith("#1:get_pod_events:")


def test_truncation_over_50_items_and_long_summary():
    items = [
        normalize_mcp_step_result(
            tool_name="get_pod_logs",
            arguments={"pod_name": f"pod-{i}", "namespace": "prod"},
            cluster_id=CLUSTER,
            data="X" * 3000,
        )
        for i in range(MAX_EXPLORER_ITEMS + 5)
    ]
    payload = build_evidence_explorer_payload({"evidence_items": items, "cluster_id": CLUSTER})
    assert payload["total_items"] == 55
    assert payload["displayed_items"] == 50
    assert payload["truncation"]["items_truncated"] is True
    assert payload["truncation"]["truncated"] is True
    assert payload["items"][0]["evidence_ref"].startswith("#1:get_pod_logs:Pod/pod-0:")


def test_error_skipped_and_redaction():
    err = normalize_mcp_step_result(
        tool_name="get_pod_logs",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER,
        error="Auth failed Bearer supersecret999",
    )
    skip = normalize_mcp_step_result(
        tool_name="get_pod_owner",
        arguments={"pod_name": "api-0", "namespace": "prod"},
        cluster_id=CLUSTER,
        skipped_reason="Skipped",
    )
    payload = build_evidence_explorer_payload({"evidence_items": [err, skip]})
    assert payload["summary"]["error"] == 1
    assert payload["summary"]["skipped"] == 1
    assert "supersecret999" not in json.dumps(payload)
