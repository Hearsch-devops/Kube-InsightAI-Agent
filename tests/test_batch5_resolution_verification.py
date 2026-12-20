"""Batch 5 independent resolution verification tests."""

from pathlib import Path


def test_verification_service_uses_read_only_mcp_router_and_five_statuses():
    src = Path("app/services/resolution_verification.py").read_text()
    assert "route_mcp_operation" in src
    for status in (
        "symptom_absent",
        "symptom_persists",
        "evidence_unavailable",
        "not_applicable",
        "unsupported",
    ):
        assert status in src
    assert "min_clean_runs: int = 2" in src or "min_clean_runs=2" in src
    assert "min_interval_seconds: int = 120" in src or "min_interval_seconds=120" in src
