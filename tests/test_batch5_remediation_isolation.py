"""Batch 5 remediation cluster-isolation tests (pytest-compatible)."""

from pathlib import Path


def test_remediation_routes_require_cluster_authorization():
    src = Path("app/api/remediation_routes.py").read_text()
    assert "_authorize_proposal_cluster" in src
    assert "cluster_id: str | None = None" in src
    assert "proposal.cluster_id" in src
    assert "status_code=404" in src
    assert "status_code=403" in src


def test_persist_remediation_proposal_has_no_local_cluster_fallback():
    src = Path("app/api/routes.py").read_text()
    fn_start = src.find("def persist_remediation_proposal(")
    assert fn_start != -1
    fn_body = src[fn_start : fn_start + 5500]
    assert "Authorized cluster_id is required" in fn_body
    assert "cluster_id=target_cluster.id" in fn_body
    assert 'name == "local"' not in fn_body
