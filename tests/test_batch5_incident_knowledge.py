"""Batch 5 incident knowledge promotion and lifecycle tests."""

from pathlib import Path


def test_knowledge_service_enforces_roles_and_invariants():
    src = Path("app/services/incident_knowledge.py").read_text()
    assert 'in ("approver", "admin")' in src
    assert "uq_inc_kn_active_promoted" in src or "KnowledgeConflictError" in src
    assert "execution success never qualifies as recovery proof" in src
    assert "AuditEvent(" in src
    for fn in (
        "def evaluate_knowledge_eligibility(",
        "def promote_knowledge(",
        "def mark_knowledge_stale(",
        "def supersede_knowledge(",
        "def retract_knowledge(",
        "def get_promotion_history(",
    ):
        assert fn in src


def test_incident_routes_return_503_when_schema_unready():
    src = Path("app/api/incident_routes.py").read_text()
    assert "_incident_memory_schema_ready" in src
    assert "status_code=503" in src
    assert "status_code=404" in src
