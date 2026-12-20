"""Batch 5 PostgreSQL-first incident retrieval contract tests."""

from pathlib import Path

from app.langgraph.schemas import RelatedIncidentReference


def test_related_incident_reference_schema_defaults():
    ref = RelatedIncidentReference(
        incident_id="00000000-0000-0000-0000-000000000001",
        title="Pod CrashLoopBackOff",
    )
    assert ref.lifecycle_status == "open"
    assert ref.verification_status == "pending"
    assert ref.knowledge_tier == "historical_only"
    assert ref.knowledge_status == "not_eligible"
    assert ref.rca_provenance == "llm_classified"
    assert ref.is_retracted is False


def test_retrieval_wired_inside_rca_response_not_retrieve_context():
    src = Path("app/langgraph/graph.py").read_text()
    rca_start = src.find("async def rca_response(")
    assert rca_start != -1
    rca_body = src[rca_start : rca_start + 12000]
    assert "retrieve_related_incidents(" in rca_body
    assert rca_body.count("llm.ainvoke(") == 1
