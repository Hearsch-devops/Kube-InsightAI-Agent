from typing import Annotated, Literal

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages
from typing_extensions import TypedDict

from app.langgraph.schemas import (
    EvidenceItem,
    FindingAssessment,
    InvestigationPlan,
    StructuredIntent,
    ExplainableRcaPayload,
    VerifiedFinding,
)


class AgentState(TypedDict, total=False):
    """Shared state passed between LangGraph nodes."""

    messages: Annotated[list[BaseMessage], add_messages]

    # Authenticated multi-cluster routing context.
    cluster_id: str
    user_id: int
    user_role: str
    allowed_cluster_ids: list[str]

    question: str
    analysis: str
    structured_intent: StructuredIntent
    investigation_plan: InvestigationPlan
    evidence_items: list[EvidenceItem]
    finding_assessment: FindingAssessment
    verified_findings: list[VerifiedFinding]
    explainable_rca: ExplainableRcaPayload
    related_incidents: list[dict]
    incident_retrieval_status: str
    route: Literal["kubernetes", "mcp", "general", "remediation"]

    remediation_proposal: dict

    requested_pod: str
    requested_namespace: str

    investigation_intent: bool
    ownership_intent: bool
    
    context: dict | str
    sources: list[str]

    answer: str
    error: str
    error_message: str