"""Typed Pydantic v2 schemas for Batch 3 structured intent, planning, and evidence.

Phase 3A introduces these models as standalone, additive data structures.
They are intentionally not wired into app/langgraph/state.py or graph.py yet.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class IntentCategory(str, Enum):
    """Supported high-level intent categories for Kube-InsightAI queries."""

    TROUBLESHOOT = "troubleshoot"
    METRICS = "metrics"
    LOGS = "logs"
    EVENTS = "events"
    SCHEDULING = "scheduling"
    NETWORKING = "networking"
    RESOURCE_LOOKUP = "resource_lookup"
    MULTI_CLUSTER = "multi_cluster"
    FOLLOW_UP = "follow_up"
    GENERAL = "general"
    REMEDIATION = "remediation"
    AMBIGUOUS = "ambiguous"


class EvidenceStatus(str, Enum):
    """Collection outcome for a single evidence item."""

    COLLECTED = "collected"
    EMPTY = "empty"
    ERROR = "error"
    SKIPPED = "skipped"


class FindingStatus(str, Enum):
    """Categorical epistemic status for a finding (no arbitrary numeric scores)."""

    CONFIRMED = "confirmed"
    LIKELY = "likely"
    INCOMPLETE = "incomplete"
    CONFLICTING = "conflicting"
    UNSUPPORTED = "unsupported"


class FindingConfidence(str, Enum):
    """Categorical confidence level derived deterministically from evidence quality."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class _StrictModel(BaseModel):
    """Shared strict base configuration preventing unexpected fields."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class StructuredIntent(_StrictModel):
    """Structured interpretation of a user question."""

    category: IntentCategory = Field(
        ...,
        description="Classified operational or informational intent category.",
    )
    target_kind: str | None = Field(
        default=None,
        description="Target Kubernetes resource kind (e.g., Pod, Deployment, Node).",
    )
    target_name: str | None = Field(
        default=None,
        description="Target Kubernetes resource name, when explicitly identified.",
    )
    namespace: str | None = Field(
        default=None,
        description="Target Kubernetes namespace, when specified.",
    )
    time_window: str | None = Field(
        default=None,
        description="Normalized or raw requested time window for logs/events.",
    )
    needs_rca: bool = Field(
        default=False,
        description="Whether the query requires root-cause synthesis after tool calls.",
    )
    ambiguity_reason: str | None = Field(
        default=None,
        description="Reason the query is ambiguous or incomplete, if applicable.",
    )


class InvestigationStep(_StrictModel):
    """A single planned read-only MCP operation (data structure only)."""

    operation: str = Field(
        ...,
        min_length=1,
        description="Approved MCP operation name to invoke.",
    )
    arguments: dict[str, Any] = Field(
        default_factory=dict,
        description="Keyword arguments for the MCP operation.",
    )
    rationale: str | None = Field(
        default=None,
        description="Brief reason this step supports the investigation objective.",
    )

    @field_validator("operation")
    @classmethod
    def _validate_operation_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("operation must be a non-empty identifier without whitespace")
        return cleaned


class InvestigationPlan(_StrictModel):
    """Structured investigation plan bound to explicit cluster/namespace context."""

    objective: str = Field(
        ...,
        min_length=1,
        description="Concise objective describing what the investigation seeks to determine.",
    )
    cluster_id: str | None = Field(
        default=None,
        description="Explicit authenticated cluster identifier for this plan.",
    )
    namespace: str | None = Field(
        default=None,
        description="Scoped namespace for the investigation, when applicable.",
    )
    target_resources: list[str] = Field(
        default_factory=list,
        description="Kubernetes resources targeted by the investigation.",
    )
    steps: list[InvestigationStep] = Field(
        default_factory=list,
        description="Ordered sequence of planned MCP investigation steps.",
    )
    constraints: dict[str, Any] = Field(
        default_factory=dict,
        description="Execution constraints such as max_steps or time_window.",
    )
    expected_output: str | None = Field(
        default=None,
        description="Expected form of the final investigation synthesis.",
    )


class EvidenceItem(_StrictModel):
    """Normalized evidence record preserving cluster, namespace, and tool provenance."""

    source: str = Field(
        ...,
        min_length=1,
        description="Evidence origin category (e.g., mcp_tool, rag_doc, user_prompt).",
    )
    tool_name: str | None = Field(
        default=None,
        description="MCP tool or retrieval component that produced the evidence.",
    )
    cluster_id: str | None = Field(
        default=None,
        description="Cluster identifier where the observation originated.",
    )
    namespace: str | None = Field(
        default=None,
        description="Namespace associated with the observed resource.",
    )
    resource_id: str | None = Field(
        default=None,
        description="Observed Kubernetes resource identifier (e.g., Pod/api-0).",
    )
    observed_at: str | None = Field(
        default=None,
        description="UTC ISO-8601 observation timestamp when available.",
    )
    summary: str = Field(
        ...,
        description="Concise factual summary of the collected observation.",
    )
    status: EvidenceStatus = Field(
        ...,
        description="Outcome status of collecting this evidence item.",
    )
    error_detail: str | None = Field(
        default=None,
        description="Sanitized error message when status is error or skipped.",
    )
    relevance: str | None = Field(
        default=None,
        description="Why this evidence matters to the investigation objective.",
    )


class FindingAssessment(_StrictModel):
    """Categorical assessment of a conclusion backed by tracked evidence references."""

    status: FindingStatus = Field(
        ...,
        description="Categorical certainty level for the finding.",
    )
    summary: str = Field(
        ...,
        min_length=1,
        description="Concise statement of the finding or gap.",
    )
    supporting_evidence: list[str] = Field(
        default_factory=list,
        description="Identifiers or descriptions of evidence supporting this finding.",
    )
    missing_evidence: list[str] = Field(
        default_factory=list,
        description="Required evidence that was unavailable or incomplete.",
    )
    conflicting_evidence: list[str] = Field(
        default_factory=list,
        description="Evidence items that contradict this finding.",
    )


class VerifiedFinding(_StrictModel):
    """Traceable RCA finding verified deterministically against normalized EvidenceItem refs.

    Reuses ``FindingStatus`` as the single authoritative epistemic status enum:
    - ``CONFIRMED``   -> SUPPORTED
    - ``LIKELY``      -> PARTIALLY_SUPPORTED
    - ``CONFLICTING`` -> CONTRADICTED
    - ``INCOMPLETE`` / ``UNSUPPORTED`` -> INSUFFICIENT
    """

    finding_id: str = Field(
        ...,
        min_length=1,
        description="Stable identifier for this finding within an investigation.",
    )
    description: str = Field(
        ...,
        min_length=1,
        description="Statement of the proposed root-cause finding or observation.",
    )
    supporting_evidence: list[str] = Field(
        default_factory=list,
        description="Validated references resolving to collected EvidenceItem records.",
    )
    contradicting_evidence: list[str] = Field(
        default_factory=list,
        description="Validated references resolving to contradicting EvidenceItem records.",
    )
    status: FindingStatus = Field(
        ...,
        description="Authoritative deterministic epistemic status for this finding.",
    )
    confidence: FindingConfidence = Field(
        ...,
        description="Categorical confidence derived strictly from evidence quality.",
    )
    unresolved_requirements: list[str] = Field(
        default_factory=list,
        description="Missing, empty, failed, skipped, invalid, or causal gaps blocking certainty.",
    )
    is_causal_claim: bool = Field(
        default=False,
        description="Whether this finding asserts a causal root cause rather than a symptom/observation.",
    )
    cited_evidence: list[str] = Field(
        default_factory=list,
        description="Valid evidence references extracted from prose without explicit supporting/contradicting labels.",
    )
    verification_scope: str = Field(
        default="reference_validation_only",
        description="Scope of deterministic verification performed (never claims semantic entailment unless verified).",
    )
    semantic_verification_performed: bool = Field(
        default=False,
        description="True only when an approved independent semantic verifier evaluated claim vs. evidence payload.",
    )
    evidence_notes: str | None = Field(
        default=None,
        description="Brief deterministic explanation of why the status and confidence were assigned.",
    )


class TimelineStatus(str, Enum):
    """Execution status values for Investigation Timeline stages and events."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    EMPTY = "empty"
    SKIPPED = "skipped"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"


class TimelineEvent(_StrictModel):
    """Single chronological event in a Kube-InsightAI investigation timeline."""

    event_id: str = Field(..., min_length=1)
    sequence: int = Field(..., ge=1)
    stage: str = Field(..., min_length=1)
    event_type: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    status: TimelineStatus
    operation: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    observed_at: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    duration_ms: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class InvestigationTimeline(_StrictModel):
    """Structured read-only view of an investigation's actual execution progression."""

    investigation_id: str | None = None
    cluster_id: str | None = None
    namespace: str | None = None
    status: TimelineStatus
    planned_operations: list[str] = Field(default_factory=list)
    executed_operations: list[str] = Field(default_factory=list)
    events: list[TimelineEvent] = Field(default_factory=list)
    started_at: str | None = None
    completed_at: str | None = None
    limitations: list[str] = Field(default_factory=list)


class RcaObservation(_StrictModel):
    """Evidence-grounded factual observation (distinct from causal hypotheses)."""

    observation_id: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    evidence_refs: list[str] = Field(default_factory=list)
    resource_id: str | None = None
    namespace: str | None = None
    source: str | None = None
    status: EvidenceStatus = EvidenceStatus.COLLECTED
    notes: str | None = None


class RcaHypothesis(_StrictModel):
    """Structured root-cause hypothesis with separated citation buckets and dual confidence."""

    hypothesis_id: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    supporting_refs: list[str] = Field(default_factory=list)
    contradicting_refs: list[str] = Field(default_factory=list)
    unclassified_refs: list[str] = Field(default_factory=list)
    alternative_explanations: list[str] = Field(default_factory=list)
    unresolved_requirements: list[str] = Field(default_factory=list)
    status: FindingStatus = FindingStatus.LIKELY
    collection_confidence: FindingConfidence = FindingConfidence.LOW
    causal_confidence: FindingConfidence = FindingConfidence.LOW
    confidence_justification: str = ""
    verification_scope: str = "reference_validation_only"
    is_provisional: bool = True


class ExplainableRcaPayload(_StrictModel):
    """Additive structured RCA view separating observations, hypotheses, and limitations."""

    investigation_id: str | None = None
    cluster_id: str | None = None
    namespace: str | None = None
    observations: list[RcaObservation] = Field(default_factory=list)
    hypotheses: list[RcaHypothesis] = Field(default_factory=list)
    alternative_explanations: list[str] = Field(default_factory=list)
    unresolved_requirements: list[str] = Field(default_factory=list)
    unreferenced_evidence_refs: list[str] = Field(default_factory=list)
    invalid_cited_refs: list[str] = Field(default_factory=list)
    conclusion: str | None = None
    confidence_explanation: str | None = None
    limitations: list[str] = Field(default_factory=list)
    is_provisional: bool = True


class InvestigationTrace(_StrictModel):
    """Thin deterministic link index connecting all stages without duplicating evidence text."""

    investigation_id: str | None = None
    context: dict[str, Any] = Field(default_factory=dict)
    stage_status: dict[str, str] = Field(default_factory=dict)
    links: dict[str, Any] = Field(default_factory=dict)
    verification_ledger: list[dict[str, Any]] = Field(default_factory=list)
    unreferenced_evidence_refs: list[str] = Field(default_factory=list)
    valid_cited_refs: list[str] = Field(default_factory=list)
    invalid_cited_refs: list[str] = Field(default_factory=list)
    is_provisional: bool = True



class RelatedIncidentReference(_StrictModel):
    """Sanitized same-cluster historical incident reference returned with RCA."""

    incident_id: str = Field(..., min_length=1)
    title: str = ""
    lifecycle_status: str = "open"
    verification_status: str = "pending"
    knowledge_tier: str = "historical_only"
    knowledge_status: str = "not_eligible"
    rca_provenance: str = "llm_classified"
    namespace: str | None = None
    resource_kind: str | None = None
    resource_name: str | None = None
    primary_symptom: str | None = None
    occurrence_count: int = 1
    match_reason: str = "symptom_match"
    is_retracted: bool = False
    last_seen_at: str | None = None


__all__ = [
    "EvidenceItem",
    "EvidenceStatus",
    "ExplainableRcaPayload",
    "FindingAssessment",
    "FindingConfidence",
    "FindingStatus",
    "IntentCategory",
    "InvestigationPlan",
    "InvestigationStep",
    "InvestigationTimeline",
    "InvestigationTrace",
    "RcaHypothesis",
    "RcaObservation",
    "RelatedIncidentReference",
    "StructuredIntent",
    "TimelineEvent",
    "TimelineStatus",
    "VerifiedFinding",
]
