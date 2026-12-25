"""Structured evidence, finding, conflict, and consolidated RCA contracts."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|bearer)(\s*[=:]\s*(?:bearer\s+)?)([^\s\"',;}]+)"),
    re.compile(r"(postgresql(?:\+psycopg)?://[^:@/\s]+:)[^@/\s]+@"),
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def redact_sensitive_text(text: str, *, max_chars: int = 2000) -> str:
    """Redact passwords, tokens, private keys, and DB URL credentials before LLM/output."""
    if not text:
        return ""
    safe = str(text)
    safe = _SECRET_PATTERNS[0].sub("[REDACTED_PRIVATE_KEY]", safe)
    safe = _SECRET_PATTERNS[1].sub(r"\1\2[REDACTED]", safe)
    safe = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]@", safe)
    if len(safe) > max_chars:
        return safe[: max_chars - 15] + "...[TRUNCATED]"
    return safe


def fence_untrusted_text(text: str, *, source: str = "kubernetes", max_chars: int = 2000) -> str:
    """Redact secrets and fence untrusted K8s metadata/logs against prompt injection."""
    safe_src = re.sub(r"[^a-zA-Z0-9_.:-]", "_", str(source or "kubernetes"))[:64]
    cleaned = redact_sensitive_text(text, max_chars=max_chars)
    cleaned = re.sub(r"(?i)</?\s*untrusted_k8s_data\b[^>]*>", "[FENCE_ESCAPED]", cleaned)
    return f'<untrusted_k8s_data source="{safe_src}">{cleaned}</untrusted_k8s_data>'


class EvidenceKind(str, Enum):
    OBSERVED_FACT = "observed_fact"
    DERIVED_FINDING = "derived_finding"
    LLM_INTERPRETATION = "llm_interpretation"
    HYPOTHESIS = "hypothesis"


class SpecialistStatus(str, Enum):
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class InvestigationRequest:
    cluster_id: str
    namespace: str
    workload: str
    incident_type: str = "general"
    symptom_codes: tuple[str, ...] = ()
    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    requested_specialists: tuple[str, ...] | None = None
    context: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.cluster_id or not str(self.cluster_id).strip():
            raise ValueError("cluster_id is required; silent fallback to local cluster is prohibited.")
        if not self.namespace or not str(self.namespace).strip():
            raise ValueError("namespace is required.")
        if not self.workload or not str(self.workload).strip():
            raise ValueError("workload is required.")


@dataclass(frozen=True)
class SpecialistFinding:
    finding_id: str
    specialist_id: str
    cluster_id: str
    namespace: str
    resource_identity: str
    category: str
    severity: str
    description: str
    evidence_kind: EvidenceKind
    supporting_evidence_refs: tuple[str, ...]
    evidence_source: str
    observation_timestamp: str
    evidence_freshness: str
    confidence: float
    limitations: str = ""
    recommended_next_step: str = ""
    claim_key: str = ""
    claim_polarity: str = ""  # "healthy" | "degraded" | ""
    # Stage B1 canonical evidence fields (optional/defaulted for backwards compatibility)
    resource_kind: str = ""
    resource_name: str = ""
    resource_uid: str | None = None
    mcp_operation: str | None = None
    correlation_id: str = ""
    observed_facts: tuple[str, ...] = ()
    hypothesis: str | None = None
    contradictory_evidence_refs: tuple[str, ...] = ()
    missing_evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence must be within [0.0, 1.0], got {self.confidence}")
        # Never allow an unsupported hypothesis to be marked high-confidence established fact.
        if self.evidence_kind == EvidenceKind.HYPOTHESIS and not self.supporting_evidence_refs:
            object.__setattr__(self, "confidence", min(self.confidence, 0.4))
        object.__setattr__(self, "description", redact_sensitive_text(self.description))
        object.__setattr__(self, "limitations", redact_sensitive_text(self.limitations, max_chars=500))


@dataclass(frozen=True)
class SpecialistExecutionRecord:
    specialist_id: str
    status: SpecialistStatus
    attempts: int
    duration_ms: int
    llm_calls_used: int
    evidence_items_collected: int
    error_message: str = ""


@dataclass(frozen=True)
class ConflictRecord:
    claim_key: str
    resource_identity: str
    finding_ids: tuple[str, ...]
    specialists: tuple[str, ...]
    summary: str
    resolution_status: str  # "unresolved" | "resolved_by_evidence"
    confidence_penalty: float


@dataclass(frozen=True)
class ConsolidatedInvestigationResult:
    correlation_id: str
    cluster_id: str
    namespace: str
    workload: str
    incident_summary: str
    confirmed_symptoms: tuple[str, ...]
    specialist_executions: tuple[SpecialistExecutionRecord, ...]
    findings: tuple[SpecialistFinding, ...]
    conflicts: tuple[ConflictRecord, ...]
    evidence_correlations: tuple[str, ...]
    probable_root_cause: str
    probable_root_cause_kind: EvidenceKind
    alternative_hypotheses: tuple[str, ...]
    confidence: float
    confidence_justification: str
    missing_evidence: tuple[str, ...]
    recommended_actions: tuple[str, ...]
    human_verification_required: bool
    incomplete_evidence: bool
    llm_calls_used: int
    evidence_items_collected: int
    duration_ms: int
    historical_context: tuple[dict[str, Any], ...] = ()
    predictive_risks: tuple[dict[str, Any], ...] = ()
