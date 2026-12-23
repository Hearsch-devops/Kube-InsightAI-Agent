"""Phase A: Multi-agent specialist investigation package."""

from app.ai_evolution.multi_agent.contracts import (
    ConflictRecord,
    ConsolidatedInvestigationResult,
    EvidenceKind,
    InvestigationRequest,
    SpecialistExecutionRecord,
    SpecialistFinding,
    SpecialistStatus,
    redact_sensitive_text,
)
from app.ai_evolution.multi_agent.orchestrator import (
    InvestigationOrchestrator,
    detect_conflicts,
)
from app.ai_evolution.multi_agent.specialists import (
    BaseSpecialist,
    ConfigAndChangeSpecialist,
    KubernetesWorkloadSpecialist,
    LogsAndEventsSpecialist,
    MetricsPerformanceSpecialist,
    NetworkDependencySpecialist,
)

__all__ = [
    "BaseSpecialist",
    "ConfigAndChangeSpecialist",
    "ConflictRecord",
    "ConsolidatedInvestigationResult",
    "EvidenceKind",
    "InvestigationOrchestrator",
    "InvestigationRequest",
    "KubernetesWorkloadSpecialist",
    "LogsAndEventsSpecialist",
    "MetricsPerformanceSpecialist",
    "NetworkDependencySpecialist",
    "SpecialistExecutionRecord",
    "SpecialistFinding",
    "SpecialistStatus",
    "detect_conflicts",
    "redact_sensitive_text",
]
