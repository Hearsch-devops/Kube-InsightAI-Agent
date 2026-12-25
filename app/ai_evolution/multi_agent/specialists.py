"""Five bounded, read-only specialist investigators reusing injected MCP/Prometheus adapters."""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from typing import Any, Callable

from app.ai_evolution.multi_agent.contracts import (
    EvidenceKind,
    InvestigationRequest,
    SpecialistFinding,
    redact_sensitive_text,
    utc_now_iso,
)

AdapterFn = Callable[[InvestigationRequest], list[dict[str, Any]]]


class BaseSpecialist(ABC):
    specialist_id: str
    supported_incident_types: frozenset[str] = frozenset({"general"})
    depends_on: tuple[str, ...] = ()

    def __init__(self, adapter: AdapterFn | None = None) -> None:
        self._adapter = adapter

    @abstractmethod
    def collect_findings(self, request: InvestigationRequest, *, max_items: int) -> tuple[list[SpecialistFinding], int]:
        """Return (findings, llm_calls_used). Never executes mutations."""

    def _build_finding(
        self,
        request: InvestigationRequest,
        *,
        category: str,
        severity: str,
        description: str,
        evidence_kind: EvidenceKind,
        evidence_source: str,
        evidence_refs: tuple[str, ...],
        confidence: float,
        freshness: str = "fresh",
        limitations: str = "",
        recommended_next_step: str = "",
        claim_key: str = "",
        claim_polarity: str = "",
        resource_kind: str = "",
        resource_name: str = "",
        resource_uid: str | None = None,
        mcp_operation: str | None = None,
        observed_facts: tuple[str, ...] = (),
        hypothesis: str | None = None,
        contradictory_evidence_refs: tuple[str, ...] = (),
        missing_evidence: tuple[str, ...] = (),
    ) -> SpecialistFinding:
        return SpecialistFinding(
            finding_id=f"fnd-{uuid.uuid4().hex[:12]}",
            specialist_id=self.specialist_id,
            cluster_id=request.cluster_id,
            namespace=request.namespace,
            resource_identity=f"{request.namespace}/{request.workload}",
            category=category,
            severity=severity,
            description=redact_sensitive_text(description),
            evidence_kind=evidence_kind,
            supporting_evidence_refs=evidence_refs,
            evidence_source=evidence_source,
            observation_timestamp=utc_now_iso(),
            evidence_freshness=freshness,
            confidence=confidence,
            limitations=limitations,
            recommended_next_step=recommended_next_step,
            claim_key=claim_key,
            claim_polarity=claim_polarity,
            resource_kind=resource_kind,
            resource_name=resource_name,
            resource_uid=resource_uid,
            mcp_operation=mcp_operation,
            correlation_id=request.correlation_id,
            observed_facts=observed_facts,
            hypothesis=hypothesis,
            contradictory_evidence_refs=contradictory_evidence_refs,
            missing_evidence=missing_evidence,
        )


def _adapt_items(
    specialist: BaseSpecialist,
    request: InvestigationRequest,
    *,
    category: str,
    default_source: str,
    max_items: int,
) -> tuple[list[SpecialistFinding], int]:
    if specialist._adapter is None:
        return [], 0
    raw_items = list(specialist._adapter(request) or [])[:max_items]
    findings: list[SpecialistFinding] = []
    for idx, item in enumerate(raw_items):
        if item.get("cluster_id") and str(item["cluster_id"]) != request.cluster_id:
            # Strict cluster isolation: drop any cross-cluster item defensively.
            continue
        if item.get("namespace") and str(item["namespace"]).strip().lower() != request.namespace.strip().lower():
            # Strict namespace isolation: drop any cross-namespace item defensively.
            continue
        kind_raw = item.get("evidence_kind", EvidenceKind.OBSERVED_FACT.value)
        try:
            kind = EvidenceKind(kind_raw)
        except ValueError:
            kind = EvidenceKind.DERIVED_FINDING
        if "evidence_refs" in item and item["evidence_refs"] is not None:
            refs = tuple(str(r) for r in item["evidence_refs"])
        elif kind == EvidenceKind.HYPOTHESIS:
            refs = ()
        else:
            refs = (f"{default_source}:{idx}",)
        findings.append(
            specialist._build_finding(
                request,
                category=str(item.get("category", category)),
                severity=str(item.get("severity", "info")),
                description=str(item.get("description", "")),
                evidence_kind=kind,
                evidence_source=str(item.get("source", default_source)),
                evidence_refs=refs,
                confidence=float(item.get("confidence", 0.7)),
                freshness=str(item.get("freshness", "fresh")),
                limitations=str(item.get("limitations", "")),
                recommended_next_step=str(item.get("recommended_next_step", "")),
                claim_key=str(item.get("claim_key", "")),
                claim_polarity=str(item.get("claim_polarity", "")),
                resource_kind=str(item.get("resource_kind", "")),
                resource_name=str(item.get("resource_name", "")),
                resource_uid=str(item["resource_uid"]) if item.get("resource_uid") else None,
                mcp_operation=str(item["mcp_operation"]) if item.get("mcp_operation") else None,
                observed_facts=tuple(str(x) for x in (item.get("observed_facts") or ())),
                hypothesis=str(item["hypothesis"]) if item.get("hypothesis") else None,
                contradictory_evidence_refs=tuple(str(x) for x in (item.get("contradictory_evidence_refs") or ())),
                missing_evidence=tuple(str(x) for x in (item.get("missing_evidence") or ())),
            )
        )
    return findings, 0


class KubernetesWorkloadSpecialist(BaseSpecialist):
    specialist_id = "k8s_workload"
    supported_incident_types = frozenset({"general", "crashloop", "scheduling", "rollout", "oom", "availability"})

    def collect_findings(self, request: InvestigationRequest, *, max_items: int) -> tuple[list[SpecialistFinding], int]:
        return _adapt_items(self, request, category="workload_health", default_source="mcp:workload", max_items=max_items)


class LogsAndEventsSpecialist(BaseSpecialist):
    specialist_id = "logs_events"
    supported_incident_types = frozenset({"general", "crashloop", "config", "runtime", "error_spike"})

    def collect_findings(self, request: InvestigationRequest, *, max_items: int) -> tuple[list[SpecialistFinding], int]:
        return _adapt_items(self, request, category="logs_and_events", default_source="mcp:logs_events", max_items=max_items)


class MetricsPerformanceSpecialist(BaseSpecialist):
    specialist_id = "metrics_performance"
    supported_incident_types = frozenset({"general", "oom", "cpu_saturation", "latency", "availability", "crashloop"})

    def collect_findings(self, request: InvestigationRequest, *, max_items: int) -> tuple[list[SpecialistFinding], int]:
        # Reuses existing Prometheus integration via injected adapter; no parallel scraper.
        return _adapt_items(self, request, category="metrics_performance", default_source="prometheus:existing", max_items=max_items)


class NetworkDependencySpecialist(BaseSpecialist):
    specialist_id = "network_dependency"
    supported_incident_types = frozenset({"general", "network", "dns", "connectivity", "availability", "latency"})

    def collect_findings(self, request: InvestigationRequest, *, max_items: int) -> tuple[list[SpecialistFinding], int]:
        return _adapt_items(self, request, category="network_dependency", default_source="mcp:network", max_items=max_items)


class ConfigAndChangeSpecialist(BaseSpecialist):
    specialist_id = "config_change"
    supported_incident_types = frozenset({"general", "config", "rollout", "crashloop", "availability"})
    depends_on = ("k8s_workload",)

    def collect_findings(self, request: InvestigationRequest, *, max_items: int) -> tuple[list[SpecialistFinding], int]:
        # Redacts any accidental secret value before leaving this specialist.
        return _adapt_items(self, request, category="config_and_change", default_source="mcp:config", max_items=max_items)
