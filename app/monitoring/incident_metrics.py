"""Bounded Prometheus metrics for Batch 5 incident memory, verification, and knowledge."""

from __future__ import annotations

try:
    from prometheus_client import Counter, Histogram

    INCIDENT_CREATED_TOTAL = Counter(
        "kube_insightai_incidents_created_total",
        "Total incidents created",
        ["outcome"],
    )
    INCIDENT_RETRIEVAL_DURATION = Histogram(
        "kube_insightai_incident_retrieval_duration_seconds",
        "Latency of same-cluster PostgreSQL incident retrieval in seconds",
    )
    INCIDENT_RETRIEVAL_FAILURES_TOTAL = Counter(
        "kube_insightai_incident_retrieval_failures_total",
        "Total incident retrieval failures",
        ["reason"],
    )
    VERIFICATION_RUNS_TOTAL = Counter(
        "kube_insightai_verification_runs_total",
        "Total resolution verification runs",
        ["outcome"],
    )
    VERIFICATION_STREAK_RESETS_TOTAL = Counter(
        "kube_insightai_verification_streak_resets_total",
        "Total verification clean-run streak resets",
    )
    OPERATOR_CONFIRMATIONS_TOTAL = Counter(
        "kube_insightai_operator_confirmations_total",
        "Total authorized operator resolution confirmations",
    )
    KNOWLEDGE_TRANSITIONS_TOTAL = Counter(
        "kube_insightai_knowledge_transitions_total",
        "Total incident knowledge lifecycle transitions",
        ["transition"],
    )
    INCIDENT_AUTH_DENIALS_TOTAL = Counter(
        "kube_insightai_incident_auth_denials_total",
        "Total cross-cluster or unauthorized incident-memory access denials",
        ["surface"],
    )
    INCIDENT_SCHEMA_UNAVAILABLE_TOTAL = Counter(
        "kube_insightai_incident_schema_unavailable_total",
        "Total HTTP 503 responses due to unmigrated incident memory schema",
    )
except ModuleNotFoundError:
    class _NoOpMetric:
        def labels(self, *_args, **_kwargs):
            return self

        def inc(self, *_args, **_kwargs):
            return None

        def observe(self, *_args, **_kwargs):
            return None

    INCIDENT_CREATED_TOTAL = _NoOpMetric()
    INCIDENT_RETRIEVAL_DURATION = _NoOpMetric()
    INCIDENT_RETRIEVAL_FAILURES_TOTAL = _NoOpMetric()
    VERIFICATION_RUNS_TOTAL = _NoOpMetric()
    VERIFICATION_STREAK_RESETS_TOTAL = _NoOpMetric()
    OPERATOR_CONFIRMATIONS_TOTAL = _NoOpMetric()
    KNOWLEDGE_TRANSITIONS_TOTAL = _NoOpMetric()
    INCIDENT_AUTH_DENIALS_TOTAL = _NoOpMetric()
    INCIDENT_SCHEMA_UNAVAILABLE_TOTAL = _NoOpMetric()
