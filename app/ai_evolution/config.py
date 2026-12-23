"""Feature flags and bounded execution budgets for AI Evolution capabilities."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(val, maximum))


def _env_float(name: str, default: float, *, minimum: float, maximum: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        val = float(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(val, maximum))


@dataclass(frozen=True)
class AIEvolutionConfig:
    # Independent feature flags (safe incremental rollout).
    multi_agent_enabled: bool = False
    predictive_enabled: bool = False
    historical_enabled: bool = False

    # Phase A: Multi-agent orchestration budgets.
    max_specialist_concurrency: int = 3
    specialist_timeout_seconds: float = 15.0
    max_investigation_seconds: float = 60.0
    max_specialist_retries: int = 1
    max_llm_calls: int = 6
    max_evidence_items: int = 50
    max_token_budget: int = 8000

    # Phase B: Predictive intelligence limits (aligned with Batch 6 Phase 6B-Core).
    min_baseline_samples: int = 12
    min_trend_timestamps: int = 6
    max_samples_per_metric: int = 1000
    max_window_seconds: int = 86400
    max_metric_staleness_seconds: int = 300
    min_scrape_coverage_ratio: float = 0.7

    # Phase C: Historical incident intelligence limits.
    max_historical_results: int = 5
    historical_lookback_days: int = 90
    min_similarity_score: float = 0.35

    @classmethod
    def from_env(cls) -> AIEvolutionConfig:
        return cls(
            multi_agent_enabled=_env_bool("AI_EVOLUTION_MULTI_AGENT_ENABLED", False),
            predictive_enabled=_env_bool("AI_EVOLUTION_PREDICTIVE_ENABLED", False),
            historical_enabled=_env_bool("AI_EVOLUTION_HISTORICAL_ENABLED", False),
            max_specialist_concurrency=_env_int("AI_EVOLUTION_MAX_CONCURRENCY", 3, minimum=1, maximum=5),
            specialist_timeout_seconds=_env_float("AI_EVOLUTION_SPECIALIST_TIMEOUT_S", 15.0, minimum=1.0, maximum=60.0),
            max_investigation_seconds=_env_float("AI_EVOLUTION_MAX_INVESTIGATION_S", 60.0, minimum=5.0, maximum=180.0),
            max_specialist_retries=_env_int("AI_EVOLUTION_MAX_RETRIES", 1, minimum=0, maximum=3),
            max_llm_calls=_env_int("AI_EVOLUTION_MAX_LLM_CALLS", 6, minimum=0, maximum=20),
            max_evidence_items=_env_int("AI_EVOLUTION_MAX_EVIDENCE_ITEMS", 50, minimum=5, maximum=200),
            max_token_budget=_env_int("AI_EVOLUTION_MAX_TOKEN_BUDGET", 8000, minimum=500, maximum=32000),
            min_baseline_samples=_env_int("AI_EVOLUTION_MIN_BASELINE_SAMPLES", 12, minimum=6, maximum=100),
            min_trend_timestamps=_env_int("AI_EVOLUTION_MIN_TREND_TIMESTAMPS", 6, minimum=4, maximum=50),
            max_samples_per_metric=_env_int("AI_EVOLUTION_MAX_SAMPLES_PER_METRIC", 1000, minimum=50, maximum=1000),
            max_window_seconds=_env_int("AI_EVOLUTION_MAX_WINDOW_S", 86400, minimum=300, maximum=86400),
            max_metric_staleness_seconds=_env_int("AI_EVOLUTION_MAX_METRIC_STALENESS_S", 300, minimum=30, maximum=3600),
            min_scrape_coverage_ratio=_env_float("AI_EVOLUTION_MIN_SCRAPE_COVERAGE", 0.7, minimum=0.1, maximum=1.0),
            max_historical_results=_env_int("AI_EVOLUTION_MAX_HISTORICAL_RESULTS", 5, minimum=1, maximum=20),
            historical_lookback_days=_env_int("AI_EVOLUTION_HISTORICAL_LOOKBACK_DAYS", 90, minimum=1, maximum=365),
            min_similarity_score=_env_float("AI_EVOLUTION_MIN_SIMILARITY_SCORE", 0.35, minimum=0.1, maximum=1.0),
        )
