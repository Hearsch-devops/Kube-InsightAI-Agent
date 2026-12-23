"""Pure-Python deterministic predictive intelligence engine (Phase B).

Reuses Batch 6 Phase 6B-Core statistical gates (MIN_BASELINE=12, MODIFIED_Z=3.5,
MIN_TREND_TIMESTAMPS=6, MAX_SAMPLES=1000, MAX_WINDOW=86400s). Zero LLM math.
Returns explicit status='insufficient_data' whenever observations, freshness,
or scrape coverage are inadequate. Strictly cluster-scoped.
"""

from __future__ import annotations

import math
import statistics
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from app.ai_evolution.config import AIEvolutionConfig

ALGORITHM_VERSION = "pred_stats_v1"
MODIFIED_Z_THRESHOLD = 3.5
MODIFIED_Z_CONSTANT = 0.6745


class PredictionCategory(str, Enum):
    RESOURCE_EXHAUSTION = "resource_exhaustion"
    RESTART_INSTABILITY = "restart_instability"
    AVAILABILITY_DEGRADATION = "availability_degradation"
    PERFORMANCE_DEGRADATION = "performance_degradation"
    RECURRING_OPERATIONAL_RISK = "recurring_operational_risk"


class PredictionSignalType(str, Enum):
    CURRENT_CONDITION = "current_condition"
    TREND = "trend"
    ANOMALY = "anomaly"
    FORECAST = "forecast"
    PREDICTED_RISK = "predicted_risk"


class RiskLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PredictionLifecycle(str, Enum):
    NEW = "new"
    ACTIVE = "active"
    ESCALATED = "escalated"
    REDUCED = "reduced"
    EXPIRED = "expired"
    DISMISSED = "dismissed"
    CORRELATED = "correlated"


@dataclass(frozen=True)
class MetricSeriesInput:
    cluster_id: str
    resource_identity: str
    metric_name: str
    category: PredictionCategory
    # Sequence of (unix_timestamp_seconds, value) sorted or unsorted.
    samples: tuple[tuple[float, float], ...]
    limit_value: float | None = None
    unit: str = "ratio"
    scrape_coverage_ratio: float = 1.0


@dataclass(frozen=True)
class PredictionRecord:
    prediction_id: str
    cluster_id: str
    resource_identity: str
    category: PredictionCategory
    signal_type: PredictionSignalType
    status: str  # "ok" | "insufficient_data" | "stale_data"
    observation_window_seconds: int
    prediction_horizon_seconds: int
    predicted_condition: str
    risk_level: RiskLevel
    risk_score: float  # 0.0 to 100.0
    confidence: float  # 0.0 to 1.0
    supporting_measurements: dict[str, Any]
    baseline_info: dict[str, Any]
    data_freshness: str
    algorithm_version: str
    created_at: str
    expires_at: str
    lifecycle: PredictionLifecycle = PredictionLifecycle.NEW
    limitations: str = ""
    recommended_preventive_action: str = ""


@dataclass(frozen=True)
class PredictionEvaluation:
    prediction_id: str
    cluster_id: str
    outcome_occurred: bool
    evaluation_status: str  # "true_positive" | "false_positive" | "true_negative" | "false_negative" | "inconclusive"
    notes: str = ""


def _clean_samples(raw: tuple[tuple[float, float], ...], max_samples: int) -> list[tuple[float, float]]:
    cleaned: list[tuple[float, float]] = []
    for ts, val in raw:
        if isinstance(ts, bool) or isinstance(val, bool) or ts is None or val is None:
            continue
        t, v = float(ts), float(val)
        if math.isfinite(t) and math.isfinite(v):
            cleaned.append((t, v))
    cleaned.sort(key=lambda pair: pair[0])
    # Bound to max_samples most recent points.
    if len(cleaned) > max_samples:
        cleaned = cleaned[-max_samples:]
    return cleaned


def _ols_slope(samples: list[tuple[float, float]]) -> tuple[float, float, float]:
    """Return (slope_per_second, intercept_at_t0, r_squared)."""
    n = len(samples)
    if n < 2:
        return 0.0, 0.0, 0.0
    t0 = samples[0][0]
    xs = [t - t0 for t, _ in samples]
    ys = [v for _, v in samples]
    x_mean = sum(xs) / n
    y_mean = sum(ys) / n
    sxx = sum((x - x_mean) ** 2 for x in xs)
    if sxx == 0.0:
        return 0.0, y_mean, 0.0
    sxy = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys))
    slope = sxy / sxx
    intercept = y_mean - slope * x_mean
    ss_tot = sum((y - y_mean) ** 2 for y in ys)
    ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
    r2 = 0.0 if ss_tot == 0.0 else max(0.0, min(1.0, 1.0 - (ss_res / ss_tot)))
    return slope, intercept, r2


def _risk_level_from_score(score: float) -> RiskLevel:
    if score >= 80.0:
        return RiskLevel.CRITICAL
    if score >= 60.0:
        return RiskLevel.HIGH
    if score >= 35.0:
        return RiskLevel.MEDIUM
    if score > 10.0:
        return RiskLevel.LOW
    return RiskLevel.NONE


def transition_prediction_lifecycle(
    record: PredictionRecord,
    *,
    new_risk_score: float | None = None,
    dismissed: bool = False,
    correlated_incident_id: str | None = None,
    now_utc: datetime | None = None,
) -> PredictionRecord:
    now = now_utc or datetime.now(timezone.utc)
    exp = datetime.fromisoformat(record.expires_at.replace("Z", "+00:00"))
    if dismissed:
        lifecycle = PredictionLifecycle.DISMISSED
    elif correlated_incident_id:
        lifecycle = PredictionLifecycle.CORRELATED
    elif now >= exp:
        lifecycle = PredictionLifecycle.EXPIRED
    elif new_risk_score is not None:
        if new_risk_score >= record.risk_score + 10.0:
            lifecycle = PredictionLifecycle.ESCALATED
        elif new_risk_score <= record.risk_score - 10.0:
            lifecycle = PredictionLifecycle.REDUCED
        else:
            lifecycle = PredictionLifecycle.ACTIVE
    else:
        lifecycle = PredictionLifecycle.ACTIVE

    updated_score = record.risk_score if new_risk_score is None else round(max(0.0, min(100.0, new_risk_score)), 2)
    return PredictionRecord(
        **{
            **record.__dict__,
            "risk_score": updated_score,
            "risk_level": _risk_level_from_score(updated_score),
            "lifecycle": lifecycle,
        }
    )


def evaluate_prediction_outcome(record: PredictionRecord, *, incident_occurred: bool | None) -> PredictionEvaluation:
    if record.status != "ok" or incident_occurred is None:
        return PredictionEvaluation(
            prediction_id=record.prediction_id,
            cluster_id=record.cluster_id,
            outcome_occurred=bool(incident_occurred),
            evaluation_status="inconclusive",
            notes="Prediction was non-actionable or outcome evidence is missing.",
        )
    predicted_positive = record.risk_level in {RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}
    if predicted_positive and incident_occurred:
        status = "true_positive"
    elif predicted_positive and not incident_occurred:
        status = "false_positive"
    elif not predicted_positive and incident_occurred:
        status = "false_negative"
    else:
        status = "true_negative"
    return PredictionEvaluation(
        prediction_id=record.prediction_id,
        cluster_id=record.cluster_id,
        outcome_occurred=incident_occurred,
        evaluation_status=status,
    )


class PredictiveIntelligenceEngine:
    """Evaluates cluster-scoped metric series using deterministic statistical methods."""

    def __init__(self, config: AIEvolutionConfig | None = None) -> None:
        self._config = config or AIEvolutionConfig()

    def evaluate_series(
        self,
        series: MetricSeriesInput,
        *,
        expected_cluster_id: str,
        horizon_seconds: int = 3600,
        now_epoch: float | None = None,
    ) -> PredictionRecord:
        if not series.cluster_id or series.cluster_id != expected_cluster_id:
            raise ValueError("Cluster isolation violation: metric series cluster_id does not match expected_cluster_id.")

        now_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc) if now_epoch is not None else datetime.now(timezone.utc)
        now_s = now_dt.timestamp()
        created_iso = now_dt.isoformat().replace("+00:00", "Z")
        expires_iso = (now_dt + timedelta(seconds=horizon_seconds)).isoformat().replace("+00:00", "Z")

        cleaned = _clean_samples(series.samples, self._config.max_samples_per_metric)
        unique_ts = len({t for t, _ in cleaned})

        def _insufficient(status: str, reason: str, freshness: str) -> PredictionRecord:
            return PredictionRecord(
                prediction_id=f"prd-{uuid.uuid4().hex[:12]}",
                cluster_id=series.cluster_id,
                resource_identity=series.resource_identity,
                category=series.category,
                signal_type=PredictionSignalType.CURRENT_CONDITION,
                status=status,
                observation_window_seconds=0,
                prediction_horizon_seconds=horizon_seconds,
                predicted_condition=f"Cannot forecast {series.metric_name}: {reason}",
                risk_level=RiskLevel.NONE,
                risk_score=0.0,
                confidence=0.0,
                supporting_measurements={"sample_count": len(cleaned), "unique_timestamps": unique_ts},
                baseline_info={},
                data_freshness=freshness,
                algorithm_version=ALGORITHM_VERSION,
                created_at=created_iso,
                expires_at=expires_iso,
                limitations=reason,
            )

        if series.scrape_coverage_ratio < self._config.min_scrape_coverage_ratio:
            return _insufficient("insufficient_data", f"Low scrape coverage ({series.scrape_coverage_ratio:.2f}).", "incomplete")
        if len(cleaned) < self._config.min_baseline_samples or unique_ts < self._config.min_trend_timestamps:
            return _insufficient(
                "insufficient_data",
                f"Need >= {self._config.min_baseline_samples} samples and >= {self._config.min_trend_timestamps} unique timestamps.",
                "insufficient",
            )

        latest_ts, latest_val = cleaned[-1]
        age_seconds = max(0.0, now_s - latest_ts)
        if age_seconds > self._config.max_metric_staleness_seconds:
            return _insufficient(
                "stale_data",
                f"Latest sample is {int(age_seconds)}s old (limit {self._config.max_metric_staleness_seconds}s).",
                "stale",
            )

        window_seconds = int(min(self._config.max_window_seconds, max(1.0, latest_ts - cleaned[0][0])))
        values = [v for _, v in cleaned]
        baseline_vals = values[:-1]
        median_val = statistics.median(baseline_vals)
        abs_devs = [abs(v - median_val) for v in baseline_vals]
        mad = statistics.median(abs_devs)
        mod_z = 0.0 if mad == 0.0 else (MODIFIED_Z_CONSTANT * (latest_val - median_val) / mad)

        slope, intercept, r2 = _ols_slope(cleaned)
        t_horizon = (latest_ts - cleaned[0][0]) + horizon_seconds
        forecast_val = max(0.0, intercept + slope * t_horizon)

        anomaly = abs(mod_z) >= MODIFIED_Z_THRESHOLD
        rising = slope > 0 and r2 >= 0.5

        risk_score = 0.0
        signal_type = PredictionSignalType.CURRENT_CONDITION
        condition = f"{series.metric_name} stable"
        action = "Continue monitoring."

        if series.limit_value is not None and series.limit_value > 0:
            ratio_now = latest_val / series.limit_value
            ratio_fcst = forecast_val / series.limit_value
            if ratio_fcst >= 1.0 and rising:
                risk_score = min(100.0, 65.0 + min(35.0, (ratio_fcst - 1.0) * 100.0))
                signal_type = PredictionSignalType.FORECAST
                condition = f"{series.metric_name} projected to breach limit ({ratio_fcst:.2f}x) within {horizon_seconds}s"
                action = "Review resource limits/requests or investigate recent load/memory growth before exhaustion."
            elif ratio_now >= 0.85:
                risk_score = min(90.0, 50.0 + (ratio_now - 0.85) * 200.0)
                signal_type = PredictionSignalType.CURRENT_CONDITION
                condition = f"{series.metric_name} currently at {ratio_now * 100:.1f}% of configured limit"
                action = "Inspect workload utilization and capacity headroom."

        if anomaly and risk_score < 60.0:
            risk_score = max(risk_score, min(75.0, 35.0 + abs(mod_z) * 6.0))
            signal_type = PredictionSignalType.ANOMALY
            condition = f"Anomalous {series.metric_name} spike (modified Z-score={mod_z:.2f})"
            action = "Inspect recent logs, events, and rollout changes for the anomaly window."
        elif rising and risk_score < 45.0:
            risk_score = max(risk_score, 35.0 + r2 * 20.0)
            signal_type = PredictionSignalType.TREND
            condition = f"Sustained upward trend in {series.metric_name} (R^2={r2:.2f})"
            action = "Review trend rate and plan capacity adjustment if growth persists."

        confidence = round(min(0.95, 0.4 + 0.35 * series.scrape_coverage_ratio + 0.2 * r2), 3)
        if age_seconds > self._config.max_metric_staleness_seconds * 0.5:
            confidence = round(confidence * 0.85, 3)

        return PredictionRecord(
            prediction_id=f"prd-{uuid.uuid4().hex[:12]}",
            cluster_id=series.cluster_id,
            resource_identity=series.resource_identity,
            category=series.category,
            signal_type=signal_type,
            status="ok",
            observation_window_seconds=window_seconds,
            prediction_horizon_seconds=horizon_seconds,
            predicted_condition=condition,
            risk_level=_risk_level_from_score(risk_score),
            risk_score=round(risk_score, 2),
            confidence=confidence,
            supporting_measurements={
                "latest_value": round(latest_val, 6),
                "forecast_value": round(forecast_val, 6),
                "slope_per_second": round(slope, 8),
                "r_squared": round(r2, 4),
                "modified_z_score": round(mod_z, 4),
                "limit_value": series.limit_value,
                "scrape_coverage_ratio": series.scrape_coverage_ratio,
                "sample_count": len(cleaned),
            },
            baseline_info={
                "median": round(median_val, 6),
                "mad": round(mad, 6),
                "baseline_samples": len(baseline_vals),
            },
            data_freshness="fresh",
            algorithm_version=ALGORITHM_VERSION,
            created_at=created_iso,
            expires_at=expires_iso,
            limitations="Deterministic linear/MAD model; external traffic spikes or unmeasured dependencies are not modeled.",
            recommended_preventive_action=action,
        )

# --- Batch 6 Phase 6B-Core Explicit Compatibility Disclosure ---
MAX_METRICS_PER_INVESTIGATION = 25
MAX_SUMMARY_ENVELOPE_BYTES = 32768
MIN_P50_SAMPLES = 5
MIN_P95_SAMPLES = 20
MIN_P99_SAMPLES = 100

BATCH6_COMPATIBILITY_STATUS = "partial"
BATCH6_IMPLEMENTED_CONTROLS = (
    "min_modified_z_baseline_samples=12",
    "modified_z_threshold=3.5",
    "modified_z_consistency_constant=0.6745",
    "min_trend_unique_timestamps=6",
    "max_samples_per_metric=1000",
    "max_window_seconds=86400",
    "max_metrics_per_investigation=25",
    "max_summary_envelope_bytes=32768",
)
BATCH6_DEFERRED_ITEMS = (
    "composite_restart_group_accounting_and_interval_conservation",
    "shared_restart_median_aggregation_semantics",
    "canonical_restart_finding_id_identity",
    "unknown_scrape_confidence_cap_policy",
    "full_eight_part_series_identity_enforcement",
    "r7_percentile_interpolation_pipeline",
)


def evaluate_batch_bounded(
    engine: PredictiveIntelligenceEngine,
    series_list: list[MetricSeriesInput],
    *,
    expected_cluster_id: str,
    horizon_seconds: int = 3600,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Evaluate up to MAX_METRICS_PER_INVESTIGATION series with explicit truncation disclosure."""
    import json
    from dataclasses import asdict

    truncated = len(series_list) > MAX_METRICS_PER_INVESTIGATION
    bounded = series_list[:MAX_METRICS_PER_INVESTIGATION]
    records = [
        engine.evaluate_series(
            s,
            expected_cluster_id=expected_cluster_id,
            horizon_seconds=horizon_seconds,
            now_epoch=now_epoch,
        )
        for s in bounded
    ]
    payload: dict[str, Any] = {
        "batch6_compatibility_status": BATCH6_COMPATIBILITY_STATUS,
        "batch6_deferred_items": list(BATCH6_DEFERRED_ITEMS),
        "metrics_received": len(series_list),
        "metrics_evaluated": len(records),
        "truncated": truncated,
        "records": [asdict(r) for r in records],
    }
    payload["envelope_truncated"] = False
    payload["envelope_budget_exceeded"] = False
    encoded = json.dumps(payload, default=str).encode("utf-8")
    while len(encoded) > MAX_SUMMARY_ENVELOPE_BYTES and payload["records"]:
        payload["envelope_truncated"] = True
        payload["records"] = payload["records"][:-1]
        encoded = json.dumps(payload, default=str).encode("utf-8")
    if len(encoded) > MAX_SUMMARY_ENVELOPE_BYTES:
        # Even the empty-records envelope exceeded the budget; emit minimal safe stub.
        minimal: dict[str, Any] = {
            "batch6_compatibility_status": BATCH6_COMPATIBILITY_STATUS,
            "metrics_received": len(series_list),
            "metrics_evaluated": 0,
            "truncated": True,
            "envelope_truncated": True,
            "envelope_budget_exceeded": True,
            "records": [],
        }
        minimal_encoded = json.dumps(minimal, default=str).encode("utf-8")
        minimal["envelope_bytes"] = len(minimal_encoded)
        return minimal
    payload["metrics_evaluated"] = len(payload["records"])
    payload["envelope_bytes"] = len(encoded)
    return payload
