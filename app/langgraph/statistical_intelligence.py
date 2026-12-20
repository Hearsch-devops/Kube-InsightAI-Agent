"""Phase 6B-Core: Pure-Python statistical intelligence foundation.

Implements ONLY the independently specified, standard-library-only statistical
primitives for Batch 6 Phase 6B-Core:
- Deterministic median and median absolute deviation (MAD)
- Modified Z-score with minimum baseline gate (12) and zero-MAD handling
- R-7 percentile interpolation (p50>=5, p95>=20, p99>=100)
- Ordinary least-squares (OLS) linear trend (min 6 unique UTC timestamps)
- Metric-specific capacity ratio validation
- Complete eight-part series identity and strict non-cross-series aggregation
- Bounded resource limits (1,000 samples/metric, 25 metrics, 24h window,
  32,768 UTF-8 byte summary JSON envelope) with explicit truncation disclosure
- Deterministic UTC timestamp and JSON-safe numeric serialization (rejects NaN/Inf)

Explicitly EXCLUDED (blocked pending joint Phase 6B/6C sign-off):
- #1 Composite restart-group accounting & interval conservation
- #2 Shared restart median aggregation semantics
- #3 Canonical restart finding_id identity (invalid_restart_observation_count)
- #6 Unknown-scrape confidence-cap policy

No third-party numerical libraries, DB access, network access, Kubernetes calls,
LLM calls, or global mutable state are used.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
from typing import Any, Mapping, Sequence

# --- Phase 6B-Core Approved Constants ---

MIN_MODIFIED_Z_BASELINE_SAMPLES = 12
MODIFIED_Z_THRESHOLD = 3.5
MODIFIED_Z_CONSISTENCY_CONSTANT = 0.6745

MIN_P50_SAMPLES = 5
MIN_P95_SAMPLES = 20
MIN_P99_SAMPLES = 100

MIN_TREND_UNIQUE_TIMESTAMPS = 6

MAX_SAMPLES_PER_METRIC = 1000
MAX_METRICS_PER_INVESTIGATION = 25
MAX_WINDOW_SECONDS = 24 * 60 * 60  # 24 hours
MAX_SUMMARY_ENVELOPE_BYTES = 32768

_FLOAT_ROUND_DIGITS = 6

_SUPPORTED_CAPACITY_UNITS = frozenset(
    {
        "bytes",
        "cores",
        "millicores",
        "count",
        "ratio",
        "percent",
    }
)


def _ensure_finite_float(value: Any, *, field_name: str = "value") -> float:
    """Convert value to a finite float, rejecting bool, None, NaN, and Infinity."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{field_name} must be a finite real number, got {type(value).__name__}.")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be numeric, got {value!r}.") from exc
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be finite (NaN/Infinity rejected), got {value!r}.")
    return num


def _round_finite(value: float, digits: int = _FLOAT_ROUND_DIGITS) -> float:
    """Round a finite float deterministically and avoid -0.0."""
    if not math.isfinite(value):
        raise ValueError(f"Cannot serialize non-finite float: {value!r}.")
    rounded = round(value, digits)
    return 0.0 if rounded == 0.0 else rounded


def normalize_utc_timestamp(value: datetime | str | int | float) -> str:
    """Normalize a timestamp to canonical UTC ISO-8601 string (Z suffix).

    Raises ValueError on invalid, unparseable, or non-finite inputs.
    """
    dt = _parse_utc_datetime(value)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc_datetime(value: datetime | str | int | float) -> datetime:
    if isinstance(value, bool) or value is None:
        raise ValueError(f"Invalid timestamp: {value!r}.")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        num = _ensure_finite_float(value, field_name="timestamp")
        try:
            return datetime.fromtimestamp(num, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"Invalid epoch timestamp: {value!r}.") from exc
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Timestamp string cannot be empty.")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {value!r}.") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    raise ValueError(f"Unsupported timestamp type: {type(value).__name__}.")


# --- Eight-Part Series Identity ---


@dataclass(frozen=True)
class SeriesIdentity:
    """Complete eight-part series identity required for Phase 6B-Core aggregation."""

    cluster_id: str
    namespace: str
    resource_kind: str
    resource_name: str
    subresource_or_container: str
    metric_name: str
    unit: str
    source_semantics: str

    def validate_for_aggregation(self) -> None:
        """Raise ValueError if any required identity component (especially cluster_id) is missing."""
        for field_name in (
            "cluster_id",
            "namespace",
            "resource_kind",
            "resource_name",
            "subresource_or_container",
            "metric_name",
            "unit",
            "source_semantics",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"SeriesIdentity.{field_name} is required and cannot be empty.")

    def as_tuple(self) -> tuple[str, str, str, str, str, str, str, str]:
        return (
            self.cluster_id,
            self.namespace,
            self.resource_kind,
            self.resource_name,
            self.subresource_or_container,
            self.metric_name,
            self.unit,
            self.source_semantics,
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "cluster_id": self.cluster_id,
            "namespace": self.namespace,
            "resource_kind": self.resource_kind,
            "resource_name": self.resource_name,
            "subresource_or_container": self.subresource_or_container,
            "metric_name": self.metric_name,
            "unit": self.unit,
            "source_semantics": self.source_semantics,
        }


@dataclass(frozen=True)
class MetricSample:
    """Single timestamped numeric observation bound to a SeriesIdentity."""

    identity: SeriesIdentity
    timestamp: str
    value: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": normalize_utc_timestamp(self.timestamp),
            "value": _round_finite(_ensure_finite_float(self.value, field_name="value")),
        }


def group_samples_by_identity(
    samples: Sequence[MetricSample],
) -> dict[tuple[str, ...], list[MetricSample]]:
    """Group samples strictly by their eight-part SeriesIdentity.

    Never aggregates across distinct series identities and rejects missing cluster_id
    or incomplete identity fields.
    """
    grouped: dict[tuple[str, ...], list[MetricSample]] = {}
    for sample in samples:
        sample.identity.validate_for_aggregation()
        _ensure_finite_float(sample.value, field_name="sample.value")
        key = sample.identity.as_tuple()
        grouped.setdefault(key, []).append(sample)
    return dict(sorted(grouped.items(), key=lambda kv: kv[0]))


# --- Core Pure-Python Statistics ---


def compute_median(values: Sequence[float]) -> float:
    """Compute the deterministic median of finite real numbers."""
    if not values:
        raise ValueError("Cannot compute median of an empty sequence.")
    cleaned = sorted(_ensure_finite_float(v, field_name="values[]") for v in values)
    n = len(cleaned)
    mid = n // 2
    if n % 2 == 1:
        return cleaned[mid]
    left, right = cleaned[mid - 1], cleaned[mid]
    # Same-sign subtraction is bounded; opposite-sign halving avoids overflow.
    if math.copysign(1.0, left) == math.copysign(1.0, right):
        result = left + (right - left) / 2.0
    else:
        result = left / 2.0 + right / 2.0
    return _ensure_finite_float(result, field_name="median")


def compute_mad(values: Sequence[float]) -> tuple[float, float]:
    """Return (median, mad) deterministically for a non-empty sequence."""
    med = compute_median(values)
    abs_devs = []
    for value in values:
        deviation = abs(_ensure_finite_float(value, field_name="values[]") - med)
        abs_devs.append(_ensure_finite_float(deviation, field_name="absolute_deviation"))
    mad = compute_median(abs_devs)
    return med, mad


def compute_modified_z_score(
    observed_value: float,
    baseline_values: Sequence[float],
    *,
    min_baseline_samples: int = MIN_MODIFIED_Z_BASELINE_SAMPLES,
    threshold: float = MODIFIED_Z_THRESHOLD,
) -> dict[str, Any]:
    """Compute Iglewicz-Hoaglin modified Z-score without epsilon workarounds.

    Rules:
    - Minimum 12 valid baseline samples (otherwise status="insufficient_samples").
    - If MAD == 0: status="zero_mad", modified_z_score=None, severity="unsupported".
    - Anomaly flag: abs(modified_z_score) > 3.5.
    """
    if (
        isinstance(min_baseline_samples, bool)
        or not isinstance(min_baseline_samples, int)
        or min_baseline_samples < MIN_MODIFIED_Z_BASELINE_SAMPLES
    ):
        raise ValueError(
            f"min_baseline_samples cannot be lower than "
            f"{MIN_MODIFIED_Z_BASELINE_SAMPLES}."
        )
    if (
        isinstance(threshold, bool)
        or not isinstance(threshold, (int, float))
        or not math.isfinite(float(threshold))
        or float(threshold) != MODIFIED_Z_THRESHOLD
    ):
        raise ValueError(
            f"threshold is fixed at {MODIFIED_Z_THRESHOLD} for Phase 6B-Core."
        )

    obs = _ensure_finite_float(observed_value, field_name="observed_value")
    valid_baseline = [_ensure_finite_float(v, field_name="baseline_values[]") for v in baseline_values]

    if len(valid_baseline) < min_baseline_samples:
        return {
            "status": "insufficient_samples",
            "modified_z_score": None,
            "is_anomaly": False,
            "severity": "unsupported",
            "threshold": threshold,
            "baseline_count": len(valid_baseline),
            "min_baseline_samples": min_baseline_samples,
            "median": None,
            "mad": None,
        }

    med, mad = compute_mad(valid_baseline)
    if mad == 0.0:
        return {
            "status": "zero_mad",
            "modified_z_score": None,
            "is_anomaly": False,
            "severity": "unsupported",
            "threshold": threshold,
            "baseline_count": len(valid_baseline),
            "min_baseline_samples": min_baseline_samples,
            "median": _round_finite(med),
            "mad": 0.0,
        }

    try:
        delta = _ensure_finite_float(obs - med, field_name="modified_z_delta")
        z_score = _ensure_finite_float(
            (MODIFIED_Z_CONSISTENCY_CONSTANT * delta) / mad,
            field_name="modified_z_score",
        )
    except (OverflowError, ZeroDivisionError) as exc:
        raise ValueError("Modified Z-score arithmetic overflowed.") from exc

    is_anomaly = abs(z_score) > MODIFIED_Z_THRESHOLD
    if not is_anomaly:
        severity = "normal"
    elif abs(z_score) > 5.0:
        severity = "high"
    else:
        severity = "elevated"

    return {
        "status": "ok",
        "modified_z_score": _round_finite(z_score),
        "is_anomaly": is_anomaly,
        "severity": severity,
        "threshold": threshold,
        "baseline_count": len(valid_baseline),
        "min_baseline_samples": min_baseline_samples,
        "median": _round_finite(med),
        "mad": _round_finite(mad),
    }


def _r7_percentile(sorted_values: Sequence[float], q: float) -> float:
    """Compute Hyndman-Fan type 7 (R-7) quantile interpolation."""
    if not 0.0 <= q <= 1.0:
        raise ValueError(f"Quantile q must be in [0, 1], got {q}.")
    n = len(sorted_values)
    if n == 0:
        raise ValueError("Cannot compute percentile of an empty sequence.")
    if n == 1:
        return sorted_values[0]
    h = (n - 1) * q
    lo = math.floor(h)
    hi = math.ceil(h)
    frac = h - lo
    # Convex interpolation avoids overflowing the difference between
    # opposite-sign finite endpoints.
    result = (1.0 - frac) * sorted_values[lo] + frac * sorted_values[hi]
    return _ensure_finite_float(result, field_name="r7_percentile")


def compute_r7_percentiles(values: Sequence[float]) -> dict[str, Any]:
    """Compute R-7 p50, p95, and p99 with strict minimum sample gates.

    Gates:
    - p50: >= 5 samples
    - p95: >= 20 samples
    - p99: >= 100 samples
    """
    cleaned = sorted(_ensure_finite_float(v, field_name="values[]") for v in values)
    n = len(cleaned)

    def _gate(name: str, q: float, min_n: int) -> dict[str, Any]:
        if n < min_n:
            return {
                "percentile": name,
                "status": "insufficient_samples",
                "value": None,
                "sample_count": n,
                "min_samples": min_n,
            }
        return {
            "percentile": name,
            "status": "ok",
            "value": _round_finite(_r7_percentile(cleaned, q)),
            "sample_count": n,
            "min_samples": min_n,
        }

    return {
        "method": "r7",
        "sample_count": n,
        "p50": _gate("p50", 0.50, MIN_P50_SAMPLES),
        "p95": _gate("p95", 0.95, MIN_P95_SAMPLES),
        "p99": _gate("p99", 0.99, MIN_P99_SAMPLES),
    }


def compute_linear_trend(
    points: Sequence[tuple[datetime | str | int | float, float]],
    *,
    min_unique_timestamps: int = MIN_TREND_UNIQUE_TIMESTAMPS,
) -> dict[str, Any]:
    """Compute deterministic OLS linear trend (slope in value/second, R^2).

    Handles invalid timestamps, duplicate timestamps, insufficient unique UTC
    timestamps (< 6), and zero variance cleanly. Never claims causal inference.
    """
    if (
        isinstance(min_unique_timestamps, bool)
        or not isinstance(min_unique_timestamps, int)
        or min_unique_timestamps < MIN_TREND_UNIQUE_TIMESTAMPS
    ):
        raise ValueError(
            f"min_unique_timestamps cannot be lower than "
            f"{MIN_TREND_UNIQUE_TIMESTAMPS}."
        )

    invalid_timestamp_count = 0
    invalid_value_count = 0
    duplicate_timestamp_count = 0
    parsed: list[tuple[float, str, float]] = []
    seen_ts: set[str] = set()

    for raw_ts, raw_val in points:
        try:
            dt = _parse_utc_datetime(raw_ts)
            iso = dt.isoformat().replace("+00:00", "Z")
        except ValueError:
            invalid_timestamp_count += 1
            continue
        try:
            val = _ensure_finite_float(raw_val, field_name="trend_value")
        except ValueError:
            invalid_value_count += 1
            continue
        if iso in seen_ts:
            duplicate_timestamp_count += 1
        else:
            seen_ts.add(iso)
        parsed.append((dt.timestamp(), iso, val))

    # Deterministic ordering by (epoch_seconds, iso_string, value)
    parsed.sort(key=lambda item: (item[0], item[1], item[2]))
    unique_count = len(seen_ts)

    base_diag = {
        "method": "ols",
        "causal_inference": False,
        "sample_count": len(parsed),
        "unique_timestamp_count": unique_count,
        "min_unique_timestamps": min_unique_timestamps,
        "duplicate_timestamp_count": duplicate_timestamp_count,
        "invalid_timestamp_count": invalid_timestamp_count,
        "invalid_value_count": invalid_value_count,
    }

    if duplicate_timestamp_count > 0:
        return {
            **base_diag,
            "status": "duplicate_timestamps",
            "slope_per_second": None,
            "intercept": None,
            "r_squared": None,
            "direction": "unsupported",
        }

    if unique_count < min_unique_timestamps:
        return {
            **base_diag,
            "status": "insufficient_samples",
            "slope_per_second": None,
            "intercept": None,
            "r_squared": None,
            "direction": "unsupported",
        }

    t0 = parsed[0][0]
    xs = [item[0] - t0 for item in parsed]
    ys = [item[2] for item in parsed]
    n = len(xs)

    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    sxx = sum((x - mean_x) ** 2 for x in xs)
    syy = sum((y - mean_y) ** 2 for y in ys)
    sxy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))

    if sxx == 0.0:
        return {
            **base_diag,
            "status": "zero_time_variance",
            "slope_per_second": None,
            "intercept": None,
            "r_squared": None,
            "direction": "unsupported",
        }

    if syy == 0.0:
        return {
            **base_diag,
            "status": "zero_value_variance",
            "slope_per_second": 0.0,
            "intercept": _round_finite(mean_y),
            "r_squared": None,
            "direction": "flat",
        }

    slope = sxy / sxx
    intercept = mean_y - slope * mean_x
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
    r_squared = max(0.0, min(1.0, 1.0 - (ss_res / syy)))

    if slope > 0:
        direction = "increasing"
    elif slope < 0:
        direction = "decreasing"
    else:
        direction = "flat"

    return {
        **base_diag,
        "status": "ok",
        "slope_per_second": _round_finite(slope, digits=9),
        "intercept": _round_finite(intercept),
        "r_squared": _round_finite(r_squared),
        "direction": direction,
    }


def compute_capacity_ratio(
    *,
    metric_name: str,
    used_value: float | None,
    limit_value: float | None,
    used_unit: str | None,
    limit_unit: str | None,
) -> dict[str, Any]:
    """Compute a validated capacity ratio without fabricating unsupported results."""
    if not isinstance(metric_name, str) or not metric_name.strip():
        return {"metric_name": metric_name, "status": "invalid_metric_identity", "ratio": None}

    if used_value is None or limit_value is None:
        return {"metric_name": metric_name, "status": "missing_input", "ratio": None}

    if not used_unit or not limit_unit:
        return {"metric_name": metric_name, "status": "missing_unit", "ratio": None}

    if used_unit not in _SUPPORTED_CAPACITY_UNITS or limit_unit not in _SUPPORTED_CAPACITY_UNITS:
        return {
            "metric_name": metric_name,
            "status": "unsupported_unit",
            "ratio": None,
            "used_unit": used_unit,
            "limit_unit": limit_unit,
        }

    if used_unit != limit_unit:
        return {
            "metric_name": metric_name,
            "status": "unit_mismatch",
            "ratio": None,
            "used_unit": used_unit,
            "limit_unit": limit_unit,
        }

    try:
        used = _ensure_finite_float(used_value, field_name="used_value")
        limit = _ensure_finite_float(limit_value, field_name="limit_value")
    except ValueError:
        return {"metric_name": metric_name, "status": "invalid_numeric_input", "ratio": None}

    if used < 0.0:
        return {"metric_name": metric_name, "status": "negative_used_value", "ratio": None}

    if limit < 0.0:
        return {"metric_name": metric_name, "status": "negative_denominator", "ratio": None}

    if limit == 0.0:
        return {"metric_name": metric_name, "status": "zero_denominator", "ratio": None}

    try:
        ratio = _ensure_finite_float(used / limit, field_name="capacity_ratio")
    except (OverflowError, ZeroDivisionError) as exc:
        raise ValueError("Capacity ratio arithmetic overflowed.") from exc

    return {
        "metric_name": metric_name,
        "status": "ok",
        "ratio": _round_finite(ratio),
        "unit": used_unit,
        "exceeds_limit": ratio > 1.0,
    }


# --- Bounded Series Enforcement & Deterministic Summary Envelope ---


def enforce_series_bounds(
    series_map: Mapping[SeriesIdentity, Sequence[tuple[datetime | str | int | float, float]]],
    *,
    max_metrics: int = MAX_METRICS_PER_INVESTIGATION,
    max_samples_per_metric: int = MAX_SAMPLES_PER_METRIC,
    max_window_seconds: int = MAX_WINDOW_SECONDS,
) -> tuple[dict[tuple[str, ...], list[tuple[str, float]]], dict[str, Any]]:
    """Enforce Phase 6B-Core investigation limits and disclose all truncation."""
    limits = (
        ("max_metrics", max_metrics, MAX_METRICS_PER_INVESTIGATION),
        ("max_samples_per_metric", max_samples_per_metric, MAX_SAMPLES_PER_METRIC),
        ("max_window_seconds", max_window_seconds, MAX_WINDOW_SECONDS),
    )
    for name, value, hard_max in limits:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer.")
        if value > hard_max:
            raise ValueError(f"{name} cannot exceed the hard limit of {hard_max}.")

    items = sorted(series_map.items(), key=lambda kv: kv[0].as_tuple())
    total_metrics = len(items)
    metrics_truncated = total_metrics > max_metrics
    retained_items = items[:max_metrics]

    bounded: dict[tuple[str, ...], list[tuple[str, float]]] = {}
    samples_truncated_metrics: list[str] = []
    window_truncated_metrics: list[str] = []
    samples_truncated_series: list[tuple[str, ...]] = []
    window_truncated_series: list[tuple[str, ...]] = []

    for identity, raw_points in retained_items:
        identity.validate_for_aggregation()
        parsed_points: list[tuple[float, str, float]] = []
        for raw_ts, raw_val in raw_points:
            dt = _parse_utc_datetime(raw_ts)
            iso = dt.isoformat().replace("+00:00", "Z")
            val = _ensure_finite_float(raw_val, field_name="series_value")
            parsed_points.append((dt.timestamp(), iso, val))
        parsed_points.sort(key=lambda item: (item[0], item[1], item[2]))

        if parsed_points:
            newest_epoch = parsed_points[-1][0]
            cutoff = newest_epoch - max_window_seconds
            in_window = [p for p in parsed_points if p[0] >= cutoff]
            if len(in_window) < len(parsed_points):
                window_truncated_metrics.append(identity.metric_name)
                window_truncated_series.append(identity.as_tuple())
            parsed_points = in_window

        if len(parsed_points) > max_samples_per_metric:
            samples_truncated_metrics.append(identity.metric_name)
            samples_truncated_series.append(identity.as_tuple())
            parsed_points = parsed_points[-max_samples_per_metric:]

        bounded[identity.as_tuple()] = [(iso, val) for _, iso, val in parsed_points]

    disclosure = {
        "total_metrics_input": total_metrics,
        "retained_metrics_count": len(bounded),
        "metrics_truncated": metrics_truncated,
        "samples_truncated_metrics": sorted(set(samples_truncated_metrics)),
        "window_truncated_metrics": sorted(set(window_truncated_metrics)),
        "samples_truncated_series": [
            dict(zip(
                ("cluster_id", "namespace", "resource_kind", "resource_name",
                 "subresource_or_container", "metric_name", "unit", "source_semantics"),
                identity,
            ))
            for identity in sorted(set(samples_truncated_series))
        ],
        "window_truncated_series": [
            dict(zip(
                ("cluster_id", "namespace", "resource_kind", "resource_name",
                 "subresource_or_container", "metric_name", "unit", "source_semantics"),
                identity,
            ))
            for identity in sorted(set(window_truncated_series))
        ],
        "any_truncated": bool(
            metrics_truncated or samples_truncated_metrics or window_truncated_metrics
        ),
        "limits": {
            "max_metrics_per_investigation": max_metrics,
            "max_samples_per_metric": max_samples_per_metric,
            "max_window_seconds": max_window_seconds,
        },
    }
    return bounded, disclosure


def serialize_deterministic_json(payload: Any) -> str:
    """Serialize payload to canonical JSON, rejecting NaN and Infinity."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def build_bounded_summary_envelope(
    findings: Sequence[Mapping[str, Any]],
    *,
    truncation_disclosure: Mapping[str, Any] | None = None,
    max_bytes: int = MAX_SUMMARY_ENVELOPE_BYTES,
) -> dict[str, Any]:
    """Build a deterministic UTF-8 bounded summary including its byte count."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer.")
    if max_bytes > MAX_SUMMARY_ENVELOPE_BYTES:
        raise ValueError(
            f"max_bytes cannot exceed the hard limit of {MAX_SUMMARY_ENVELOPE_BYTES}."
        )

    ordered_findings = list(findings)

    def _assemble(items: list[Mapping[str, Any]], truncated_flag: bool) -> dict[str, Any]:
        return {
            "schema_version": "6b-core-v1",
            "findings": items,
            "finding_count": len(items),
            "total_findings_input": len(ordered_findings),
            "truncated": truncated_flag or bool(
                (truncation_disclosure or {}).get("any_truncated", False)
            ),
            "envelope_truncated": truncated_flag,
            "dropped_finding_count": len(ordered_findings) - len(items),
            "max_bytes": max_bytes,
            "truncation_disclosure": dict(truncation_disclosure or {}),
            "serialized_utf8_bytes": 0,
        }

    def _finalize(items: list[Mapping[str, Any]], truncated_flag: bool):
        result = _assemble(items, truncated_flag)
        # Iterate until the decimal byte-count field reaches its fixed point.
        for _ in range(8):
            actual = len(serialize_deterministic_json(result).encode("utf-8"))
            if result["serialized_utf8_bytes"] == actual:
                return result, actual
            result["serialized_utf8_bytes"] = actual
        raise ValueError("Summary envelope byte accounting did not converge.")

    kept: list[Mapping[str, Any]] = []
    envelope_truncated = False

    empty_result, empty_size = _finalize([], bool(ordered_findings))
    if empty_size > max_bytes:
        raise ValueError(f"Summary envelope metadata alone exceeds max_bytes={max_bytes}.")

    for item in ordered_findings:
        candidate = kept + [item]
        candidate_result, candidate_size = _finalize(candidate, envelope_truncated)
        if candidate_size <= max_bytes:
            kept.append(item)
        else:
            envelope_truncated = True
            break

    if len(kept) < len(ordered_findings):
        envelope_truncated = True

    result, final_bytes = _finalize(kept, envelope_truncated)
    if final_bytes > max_bytes:
        raise ValueError(f"Summary envelope exceeds max_bytes={max_bytes}.")
    return result
