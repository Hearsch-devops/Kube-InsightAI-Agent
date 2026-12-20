"""Focused unit tests for Phase 6B-Core pure-Python statistical intelligence."""

from datetime import datetime, timedelta, timezone
import json
import math

import pytest

from app.langgraph.statistical_intelligence import (
    MAX_SUMMARY_ENVELOPE_BYTES,
    MetricSample,
    SeriesIdentity,
    build_bounded_summary_envelope,
    compute_capacity_ratio,
    compute_linear_trend,
    compute_mad,
    compute_median,
    compute_modified_z_score,
    compute_r7_percentiles,
    enforce_series_bounds,
    group_samples_by_identity,
    normalize_utc_timestamp,
    serialize_deterministic_json,
)


def _identity(metric_name: str = "cpu_usage", cluster_id: str = "cluster-a") -> SeriesIdentity:
    return SeriesIdentity(
        cluster_id=cluster_id,
        namespace="default",
        resource_kind="Pod",
        resource_name="api-0",
        subresource_or_container="api",
        metric_name=metric_name,
        unit="cores",
        source_semantics="gauge",
    )


def test_median_and_mad_deterministic():
    assert compute_median([3, 1, 2]) == 2.0
    assert compute_median([4, 1, 3, 2]) == 2.5
    med, mad = compute_mad([1, 1, 2, 2, 4, 6, 9])
    assert med == 2.0
    assert mad == 1.0


def test_modified_z_score_gates_and_zero_mad():
    # Insufficient baseline (< 12)
    short = compute_modified_z_score(10.0, [1.0] * 11)
    assert short["status"] == "insufficient_samples"
    assert short["modified_z_score"] is None
    assert short["severity"] == "unsupported"

    # Zero MAD (no epsilon workaround)
    flat = compute_modified_z_score(10.0, [5.0] * 12)
    assert flat["status"] == "zero_mad"
    assert flat["modified_z_score"] is None
    assert flat["severity"] == "unsupported"
    assert flat["mad"] == 0.0

    # Clear anomaly (abs(z) > 3.5)
    baseline = [10, 11, 10, 9, 10, 11, 9, 10, 10, 11, 9, 10]
    res = compute_modified_z_score(25.0, baseline)
    assert res["status"] == "ok"
    assert res["is_anomaly"] is True
    assert abs(res["modified_z_score"]) > 3.5


def test_r7_percentiles_and_sample_gates():
    small = compute_r7_percentiles([1, 2, 3, 4])
    assert small["p50"]["status"] == "insufficient_samples"
    assert small["p95"]["status"] == "insufficient_samples"
    assert small["p99"]["status"] == "insufficient_samples"

    five = compute_r7_percentiles([1, 2, 3, 4, 5])
    assert five["p50"]["status"] == "ok"
    assert five["p50"]["value"] == 3.0
    assert five["p95"]["status"] == "insufficient_samples"

    twenty = compute_r7_percentiles(list(range(1, 21)))
    assert twenty["p95"]["status"] == "ok"
    # R-7 for n=20, q=0.95: h=18.05 -> 19 + 0.05*(20-19) = 19.05
    assert twenty["p95"]["value"] == 19.05
    assert twenty["p99"]["status"] == "insufficient_samples"

    hundred = compute_r7_percentiles(list(range(1, 101)))
    assert hundred["p99"]["status"] == "ok"
    # R-7 for n=100, q=0.99: h=98.01 -> 99 + 0.01*(100-99) = 99.01
    assert hundred["p99"]["value"] == 99.01


def test_linear_trend_and_timestamp_edge_cases():
    base = datetime(2026, 12, 20, 0, 0, 0, tzinfo=timezone.utc)
    pts = [(base + timedelta(seconds=i * 60), float(i * 2)) for i in range(6)]
    res = compute_linear_trend(pts)
    assert res["status"] == "ok"
    assert res["causal_inference"] is False
    assert math.isclose(res["slope_per_second"], 2.0 / 60.0, rel_tol=1e-6)
    assert res["r_squared"] == 1.0
    assert res["direction"] == "increasing"

    # Insufficient unique timestamps
    assert compute_linear_trend(pts[:5])["status"] == "insufficient_samples"

    # Duplicate timestamps flagged explicitly
    dup = pts + [(pts[0][0], 99.0)]
    assert compute_linear_trend(dup)["status"] == "duplicate_timestamps"

    # Invalid timestamps counted cleanly
    with_invalid = [("not-a-timestamp", 1.0)] + pts[:5]
    inv_res = compute_linear_trend(with_invalid)
    assert inv_res["invalid_timestamp_count"] == 1
    assert inv_res["status"] == "insufficient_samples"

    # Zero value variance
    flat = [(base + timedelta(seconds=i * 60), 7.0) for i in range(6)]
    flat_res = compute_linear_trend(flat)
    assert flat_res["status"] == "zero_value_variance"
    assert flat_res["slope_per_second"] == 0.0
    assert flat_res["r_squared"] is None


def test_capacity_ratio_validation():
    ok = compute_capacity_ratio(
        metric_name="memory_usage", used_value=750, limit_value=1000, used_unit="bytes", limit_unit="bytes"
    )
    assert ok["status"] == "ok"
    assert ok["ratio"] == 0.75

    assert compute_capacity_ratio(
        metric_name="memory_usage", used_value=10, limit_value=0, used_unit="bytes", limit_unit="bytes"
    )["status"] == "zero_denominator"
    assert compute_capacity_ratio(
        metric_name="memory_usage", used_value=10, limit_value=-5, used_unit="bytes", limit_unit="bytes"
    )["status"] == "negative_denominator"
    assert compute_capacity_ratio(
        metric_name="memory_usage", used_value=-1, limit_value=10, used_unit="bytes", limit_unit="bytes"
    )["status"] == "negative_used_value"
    assert compute_capacity_ratio(
        metric_name="memory_usage", used_value=1, limit_value=10, used_unit="cores", limit_unit="millicores"
    )["status"] == "unit_mismatch"
    assert compute_capacity_ratio(
        metric_name="memory_usage", used_value=None, limit_value=10, used_unit="bytes", limit_unit="bytes"
    )["status"] == "missing_input"


def test_eight_part_series_identity_isolation():
    id_a = _identity("cpu_usage", "cluster-a")
    id_b = _identity("cpu_usage", "cluster-b")
    grouped = group_samples_by_identity(
        [
            MetricSample(id_a, "2026-12-20T00:00:00Z", 1.0),
            MetricSample(id_b, "2026-12-20T00:00:00Z", 2.0),
        ]
    )
    assert len(grouped) == 2

    bad = _identity("cpu_usage", "")
    with pytest.raises(ValueError, match="cluster_id"):
        group_samples_by_identity([MetricSample(bad, "2026-12-20T00:00:00Z", 1.0)])


def test_series_bounds_and_truncation_disclosure():
    base = datetime(2026, 12, 20, 0, 0, 0, tzinfo=timezone.utc)
    series = {
        _identity(f"m{i:02d}"): [
            (base + timedelta(seconds=j * 60), float(j)) for j in range(10)
        ]
        for i in range(28)
    }
    bounded, disclosure = enforce_series_bounds(series)
    assert len(bounded) == 25
    assert disclosure["metrics_truncated"] is True
    assert disclosure["any_truncated"] is True

    # Window > 24h & samples > 1000
    many = {
        _identity("cpu_long"): [
            (base + timedelta(seconds=j * 120), float(j)) for j in range(1100)
        ]
    }
    bounded_many, disc_many = enforce_series_bounds(many)
    assert len(list(bounded_many.values())[0]) <= 1000
    assert disc_many["window_truncated_metrics"] == ["cpu_long"]


def test_bounded_summary_envelope_and_nan_inf_rejection():
    big_findings = [{"id": f"f-{i:04d}", "payload": "x" * 200} for i in range(300)]
    env = build_bounded_summary_envelope(big_findings)
    assert env["envelope_truncated"] is True
    assert env["dropped_finding_count"] > 0
    assert env["serialized_utf8_bytes"] <= MAX_SUMMARY_ENVELOPE_BYTES
    assert len(serialize_deterministic_json(env).encode("utf-8")) <= MAX_SUMMARY_ENVELOPE_BYTES

    with pytest.raises(ValueError):
        serialize_deterministic_json({"x": float("nan")})
    with pytest.raises(ValueError):
        serialize_deterministic_json({"x": float("inf")})
    with pytest.raises(ValueError):
        compute_median([1.0, float("nan")])
    assert normalize_utc_timestamp("2026-12-20T05:30:00+05:30") == "2026-12-20T00:00:00Z"
    assert json.loads(serialize_deterministic_json({"b": 1, "a": 2})) == {"a": 2, "b": 1}


def test_phase6b_fixed_gates_and_hard_limits():
    with pytest.raises(ValueError):
        compute_modified_z_score(1.0, [1.0] * 12, min_baseline_samples=1)
    with pytest.raises(ValueError):
        compute_modified_z_score(1.0, [1.0] * 12, threshold=2.0)

    points = [
        (datetime(2026, 12, 20, 0, i, tzinfo=timezone.utc), float(i))
        for i in range(6)
    ]
    with pytest.raises(ValueError):
        compute_linear_trend(points, min_unique_timestamps=2)

    with pytest.raises(ValueError):
        enforce_series_bounds({}, max_metrics=26)
    with pytest.raises(ValueError):
        enforce_series_bounds({}, max_samples_per_metric=1001)
    with pytest.raises(ValueError):
        enforce_series_bounds({}, max_window_seconds=86401)

    with pytest.raises(ValueError):
        build_bounded_summary_envelope([], max_bytes=MAX_SUMMARY_ENVELOPE_BYTES + 1)


def test_phase6b_extreme_finite_median_and_percentile():
    largest = float.fromhex("0x1.fffffffffffffp+1023")
    assert compute_median([largest, largest]) == largest
    assert compute_median([-largest, largest]) == 0.0

    # Convex R-7 interpolation remains finite across opposite-sign endpoints.
    result = compute_r7_percentiles([-largest, -largest, 0.0, largest, largest])
    assert result["p50"]["status"] == "ok"
    assert math.isfinite(result["p50"]["value"])


def test_phase6b_summary_byte_count_includes_its_own_field():
    findings = [{"message": "é漢字", "id": str(i)} for i in range(200)]
    envelope = build_bounded_summary_envelope(findings)
    actual = len(serialize_deterministic_json(envelope).encode("utf-8"))
    assert envelope["serialized_utf8_bytes"] == actual
    assert actual <= MAX_SUMMARY_ENVELOPE_BYTES


def test_phase6b_truncation_disclosure_uses_complete_identity():
    base = datetime(2026, 12, 20, tzinfo=timezone.utc)
    first = _identity("same_metric", "cluster-a")
    second = SeriesIdentity(
        cluster_id="cluster-b",
        namespace="default",
        resource_kind="Pod",
        resource_name="api-0",
        subresource_or_container="api",
        metric_name="same_metric",
        unit="cores",
        source_semantics="gauge",
    )
    data = {
        first: [(base + timedelta(seconds=i), float(i)) for i in range(1001)],
        second: [(base + timedelta(seconds=i), float(i)) for i in range(1001)],
    }
    _, disclosure = enforce_series_bounds(data)
    assert disclosure["samples_truncated_metrics"] == ["same_metric"]
    assert len(disclosure["samples_truncated_series"]) == 2
    assert {
        item["cluster_id"] for item in disclosure["samples_truncated_series"]
    } == {"cluster-a", "cluster-b"}
