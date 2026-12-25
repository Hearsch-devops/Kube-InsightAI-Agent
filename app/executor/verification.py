"""Bounded Kubernetes post-action verification helpers for Phase 4 executor.

Read-only verification functions polled directly against the executor's
in-cluster AppsV1Api client. Never marks an action verified merely because
the Kubernetes API accepted the mutation request.
"""

from __future__ import annotations

import os
import time
from typing import Any, Callable

from app.services.remediation_lifecycle import (
    VerificationEvidence,
    VerificationPolicy,
    build_verification_evidence,
)


def _positive_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return val if val > 0 else default


def get_rollout_verification_policy() -> VerificationPolicy:
    timeout = _positive_int_env("EXECUTOR_ROLLOUT_TIMEOUT_SECONDS", 120)
    poll = _positive_int_env("EXECUTOR_ROLLOUT_POLL_SECONDS", 5)
    max_attempts = max(1, (timeout // poll) + 1)
    return VerificationPolicy(
        timeout_seconds=timeout,
        poll_interval_seconds=poll,
        max_attempts=max_attempts,
    )


def extract_deployment_snapshot(dep: Any) -> dict[str, Any]:
    """Extract a safe, compact state summary from a Kubernetes V1Deployment."""
    meta = getattr(dep, "metadata", None)
    spec = getattr(dep, "spec", None)
    status = getattr(dep, "status", None)
    annotations = dict(getattr(meta, "annotations", None) or {})
    tmpl_meta = getattr(getattr(spec, "template", None), "metadata", None)
    tmpl_annotations = dict(getattr(tmpl_meta, "annotations", None) or {})
    conditions = []
    for cond in getattr(status, "conditions", None) or []:
        conditions.append(
            {
                "type": getattr(cond, "type", None),
                "status": getattr(cond, "status", None),
                "reason": getattr(cond, "reason", None),
                "message": (getattr(cond, "message", None) or "")[:300],
            }
        )
    return {
        "uid": getattr(meta, "uid", None),
        "generation": getattr(meta, "generation", None),
        "observed_generation": getattr(status, "observed_generation", None),
        "revision": annotations.get("deployment.kubernetes.io/revision"),
        "restarted_at": tmpl_annotations.get("kubectl.kubernetes.io/restartedAt"),
        "desired_replicas": getattr(spec, "replicas", None),
        "updated_replicas": getattr(status, "updated_replicas", None),
        "available_replicas": getattr(status, "available_replicas", None),
        "ready_replicas": getattr(status, "ready_replicas", None),
        "unavailable_replicas": getattr(status, "unavailable_replicas", None),
        "conditions": conditions,
    }


def _evaluate_rollout_state(
    snapshot: dict[str, Any],
    *,
    expected_uid: str,
    min_generation: int | None,
    expected_restarted_at: str | None,
    expected_replicas: int | None = None,
) -> tuple[str | None, list[dict[str, Any]], str]:
    """Return (terminal_outcome_or_None, checks, reason)."""
    checks: list[dict[str, Any]] = []

    live_uid = (snapshot.get("uid") or "").strip()
    if live_uid != expected_uid:
        checks.append(
            {
                "check": "target_uid",
                "passed": False,
                "expected": expected_uid,
                "actual": live_uid,
            }
        )
        return (
            "verification_failed",
            checks,
            "Target Deployment UID changed during rollout verification.",
        )
    checks.append({"check": "target_uid", "passed": True})

    if expected_restarted_at is not None:
        actual_restart = snapshot.get("restarted_at")
        ok = actual_restart == expected_restarted_at
        checks.append(
            {
                "check": "restarted_at_annotation",
                "passed": ok,
                "expected": expected_restarted_at,
                "actual": actual_restart,
            }
        )
        if not ok:
            return None, checks, "Waiting for restartedAt annotation to propagate."

    for cond in snapshot.get("conditions") or []:
        if (
            cond.get("type") == "Progressing"
            and cond.get("status") == "False"
            and cond.get("reason") == "ProgressDeadlineExceeded"
        ):
            checks.append(
                {
                    "check": "progress_deadline",
                    "passed": False,
                    "reason": cond.get("reason"),
                    "message": cond.get("message", ""),
                }
            )
            return (
                "verification_failed",
                checks,
                f"Rollout failed: ProgressDeadlineExceeded ({cond.get('message', '')})",
            )

    observed_gen = snapshot.get("observed_generation")
    if min_generation is not None:
        gen_ok = observed_gen is not None and int(observed_gen) >= int(min_generation)
        checks.append(
            {
                "check": "observed_generation",
                "passed": gen_ok,
                "expected_min": int(min_generation),
                "actual": observed_gen,
            }
        )
        if not gen_ok:
            return None, checks, "Waiting for controller to observe updated generation."

    desired = snapshot.get("desired_replicas")
    if desired is None:
        checks.append(
            {
                "check": "replica_counts",
                "passed": False,
                "detail": "Missing spec.replicas in live Deployment.",
            }
        )
        return None, checks, "Missing desired replica count in live Deployment."

    desired_i = int(desired)
    if expected_replicas is not None and desired_i != int(expected_replicas):
        checks.append(
            {
                "check": "desired_replicas_match",
                "passed": False,
                "expected": int(expected_replicas),
                "actual": desired_i,
            }
        )
        return None, checks, f"Waiting for spec.replicas to match approved target ({expected_replicas})."
    if expected_replicas is not None:
        checks.append(
            {
                "check": "desired_replicas_match",
                "passed": True,
                "expected": int(expected_replicas),
                "actual": desired_i,
            }
        )
    updated_i = int(snapshot.get("updated_replicas") or 0)
    available_i = int(snapshot.get("available_replicas") or 0)
    ready_i = int(snapshot.get("ready_replicas") or 0)

    replicas_ok = (
        updated_i == desired_i
        and available_i >= desired_i
        and ready_i >= desired_i
    )
    checks.append(
        {
            "check": "rollout_replicas",
            "passed": replicas_ok,
            "desired": desired_i,
            "updated": updated_i,
            "available": available_i,
            "ready": ready_i,
        }
    )
    if replicas_ok:
        return (
            "verified",
            checks,
            f"Rollout completed: {updated_i}/{desired_i} updated, {available_i}/{desired_i} available, {ready_i}/{desired_i} ready.",
        )
    return None, checks, "Waiting for Deployment rollout replicas to converge."


def verify_deployment_rollout(
    apps_v1: Any,
    proposal: Any,
    *,
    expected_uid: str,
    min_generation: int | None = None,
    expected_restarted_at: str | None = None,
    expected_replicas: int | None = None,
    policy: VerificationPolicy | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> VerificationEvidence:
    """Poll a Deployment until rollout converges, fails, or hits bounded timeout."""
    pol = policy or get_rollout_verification_policy()
    start = monotonic_fn()
    deadline = start + float(pol.timeout_seconds)
    attempts = 0
    last_snapshot: dict[str, Any] = {}
    last_checks: list[dict[str, Any]] = []
    last_reason = "Rollout verification did not run."

    while attempts < pol.max_attempts:
        attempts += 1
        dep = apps_v1.read_namespaced_deployment(
            name=proposal.resource_name,
            namespace=proposal.namespace,
        )
        last_snapshot = extract_deployment_snapshot(dep)
        outcome, last_checks, last_reason = _evaluate_rollout_state(
            last_snapshot,
            expected_uid=expected_uid,
            min_generation=min_generation,
            expected_restarted_at=expected_restarted_at,
            expected_replicas=expected_replicas,
        )
        if outcome is not None:
            return build_verification_evidence(
                outcome=outcome,  # type: ignore[arg-type]
                proposal=proposal,
                checks=last_checks,
                observed_state=last_snapshot,
                elapsed_seconds=max(0.0, monotonic_fn() - start),
                attempts=attempts,
                reason=last_reason,
            )

        now = monotonic_fn()
        if now >= deadline or attempts >= pol.max_attempts:
            break
        remaining = deadline - now
        sleep_fn(min(float(pol.poll_interval_seconds), max(0.0, remaining)))

    return build_verification_evidence(
        outcome="verification_failed",
        proposal=proposal,
        checks=last_checks,
        observed_state=last_snapshot,
        elapsed_seconds=max(0.0, monotonic_fn() - start),
        attempts=attempts,
        reason=f"Rollout verification timed out after {pol.timeout_seconds}s: {last_reason}",
    )
