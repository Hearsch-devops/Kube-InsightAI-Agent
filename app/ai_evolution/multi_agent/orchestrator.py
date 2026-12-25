"""Central Investigation Orchestrator with non-blocking deadlines, cancellation, and concurrency limits.

IMPORTANT LIMITATION (Python threading model):
Python threads cannot be forcibly terminated once executing a blocking call.
Instead of using `with ThreadPoolExecutor(...)` (which blocks on `shutdown(wait=True)`),
this orchestrator enforces:
  1. A bounded global semaphore across simultaneous investigations.
  2. Non-blocking executor teardown (`shutdown(wait=False, cancel_futures=True)`).
  3. Per-specialist and total investigation deadlines on BOTH Wave 1 and Wave 2.
  4. Cooperative `threading.Event` cancellation propagation.
  5. Explicit tracking of unfinished/abandoned tasks (`abandoned_specialists`).
Injected adapters MUST enforce their own socket/HTTP/client timeouts.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from app.ai_evolution.config import AIEvolutionConfig
from app.ai_evolution.multi_agent.contracts import (
    ConflictRecord,
    ConsolidatedInvestigationResult,
    EvidenceKind,
    InvestigationRequest,
    SpecialistExecutionRecord,
    SpecialistFinding,
    SpecialistStatus,
)
from app.ai_evolution.multi_agent.specialists import BaseSpecialist

# Bound simultaneous active investigations process-wide to prevent thread exhaustion.
_DEFAULT_MAX_CONCURRENT_INVESTIGATIONS = 8
_INVESTIGATION_SEMAPHORE = threading.BoundedSemaphore(_DEFAULT_MAX_CONCURRENT_INVESTIGATIONS)


def detect_conflicts(findings: Sequence[SpecialistFinding]) -> list[ConflictRecord]:
    """Identify contradictory findings sharing the same claim_key and resource_identity."""
    buckets: dict[tuple[str, str], list[SpecialistFinding]] = {}
    for f in findings:
        if f.claim_key and f.claim_polarity in {"healthy", "degraded"}:
            buckets.setdefault((f.resource_identity, f.claim_key), []).append(f)

    conflicts: list[ConflictRecord] = []
    for (resource_id, claim_key), items in sorted(buckets.items()):
        polarities = {i.claim_polarity for i in items}
        if len(polarities) > 1:
            conflicts.append(
                ConflictRecord(
                    claim_key=claim_key,
                    resource_identity=resource_id,
                    finding_ids=tuple(i.finding_id for i in items),
                    specialists=tuple(sorted({i.specialist_id for i in items})),
                    summary=f"Conflicting assessments for '{claim_key}' on {resource_id}: {sorted(polarities)}",
                    resolution_status="unresolved",
                    confidence_penalty=0.2,
                )
            )
    return conflicts


class InvestigationConcurrencyLimitError(RuntimeError):
    """Raised when simultaneous active investigations exceed the configured limit."""


@dataclass
class _ActiveTaskTracker:
    """Tracks unfinished worker threads so abandoned task accumulation is observable."""

    lock: threading.Lock
    count: int = 0
    abandoned_ids: deque[str] | None = None

    def __post_init__(self) -> None:
        if self.abandoned_ids is None:
            self.abandoned_ids = deque(maxlen=256)


_GLOBAL_TRACKER = _ActiveTaskTracker(lock=threading.Lock())
_DEFAULT_MAX_CONCURRENT_WORKERS = 16
_WORKER_PERMITS = threading.BoundedSemaphore(_DEFAULT_MAX_CONCURRENT_WORKERS)

class _PermitGuard:
    """Thread-safe exact-once release guard for an acquired worker permit.

    Guarantees a permit acquired before pool.submit() is released strictly once:
      - Normal completion or exception inside worker: worker's finally calls release().
      - Future cancelled while queued (never started): done callback calls release().
      - pool.submit() raises before scheduling: submit except block calls release().
      - Caller timeout while worker is running: caller NEVER calls release();
        the running worker retains its permit until its finally block executes.
      - Race between cancellation and startup: internal lock prevents double release.
    """

    def __init__(self, semaphore: threading.BoundedSemaphore) -> None:
        self._semaphore = semaphore
        self._lock = threading.Lock()
        self._released = False

    @property
    def released(self) -> bool:
        with self._lock:
            return self._released

    def release(self) -> bool:
        with self._lock:
            if self._released:
                return False
            self._released = True
        self._semaphore.release()
        return True



def get_unfinished_worker_count() -> int:
    """Return current number of active/unfinished specialist worker threads."""
    with _GLOBAL_TRACKER.lock:
        return _GLOBAL_TRACKER.count


class InvestigationOrchestrator:
    """Coordinates read-only specialist investigators under strict non-blocking budgets."""

    def __init__(
        self,
        specialists: Sequence[BaseSpecialist],
        *,
        config: AIEvolutionConfig | None = None,
        historical_provider: Callable[[InvestigationRequest], list[dict[str, Any]]] | None = None,
        predictive_provider: Callable[[InvestigationRequest], list[dict[str, Any]]] | None = None,
        investigation_semaphore: threading.BoundedSemaphore | None = None,
        semaphore_wait_seconds: float = 0.25,
        max_abandoned_workers: int = 16,
        worker_permits: threading.BoundedSemaphore | None = None,
    ) -> None:
        self._config = config or AIEvolutionConfig()
        self._specialists = {s.specialist_id: s for s in specialists}
        self._historical_provider = historical_provider
        self._predictive_provider = predictive_provider
        self._semaphore = investigation_semaphore or _INVESTIGATION_SEMAPHORE
        self._semaphore_wait_seconds = max(0.0, float(semaphore_wait_seconds))
        self._max_abandoned_workers = max(1, int(max_abandoned_workers))
        self._worker_permits = worker_permits or _WORKER_PERMITS

    def select_specialists(self, request: InvestigationRequest) -> list[BaseSpecialist]:
        if request.requested_specialists is not None:
            return [
                self._specialists[sid]
                for sid in request.requested_specialists
                if sid in self._specialists
            ]
        selected: list[BaseSpecialist] = []
        incident_type = request.incident_type.strip().lower()
        for spec in self._specialists.values():
            if incident_type == "general" or incident_type in spec.supported_incident_types:
                selected.append(spec)
        return selected

    def _run_one_with_retry(
        self,
        specialist: BaseSpecialist,
        request: InvestigationRequest,
        *,
        cancel_event: threading.Event,
        max_items: int,
        deadline_monotonic: float,
        worker_permit: _PermitGuard | threading.BoundedSemaphore | None = None,
    ) -> tuple[SpecialistExecutionRecord, list[SpecialistFinding]]:
        with _GLOBAL_TRACKER.lock:
            _GLOBAL_TRACKER.count += 1
        try:
            if cancel_event.is_set() or time.monotonic() >= deadline_monotonic:
                return (
                    SpecialistExecutionRecord(
                        specialist_id=specialist.specialist_id,
                        status=SpecialistStatus.CANCELLED,
                        attempts=0,
                        duration_ms=0,
                        llm_calls_used=0,
                        evidence_items_collected=0,
                        error_message="Investigation cancelled or deadline exceeded before specialist start.",
                    ),
                    [],
                )

            start = time.monotonic()
            attempts = 0
            last_error = ""
            max_attempts = 1 + max(0, self._config.max_specialist_retries)

            while attempts < max_attempts:
                if cancel_event.is_set() or time.monotonic() >= deadline_monotonic:
                    break
                attempts += 1
                try:
                    findings, llm_calls = specialist.collect_findings(request, max_items=max_items)
                    duration_ms = int((time.monotonic() - start) * 1000)
                    unavailable_count = sum(1 for f in findings if f.evidence_freshness == "unavailable")
                    if findings and unavailable_count == len(findings):
                        exec_status = SpecialistStatus.FAILED
                        err_msg = findings[0].limitations or "Evidence unavailable from specialist adapter."
                    elif unavailable_count > 0:
                        exec_status = SpecialistStatus.PARTIAL
                        err_msg = f"{unavailable_count} of {len(findings)} evidence item(s) unavailable."
                    else:
                        exec_status = SpecialistStatus.SUCCEEDED
                        err_msg = ""
                    return (
                        SpecialistExecutionRecord(
                            specialist_id=specialist.specialist_id,
                            status=exec_status,
                            attempts=attempts,
                            duration_ms=duration_ms,
                            llm_calls_used=llm_calls,
                            evidence_items_collected=len(findings) - unavailable_count,
                            error_message=err_msg,
                        ),
                        findings,
                    )
                except Exception as exc:  # noqa: BLE001 — isolate specialist failure
                    last_error = f"{type(exc).__name__}: {exc}"

            duration_ms = int((time.monotonic() - start) * 1000)
            status = (
                SpecialistStatus.CANCELLED
                if cancel_event.is_set()
                else SpecialistStatus.TIMED_OUT
                if time.monotonic() >= deadline_monotonic and not last_error
                else SpecialistStatus.FAILED
            )
            return (
                SpecialistExecutionRecord(
                    specialist_id=specialist.specialist_id,
                    status=status,
                    attempts=attempts,
                    duration_ms=duration_ms,
                    llm_calls_used=0,
                    evidence_items_collected=0,
                    error_message=last_error or "Deadline exceeded or cancelled.",
                ),
                [],
            )
        finally:
            with _GLOBAL_TRACKER.lock:
                _GLOBAL_TRACKER.count = max(0, _GLOBAL_TRACKER.count - 1)
            # Release concurrency capacity strictly when the underlying thread exits.
            if worker_permit is not None:
                worker_permit.release()

    def _run_wave_bounded(
        self,
        specs: Sequence[BaseSpecialist],
        request: InvestigationRequest,
        *,
        cancel: threading.Event,
        overall_deadline: float,
        max_workers: int,
        remaining_evidence_fn: Callable[[], int],
        record_fn: Callable[[SpecialistExecutionRecord, list[SpecialistFinding]], None],
        check_llm_budget: bool = False,
        llm_calls_so_far_fn: Callable[[], int] | None = None,
    ) -> list[str]:
        """Execute a wave with non-blocking executor teardown and per-specialist deadlines."""
        if not specs:
            return []

        abandoned: list[str] = []
        pool = ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(specs))))
        try:
            futures: dict[str, tuple[Any, float]] = {}
            for spec in specs:
                now = time.monotonic()
                if cancel.is_set() or now >= overall_deadline:
                    record_fn(
                        SpecialistExecutionRecord(
                            specialist_id=spec.specialist_id,
                            status=SpecialistStatus.CANCELLED,
                            attempts=0,
                            duration_ms=0,
                            llm_calls_used=0,
                            evidence_items_collected=0,
                            error_message="Cancelled or investigation duration budget exceeded.",
                        ),
                        [],
                    )
                    continue
                if check_llm_budget and llm_calls_so_far_fn and llm_calls_so_far_fn() >= self._config.max_llm_calls:
                    record_fn(
                        SpecialistExecutionRecord(
                            specialist_id=spec.specialist_id,
                            status=SpecialistStatus.SKIPPED,
                            attempts=0,
                            duration_ms=0,
                            llm_calls_used=0,
                            evidence_items_collected=0,
                            error_message="LLM call budget exhausted.",
                        ),
                        [],
                    )
                    continue
                if get_unfinished_worker_count() >= self._max_abandoned_workers:
                    record_fn(
                        SpecialistExecutionRecord(
                            specialist_id=spec.specialist_id,
                            status=SpecialistStatus.SKIPPED,
                            attempts=0,
                            duration_ms=0,
                            llm_calls_used=0,
                            evidence_items_collected=0,
                            error_message="Unfinished worker ceiling reached; skipping specialist to protect pool.",
                        ),
                        [],
                    )
                    continue

                # Acquire worker permit before dispatch; guard guarantees exact-once release.
                if not self._worker_permits.acquire(blocking=False):
                    record_fn(
                        SpecialistExecutionRecord(
                            specialist_id=spec.specialist_id,
                            status=SpecialistStatus.SKIPPED,
                            attempts=0,
                            duration_ms=0,
                            llm_calls_used=0,
                            evidence_items_collected=0,
                            error_message="Worker concurrency capacity exhausted by active/timed-out tasks.",
                        ),
                        [],
                    )
                    continue
                guard = _PermitGuard(self._worker_permits)
                spec_deadline = min(now + self._config.specialist_timeout_seconds, overall_deadline)
                try:
                    fut = pool.submit(
                        self._run_one_with_retry,
                        spec,
                        request,
                        cancel_event=cancel,
                        max_items=remaining_evidence_fn(),
                        deadline_monotonic=spec_deadline,
                        worker_permit=guard,
                    )
                except Exception as exc:  # noqa: BLE001 — release permit on failed submission
                    guard.release()
                    record_fn(
                        SpecialistExecutionRecord(
                            specialist_id=spec.specialist_id,
                            status=SpecialistStatus.FAILED,
                            attempts=0,
                            duration_ms=0,
                            llm_calls_used=0,
                            evidence_items_collected=0,
                            error_message=f"Executor submission failed: {type(exc).__name__}: {exc}",
                        ),
                        [],
                    )
                    continue

                # If the future is cancelled while queued (worker never starts), release exactly once.
                fut.add_done_callback(lambda f, g=guard: g.release() if f.cancelled() else None)
                futures[spec.specialist_id] = (fut, spec_deadline)

            for sid, (fut, spec_deadline) in futures.items():
                rem = max(0.01, spec_deadline - time.monotonic())
                try:
                    rec, found = fut.result(timeout=rem)
                    record_fn(rec, found)
                except FuturesTimeoutError:
                    fut.cancel()
                    abandoned.append(sid)
                    with _GLOBAL_TRACKER.lock:
                        if _GLOBAL_TRACKER.abandoned_ids is not None:
                            _GLOBAL_TRACKER.abandoned_ids.append(sid)
                    record_fn(
                        SpecialistExecutionRecord(
                            specialist_id=sid,
                            status=SpecialistStatus.TIMED_OUT,
                            attempts=1,
                            duration_ms=int(self._config.specialist_timeout_seconds * 1000),
                            llm_calls_used=0,
                            evidence_items_collected=0,
                            error_message=(
                                f"Specialist exceeded deadline ({self._config.specialist_timeout_seconds}s); "
                                "caller returned without blocking (underlying thread must honor adapter timeout)."
                            ),
                        ),
                        [],
                    )
        finally:
            # Never block the caller thread waiting on a hung specialist thread.
            pool.shutdown(wait=False, cancel_futures=True)

        return abandoned

    def investigate(
        self,
        request: InvestigationRequest,
        *,
        cancel_event: threading.Event | None = None,
    ) -> ConsolidatedInvestigationResult:
        acquired = self._semaphore.acquire(timeout=self._semaphore_wait_seconds)
        if not acquired:
            raise InvestigationConcurrencyLimitError(
                "Maximum concurrent investigations reached; retry shortly."
            )

        try:
            overall_start = time.monotonic()
            overall_deadline = overall_start + self._config.max_investigation_seconds
            cancel = cancel_event or threading.Event()
            selected = self.select_specialists(request)

            selected_ids = {s.specialist_id for s in selected}
            wave1 = [s for s in selected if not (set(s.depends_on) & selected_ids)]
            wave2 = [s for s in selected if set(s.depends_on) & selected_ids]

            executions: list[SpecialistExecutionRecord] = []
            all_findings: list[SpecialistFinding] = []
            missing_evidence: list[str] = []
            total_llm_calls = 0

            def remaining_evidence_budget() -> int:
                return max(0, self._config.max_evidence_items - len(all_findings))

            def record_result(rec: SpecialistExecutionRecord, found: list[SpecialistFinding]) -> None:
                nonlocal total_llm_calls
                executions.append(rec)
                total_llm_calls += rec.llm_calls_used
                if rec.status != SpecialistStatus.SUCCEEDED:
                    missing_evidence.append(f"{rec.specialist_id}:{rec.status.value}")
                all_findings.extend(found[: remaining_evidence_budget()])

            # Wave 1: bounded parallel execution with non-blocking teardown.
            abandoned = self._run_wave_bounded(
                wave1,
                request,
                cancel=cancel,
                overall_deadline=overall_deadline,
                max_workers=self._config.max_specialist_concurrency,
                remaining_evidence_fn=remaining_evidence_budget,
                record_fn=record_result,
            )

            # Wave 2: pass an immutable snapshot of Wave 1 findings via request.context.
            wave2_request = request
            if wave2:
                wave1_snapshot = tuple(
                    {
                        "finding_id": f.finding_id,
                        "specialist_id": f.specialist_id,
                        "resource_kind": f.resource_kind,
                        "resource_name": f.resource_name,
                        "resource_uid": f.resource_uid,
                        "category": f.category,
                        "severity": f.severity,
                        "claim_key": f.claim_key,
                        "claim_polarity": f.claim_polarity,
                        "evidence_refs": list(f.supporting_evidence_refs),
                    }
                    for f in all_findings[:25]
                )
                merged_ctx = dict(request.context or {})
                merged_ctx["wave1_findings"] = wave1_snapshot
                wave2_request = InvestigationRequest(
                    cluster_id=request.cluster_id,
                    namespace=request.namespace,
                    workload=request.workload,
                    incident_type=request.incident_type,
                    symptom_codes=request.symptom_codes,
                    correlation_id=request.correlation_id,
                    requested_specialists=request.requested_specialists,
                    context=merged_ctx,
                )

            # Wave 2: sequential dependent specialists (max_workers=1) with identical timeout protection.
            abandoned.extend(
                self._run_wave_bounded(
                    wave2,
                    wave2_request,
                    cancel=cancel,
                    overall_deadline=overall_deadline,
                    max_workers=1,
                    remaining_evidence_fn=remaining_evidence_budget,
                    record_fn=record_result,
                    check_llm_budget=True,
                    llm_calls_so_far_fn=lambda: total_llm_calls,
                )
            )

            historical = tuple(self._historical_provider(request) if self._historical_provider else ())
            predictive = tuple(self._predictive_provider(request) if self._predictive_provider else ())

            conflicts = detect_conflicts(all_findings)
            incomplete = any(e.status != SpecialistStatus.SUCCEEDED for e in executions) or bool(abandoned)

            observed_degraded = [
                f for f in all_findings
                if f.evidence_kind in {EvidenceKind.OBSERVED_FACT, EvidenceKind.DERIVED_FINDING}
                and f.severity in {"critical", "high", "warning"}
            ]
            hypotheses = [f for f in all_findings if f.evidence_kind == EvidenceKind.HYPOTHESIS]

            if observed_degraded:
                top = max(observed_degraded, key=lambda x: x.confidence)
                probable_rc = top.description
                probable_kind = top.evidence_kind
                base_conf = top.confidence
            elif hypotheses:
                top = max(hypotheses, key=lambda x: x.confidence)
                probable_rc = f"Hypothesis (requires verification): {top.description}"
                probable_kind = EvidenceKind.HYPOTHESIS
                base_conf = min(top.confidence, 0.45)
            else:
                probable_rc = "Insufficient evidence to determine root cause."
                probable_kind = EvidenceKind.HYPOTHESIS
                base_conf = 0.0

            penalty = sum(c.confidence_penalty for c in conflicts) + (0.15 if incomplete else 0.0)
            final_conf = round(max(0.0, min(1.0, base_conf - penalty)), 4)

            justification_parts = [f"Base confidence={base_conf:.2f} from {probable_kind.value}"]
            if conflicts:
                justification_parts.append(f"reduced by {len(conflicts)} unresolved conflict(s)")
            if incomplete:
                justification_parts.append("reduced due to incomplete specialist evidence")
            if abandoned:
                justification_parts.append(f"{len(abandoned)} timed-out specialist(s) detached without blocking")

            correlations = tuple(
                f"{a.specialist_id}:{a.category} <-> {b.specialist_id}:{b.category} on {a.resource_identity}"
                for i, a in enumerate(all_findings[:10])
                for b in all_findings[i + 1 : 10]
                if a.specialist_id != b.specialist_id and a.resource_identity == b.resource_identity
            )[:10]

            recommendations = tuple(
                dict.fromkeys(f.recommended_next_step for f in all_findings if f.recommended_next_step)
            )[:10]

            duration_ms = int((time.monotonic() - overall_start) * 1000)
            return ConsolidatedInvestigationResult(
                correlation_id=request.correlation_id,
                cluster_id=request.cluster_id,
                namespace=request.namespace,
                workload=request.workload,
                incident_summary=(
                    f"Investigation {request.correlation_id} for {request.namespace}/{request.workload} "
                    f"in cluster {request.cluster_id}: {len(all_findings)} finding(s), {len(conflicts)} conflict(s)."
                ),
                confirmed_symptoms=request.symptom_codes,
                specialist_executions=tuple(executions),
                findings=tuple(all_findings),
                conflicts=tuple(conflicts),
                evidence_correlations=correlations,
                probable_root_cause=probable_rc,
                probable_root_cause_kind=probable_kind,
                alternative_hypotheses=tuple(h.description for h in hypotheses[:5]),
                confidence=final_conf,
                confidence_justification="; ".join(justification_parts),
                missing_evidence=tuple(missing_evidence),
                recommended_actions=recommendations,
                human_verification_required=True,
                incomplete_evidence=incomplete,
                llm_calls_used=total_llm_calls,
                evidence_items_collected=len(all_findings),
                duration_ms=duration_ms,
                historical_context=historical,
                predictive_risks=predictive,
            )
        finally:
            self._semaphore.release()
