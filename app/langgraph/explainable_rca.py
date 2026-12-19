"""Deterministic Explainable RCA parser and builder for Batch 4, Phase 4C.

Parses an optional fenced ``explainable_rca_json`` trailer from the existing
single ``rca_response()`` LLM output — zero extra LLM invocations.

Security & epistemic guarantees:
- Treats all LLM-generated structured output as untrusted input.
- Validates every cited evidence reference against the canonical ``ref_map``.
- Rejects fabricated references into ``invalid_cited_refs``.
- Keeps supporting, contradicting, unclassified, and unreferenced buckets disjoint.
- Separates ``collection_confidence`` from ``causal_confidence`` (causal confidence
  is conservatively capped at LOW without independent semantic verification).
- Falls back cleanly on missing or malformed trailers without failing ``/api/chat``.
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.langgraph.evidence import (
    DIRECT_EVIDENCE_TOOLS,
    build_evidence_ref_map,
    extract_claimed_evidence_refs,
    redact_secrets_in_obj,
)
from app.langgraph.schemas import (
    EvidenceItem,
    EvidenceStatus,
    ExplainableRcaPayload,
    FindingConfidence,
    FindingStatus,
    RcaHypothesis,
    RcaObservation,
)

MAX_OBSERVATIONS = 25
MAX_HYPOTHESES = 10
MAX_FIELD_CHARS = 600

_TRAILER_PATTERN = re.compile(
    r"```explainable_rca_json\s*\n(.*?)\n```",
    re.DOTALL | re.IGNORECASE,
)

_PROVISIONAL_LIMITATION = (
    "Causal hypotheses remain provisional: deterministic checks validate evidence "
    "reference integrity and collection status only, not semantic entailment."
)


def _bound_str(value: Any, max_len: int = MAX_FIELD_CHARS) -> str:
    if value is None:
        return ""
    text = str(redact_secrets_in_obj(str(value))).strip()
    return text if len(text) <= max_len else text[:max_len] + "...[truncated]"


def _safe_str_list(value: Any, max_items: int = 20) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for entry in value[:max_items]:
        cleaned = _bound_str(entry, 300)
        if cleaned and cleaned not in out:
            out.append(cleaned)
    return out


def extract_explainable_rca_trailer(answer_text: str) -> tuple[str, dict[str, Any] | None, str | None]:
    """Extract and strip `````explainable_rca_json```` block from raw LLM answer.

    Returns ``(clean_markdown_answer, parsed_dict_or_none, parse_error_or_none)``.
    """
    if not isinstance(answer_text, str) or not answer_text:
        return "", None, "empty_answer"

    match = _TRAILER_PATTERN.search(answer_text)
    if not match:
        return answer_text, None, None

    raw_json = match.group(1).strip()
    clean_answer = (answer_text[: match.start()] + answer_text[match.end() :]).strip()
    if not clean_answer:
        clean_answer = answer_text.strip()

    try:
        parsed = json.loads(raw_json)
    except (json.JSONDecodeError, ValueError) as exc:
        return clean_answer, None, f"malformed_json: {type(exc).__name__}"

    if not isinstance(parsed, dict):
        return clean_answer, None, "trailer_not_object"

    return clean_answer, parsed, None


def _compute_collection_confidence(
    supporting_refs: list[str],
    ref_map: dict[str, EvidenceItem],
    has_gaps: bool,
) -> FindingConfidence:
    valid_items = [ref_map[r] for r in supporting_refs if r in ref_map and ref_map[r].status == EvidenceStatus.COLLECTED]
    if not valid_items:
        return FindingConfidence.LOW
    has_direct = any((item.tool_name or "") in DIRECT_EVIDENCE_TOOLS for item in valid_items)
    if has_direct and not has_gaps:
        return FindingConfidence.MEDIUM
    return FindingConfidence.LOW


def _deterministic_observations(evidence_items: list[EvidenceItem]) -> list[RcaObservation]:
    ref_list = list(build_evidence_ref_map(evidence_items).keys())
    observations: list[RcaObservation] = []
    for idx, item in enumerate(evidence_items[:MAX_OBSERVATIONS]):
        observations.append(
            RcaObservation(
                observation_id=f"O{idx + 1}",
                description=_bound_str(item.summary, 400) or f"Operation '{item.tool_name or item.source}' returned {item.status.value}.",
                evidence_refs=[ref_list[idx]],
                resource_id=item.resource_id,
                namespace=item.namespace,
                source=item.tool_name or item.source,
                status=item.status,
                notes=f"Error: {_bound_str(item.error_detail, 200)}" if item.error_detail else None,
            )
        )
    return observations


def build_explainable_rca(
    *,
    answer_text: str,
    evidence_items: list[EvidenceItem],
    investigation_id: str | None = None,
    cluster_id: str | None = None,
    namespace: str | None = None,
    parsed_trailer: dict[str, Any] | None = None,
    parse_error: str | None = None,
) -> ExplainableRcaPayload:
    """Validate structured RCA output against canonical evidence references."""
    ref_map = build_evidence_ref_map(evidence_items)
    prose_refs = extract_claimed_evidence_refs(answer_text)
    invalid_cited: list[str] = []
    valid_prose_unclassified: list[str] = []
    for ref in prose_refs:
        if ref in ref_map:
            if ref not in valid_prose_unclassified:
                valid_prose_unclassified.append(ref)
        elif ref not in invalid_cited:
            invalid_cited.append(ref)

    limitations: list[str] = [_PROVISIONAL_LIMITATION]
    if parse_error:
        limitations.append(f"Structured RCA trailer was unavailable or invalid ({parse_error}); deterministic observations shown instead.")
    elif parsed_trailer is None:
        limitations.append("No structured RCA trailer was provided by the model; prose citations remain unclassified.")

    has_companion_gaps = any(item.status != EvidenceStatus.COLLECTED for item in evidence_items)
    referenced_valid_refs: set[str] = set()
    unresolved_all: list[str] = []

    observations: list[RcaObservation] = []
    hypotheses: list[RcaHypothesis] = []
    alternatives: list[str] = []
    conclusion: str | None = None

    if isinstance(parsed_trailer, dict):
        # Observations
        raw_obs = parsed_trailer.get("observations")
        if isinstance(raw_obs, list):
            for idx, spec in enumerate(raw_obs[:MAX_OBSERVATIONS], start=1):
                if not isinstance(spec, dict):
                    continue
                desc = _bound_str(spec.get("description"))
                if not desc:
                    continue
                valid_obs_refs: list[str] = []
                for ref in spec.get("evidence_refs") or []:
                    if isinstance(ref, str) and ref in ref_map:
                        valid_obs_refs.append(ref)
                        referenced_valid_refs.add(ref)
                    elif isinstance(ref, str) and ref.strip() and ref.strip() not in invalid_cited:
                        invalid_cited.append(ref.strip())
                obs_status = (
                    ref_map[valid_obs_refs[0]].status
                    if valid_obs_refs
                    else EvidenceStatus.EMPTY
                )
                observations.append(
                    RcaObservation(
                        observation_id=_bound_str(spec.get("observation_id") or f"O{idx}", 32) or f"O{idx}",
                        description=desc,
                        evidence_refs=valid_obs_refs,
                        resource_id=ref_map[valid_obs_refs[0]].resource_id if valid_obs_refs else None,
                        namespace=ref_map[valid_obs_refs[0]].namespace if valid_obs_refs else namespace,
                        source=ref_map[valid_obs_refs[0]].tool_name if valid_obs_refs else None,
                        status=obs_status,
                        notes=_bound_str(spec.get("notes"), 240) or None,
                    )
                )

        # Hypotheses
        raw_hyps = parsed_trailer.get("hypotheses")
        if isinstance(raw_hyps, list):
            for idx, spec in enumerate(raw_hyps[:MAX_HYPOTHESES], start=1):
                if not isinstance(spec, dict):
                    continue
                desc = _bound_str(spec.get("description"))
                if not desc:
                    continue

                supporting: list[str] = []
                contradicting: list[str] = []
                unclassified: list[str] = []
                unresolved = _safe_str_list(spec.get("unresolved_requirements"), 15)

                for ref in spec.get("supporting_refs") or []:
                    r = ref.strip() if isinstance(ref, str) else ""
                    if not r:
                        continue
                    if r not in ref_map:
                        if r not in invalid_cited:
                            invalid_cited.append(r)
                        unresolved.append(f"Invalid supporting ref rejected: {r}")
                    elif ref_map[r].status != EvidenceStatus.COLLECTED:
                        unresolved.append(f"Non-collected ref {r} ({ref_map[r].status.value}) cannot support hypothesis.")
                        if r not in unclassified:
                            unclassified.append(r)
                    elif r not in supporting:
                        supporting.append(r)
                        referenced_valid_refs.add(r)

                for ref in spec.get("contradicting_refs") or []:
                    r = ref.strip() if isinstance(ref, str) else ""
                    if not r:
                        continue
                    if r not in ref_map:
                        if r not in invalid_cited:
                            invalid_cited.append(r)
                        unresolved.append(f"Invalid contradicting ref rejected: {r}")
                    elif r not in contradicting:
                        contradicting.append(r)
                        referenced_valid_refs.add(r)

                for ref in spec.get("unclassified_refs") or []:
                    r = ref.strip() if isinstance(ref, str) else ""
                    if not r:
                        continue
                    if r not in ref_map:
                        if r not in invalid_cited:
                            invalid_cited.append(r)
                    elif r not in supporting and r not in contradicting and r not in unclassified:
                        unclassified.append(r)
                        referenced_valid_refs.add(r)

                if contradicting:
                    hyp_status = FindingStatus.CONFLICTING
                elif not supporting:
                    hyp_status = FindingStatus.INCOMPLETE if (has_companion_gaps or unresolved or unclassified) else FindingStatus.UNSUPPORTED
                else:
                    # Conservative cap: never CONFIRMED without independent semantic verification.
                    hyp_status = FindingStatus.LIKELY

                col_conf = _compute_collection_confidence(supporting, ref_map, has_companion_gaps)
                causal_conf = FindingConfidence.LOW
                justification = (
                    f"Collection confidence: {col_conf.value}; causal confidence: {causal_conf.value} "
                    "(provisional reference validation only — semantic entailment not independently verified)."
                )
                unresolved_all.extend(u for u in unresolved if u not in unresolved_all)
                hypotheses.append(
                    RcaHypothesis(
                        hypothesis_id=_bound_str(spec.get("hypothesis_id") or f"H{idx}", 32) or f"H{idx}",
                        description=desc,
                        supporting_refs=supporting,
                        contradicting_refs=contradicting,
                        unclassified_refs=unclassified,
                        alternative_explanations=_safe_str_list(spec.get("alternative_explanations"), 10),
                        unresolved_requirements=unresolved,
                        status=hyp_status,
                        collection_confidence=col_conf,
                        causal_confidence=causal_conf,
                        confidence_justification=justification,
                        verification_scope="llm_classified_reference_validated_only",
                        is_provisional=True,
                    )
                )

        alternatives = _safe_str_list(parsed_trailer.get("alternative_explanations"), 10)
        conclusion = _bound_str(parsed_trailer.get("conclusion"), 500) or None

    if not observations and evidence_items:
        observations = _deterministic_observations(evidence_items)

    # Track unreferenced valid evidence items (do not silently drop them).
    referenced_valid_refs.update(valid_prose_unclassified)
    unreferenced = [ref for ref in ref_map if ref not in referenced_valid_refs]

    return ExplainableRcaPayload(
        investigation_id=investigation_id,
        cluster_id=cluster_id,
        namespace=namespace,
        observations=observations,
        hypotheses=hypotheses,
        alternative_explanations=alternatives,
        unresolved_requirements=unresolved_all,
        unreferenced_evidence_refs=unreferenced,
        invalid_cited_refs=invalid_cited,
        conclusion=conclusion,
        confidence_explanation=(
            "Collection confidence reflects evidence availability; causal confidence is capped at "
            "LOW unless an independent semantic verifier evaluates the claim against raw payloads."
        ),
        limitations=limitations,
        is_provisional=True,
    )


__all__ = [
    "build_explainable_rca",
    "extract_explainable_rca_trailer",
]
