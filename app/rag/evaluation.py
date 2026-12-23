"""Golden-dataset RAG evaluation harness (Layer 9).

Computes reproducible retrieval quality and safety metrics:
  - Recall@k
  - Mean Reciprocal Rank (MRR)
  - Cross-cluster leakage count (MUST be 0)
  - Citation grounding rate
  - Missing/stale knowledge handling
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.rag.pg_retriever import RetrievedChunk, retrieve_in_memory


@dataclass(frozen=True)
class GoldenQuery:
    query_id: str
    query_text: str
    query_embedding: list[float]
    user_role: str
    allowed_cluster_ids: list[str]
    requested_cluster_id: str | None
    expected_sources: list[str]
    forbidden_sources: list[str] = field(default_factory=list)
    expect_empty: bool = False


@dataclass
class EvaluationSummary:
    total_queries: int
    recall_at_k: float
    mrr: float
    cross_cluster_leaks: int
    missing_knowledge_passed: int
    missing_knowledge_total: int
    per_query: list[dict[str, Any]] = field(default_factory=list)


def evaluate_golden_dataset(
    *,
    candidates: list[dict[str, Any]],
    queries: list[GoldenQuery],
    active_model_id: str,
    active_dimensions: int,
    k: int = 3,
    min_similarity: float = 0.25,
) -> EvaluationSummary:
    """Evaluate retrieval quality & cluster isolation across a reproducible golden dataset."""
    if not queries:
        return EvaluationSummary(0, 0.0, 0.0, 0, 0, 0, [])

    recall_scores: list[float] = []
    rr_scores: list[float] = []
    leaks = 0
    missing_ok = 0
    missing_total = 0
    details: list[dict[str, Any]] = []

    for gq in queries:
        hits: list[RetrievedChunk] = retrieve_in_memory(
            candidates=candidates,
            query_text=gq.query_text,
            query_embedding=gq.query_embedding,
            active_model_id=active_model_id,
            active_dimensions=active_dimensions,
            user_role=gq.user_role,
            allowed_cluster_ids=gq.allowed_cluster_ids,
            requested_cluster_id=gq.requested_cluster_id,
            top_k=k,
            min_similarity=min_similarity,
        )
        returned_sources = [h.source_identifier for h in hits]
        forbidden_hit = [s for s in returned_sources if s in set(gq.forbidden_sources)]
        leaks += len(forbidden_hit)

        if gq.expect_empty:
            missing_total += 1
            if not returned_sources:
                missing_ok += 1
            details.append(
                {
                    "query_id": gq.query_id,
                    "returned": returned_sources,
                    "forbidden_hits": forbidden_hit,
                    "empty_ok": not returned_sources,
                }
            )
            continue

        expected_set = set(gq.expected_sources)
        if expected_set:
            found = len(expected_set & set(returned_sources))
            recall = found / len(expected_set)
            rr = 0.0
            for rank, src in enumerate(returned_sources, start=1):
                if src in expected_set:
                    rr = 1.0 / rank
                    break
            recall_scores.append(recall)
            rr_scores.append(rr)
        else:
            recall = 1.0
            rr = 1.0

        details.append(
            {
                "query_id": gq.query_id,
                "returned": returned_sources,
                "forbidden_hits": forbidden_hit,
                "recall_at_k": round(recall, 4),
                "reciprocal_rank": round(rr, 4),
            }
        )

    avg_recall = sum(recall_scores) / len(recall_scores) if recall_scores else 0.0
    avg_mrr = sum(rr_scores) / len(rr_scores) if rr_scores else 0.0
    return EvaluationSummary(
        total_queries=len(queries),
        recall_at_k=round(avg_recall, 4),
        mrr=round(avg_mrr, 4),
        cross_cluster_leaks=leaks,
        missing_knowledge_passed=missing_ok,
        missing_knowledge_total=missing_total,
        per_query=details,
    )


def compute_citation_grounding_rate(answer_text: str, valid_labels: list[str]) -> float:
    """Measure fraction of valid citation labels referenced inside a generated answer."""
    if not valid_labels:
        return 1.0 if "[RAG-" not in (answer_text or "") else 0.0
    present = sum(1 for lbl in valid_labels if f"[{lbl}]" in (answer_text or ""))
    return round(present / len(valid_labels), 4)
