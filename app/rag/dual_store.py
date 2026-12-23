"""ChromaDB coexistence, observable dual-write, and drift reconciliation helper.

Design rules:
  - Existing Chroma data is NEVER deleted or modified by this module.
  - Does NOT assume Chroma and PostgreSQL can share one atomic transaction.
  - Logs/returns explicit partial-write states for safe retry/reconciliation.
  - Production retrieval stays on Chroma by default until ``RAG_BACKEND=pgvector``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class DualWriteResult:
    source_identifier: str
    pg_status: str
    chroma_status: str
    consistent: bool
    warnings: list[str] = field(default_factory=list)


@dataclass
class StoreDriftReport:
    only_in_chroma: list[str]
    only_in_pgvector: list[str]
    hash_mismatches: list[str]
    in_sync_count: int

    @property
    def is_clean(self) -> bool:
        return not (self.only_in_chroma or self.only_in_pgvector or self.hash_mismatches)


def execute_dual_write(
    *,
    source_identifier: str,
    write_pg: Callable[[], str],
    write_chroma: Callable[[], str] | None = None,
) -> DualWriteResult:
    """Write to PostgreSQL and optionally Chroma without assuming cross-DB atomicity."""
    warnings: list[str] = []
    try:
        pg_status = write_pg()
    except Exception as exc:
        pg_status = "failed"
        warnings.append(f"pgvector write failed: {type(exc).__name__}")

    if write_chroma is None:
        return DualWriteResult(
            source_identifier=source_identifier,
            pg_status=pg_status,
            chroma_status="skipped",
            consistent=(pg_status in ("indexed", "skipped_unchanged")),
            warnings=warnings,
        )

    try:
        chroma_status = write_chroma()
    except Exception as exc:
        chroma_status = "failed"
        warnings.append(f"chroma write failed: {type(exc).__name__}")

    pg_ok = pg_status in ("indexed", "skipped_unchanged")
    chroma_ok = chroma_status in ("indexed", "skipped_unchanged", "ok")
    consistent = pg_ok and chroma_ok
    if pg_ok != chroma_ok:
        warnings.append(
            f"Store divergence detected (pg={pg_status}, chroma={chroma_status}); "
            "schedule reconciliation retry."
        )
    return DualWriteResult(
        source_identifier=source_identifier,
        pg_status=pg_status,
        chroma_status=chroma_status,
        consistent=consistent,
        warnings=warnings,
    )


def compare_store_manifests(
    *,
    pg_manifest: dict[str, str],
    chroma_manifest: dict[str, str],
) -> StoreDriftReport:
    """Compare {source_identifier: content_hash} snapshots across PG and Chroma."""
    pg_keys = set(pg_manifest.keys())
    chroma_keys = set(chroma_manifest.keys())

    only_in_chroma = sorted(chroma_keys - pg_keys)
    only_in_pg = sorted(pg_keys - chroma_keys)
    hash_mismatches = sorted(
        k for k in (pg_keys & chroma_keys) if pg_manifest[k] != chroma_manifest[k]
    )
    in_sync = len((pg_keys & chroma_keys)) - len(hash_mismatches)
    return StoreDriftReport(
        only_in_chroma=only_in_chroma,
        only_in_pgvector=only_in_pg,
        hash_mismatches=hash_mismatches,
        in_sync_count=in_sync,
    )
