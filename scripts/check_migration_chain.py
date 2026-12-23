#!/usr/bin/env python3
"""Offline Alembic migration-chain integrity check (no database connection)."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main() -> int:
    versions = sorted(Path("alembic/versions").glob("*.py"))
    if not versions:
        sys.exit("ERROR: No Alembic migration files found.")

    revs: dict[str, str | None] = {}
    for p in versions:
        txt = p.read_text(encoding="utf-8")
        m_rev = re.search(
            r'^revision\s*(?::\s*str)?\s*=\s*["\']([^"\']+)["\']', txt, re.M
        )
        m_down = re.search(
            r'^down_revision\s*(?::\s*[^=]+)?\s*=\s*(None|["\'][^"\']+["\'])',
            txt,
            re.M,
        )
        if not m_rev or not m_down:
            sys.exit(f"ERROR: Could not parse revision/down_revision in {p}")
        down = None if m_down.group(1) == "None" else m_down.group(1).strip("\"'")
        rev_id = m_rev.group(1)
        if rev_id in revs:
            sys.exit(f"ERROR: Duplicate Alembic revision '{rev_id}' in {p}")
        revs[rev_id] = down

    children: dict[str, list[str]] = {r: [] for r in revs}
    for r, d in revs.items():
        if d is not None:
            if d not in revs:
                sys.exit(f"ERROR: Missing down_revision '{d}' referenced by '{r}'")
            children[d].append(r)

    heads = [r for r, ch in children.items() if not ch]
    if len(heads) != 1:
        sys.exit(f"ERROR: Expected single Alembic head, found {heads}")

    print(f"[ci-migration-chain] ok count={len(revs)} head={heads[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
