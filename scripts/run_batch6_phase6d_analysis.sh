#!/usr/bin/env bash
# Kube-InsightAI-Agentv2.0 — Batch 6 Phase 6D Deep Analysis
# READ-ONLY: inspects lifecycle attestation and warning-metadata semantics.
# Usage: bash scripts/run_batch6_phase6d_analysis.sh [--full]
#
# Does not modify application code, tests, configuration, Git state,
# Kubernetes resources, databases, or deployment state.

set -uo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel 2>/dev/null)" || {
    echo "ERROR: Run this script from inside the Git repository."
    exit 1
}
cd "$ROOT_DIR"

FULL="${1:-}"
if [[ -n "$FULL" && "$FULL" != "--full" ]]; then
    echo "Usage: bash scripts/run_batch6_phase6d_analysis.sh [--full]"
    exit 2
fi

section() {
    echo
    echo "================================================================"
    echo "$1"
    echo "================================================================"
}

search_context() {
    local pattern="$1"
    shift
    grep -nE -C 5 "$pattern" "$@" 2>/dev/null || true
}

section "PHASE 6D DEEP ANALYSIS — READ-ONLY"
echo "Repository: $ROOT_DIR"
echo "Branch: $(git branch --show-current 2>/dev/null || echo unknown)"
echo "Commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
echo "Date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "Mode: ${FULL:-focused}"

section "1. GIT STATE — PRESERVATION CHECK"
git status --short --branch
echo
echo "Existing Phase 6 analysis scripts:"
find scripts -maxdepth 1 -type f -name '*batch6*' -printf '%f\n' | sort

section "2. PHASE 6D CONTRACT AND SAFETY PRIMITIVES"
search_context \
    'attest|lifecycle|negative_oom|preserve_warning_tristate|has_warnings|is_truncated|warning_multiplier|source_independence|tri.state|provenance' \
    app/langgraph/cross_signal_correlation.py

section "3. LIFECYCLE ATTESTATION — DEFINITIONS, INPUTS AND CALLERS"
grep -RInE -C 5 \
    'has_authoritative_full_lifecycle_attestation|classify_negative_oom_evidence|lifecycle.attestation|lifecycle_coverage|full_lifecycle|ContainerIncarnation|window_overlaps' \
    app tests \
    --include='*.py' 2>/dev/null || true

section "4. WARNING METADATA — DEFINITIONS, INPUTS AND PROPAGATION"
grep -RInE -C 5 \
    'has_warnings|warning_multiplier_applied|warning_metadata|warning_metadata_provenance|preserve_warning_tristate|is_truncated|warning(s)?[[:space:]]*[:=]|warnings[[:space:]]*[:=]' \
    app tests \
    --include='*.py' 2>/dev/null || true

section "5. EVIDENCE SCHEMA AND PROVENANCE"
search_context \
    'class EvidenceItem|class EvidenceStatus|class FindingAssessment|source:|tool_name:|cluster_id:|observed_at:|error_detail:|relevance:|warning|attest|coverage' \
    app/langgraph/schemas.py

section "6. EVIDENCE NORMALIZATION AND ASSESSMENT"
search_context \
    'def normalize_mcp_step_result|def normalize|def assess_evidence|EvidenceStatus.ERROR|EvidenceStatus.EMPTY|EvidenceStatus.SKIPPED|EvidenceStatus.COLLECTED|missing|companion|warning|provenance' \
    app/langgraph/evidence.py

section "7. RCA CONFIDENCE AND WARNING PROPAGATION"
search_context \
    'def _compute_collection_confidence|def build_explainable_rca|has_companion_gaps|collection_confidence|causal_confidence|warning|attest|EvidenceStatus' \
    app/langgraph/explainable_rca.py

section "8. GRAPH AND INVESTIGATION DATA FLOW"
grep -RInE -C 4 \
    'normalize_mcp_step_result|assess_evidence|build_explainable_rca|classify_negative_oom_evidence|has_warnings|warning|attest|evidence_items|evidence_refs' \
    app/langgraph \
    --include='*.py' 2>/dev/null || true

section "9. EVIDENCE PRESENTATION AND TRACEABILITY"
for f in \
    app/langgraph/evidence_explorer.py \
    app/langgraph/timeline.py \
    app/langgraph/traceability.py
do
    if [[ -f "$f" ]]; then
        echo
        echo "--- $f"
        search_context \
            'EvidenceItem|source|tool_name|observed_at|status|warning|attest|provenance|confidence|error_detail' \
            "$f"
    fi
done

section "10. PHASE 6D TEST COVERAGE"
for f in \
    tests/test_batch6_phase6d_safe_core.py \
    tests/test_batch3_evidence.py \
    tests/test_batch3_langgraph_baseline.py
do
    if [[ -f "$f" ]]; then
        echo
        echo "--- $f"
        grep -nE \
            '^class Test|^def test_|^async def test_|attest|lifecycle|warning|tristate|provenance|confidence|EvidenceStatus|negative_oom' \
            "$f" || true
    else
        echo "MISSING: $f"
    fi
done

section "11. ALL RELATED TEST AND IMPLEMENTATION FILES"
grep -RIlE \
    'attest|lifecycle|negative_oom|warning_metadata|preserve_warning_tristate|has_warnings' \
    app tests \
    --include='*.py' 2>/dev/null | sort -u

section "12. DEFERRED CROSS-PHASE CONTRACT MARKERS"
grep -RInE -C 3 \
    'Phase 6D|phase 6d|lifecycle.coverage|warning.metadata|provenance|unresolved contract|deferred|not yet resolved' \
    app/langgraph tests \
    --include='*.py' 2>/dev/null || true

if [[ "$FULL" == "--full" ]]; then
    section "13. FULL SOURCE — CROSS-SIGNAL CORRELATION"
    cat app/langgraph/cross_signal_correlation.py

    section "14. FULL SOURCE — EVIDENCE SCHEMA"
    cat app/langgraph/schemas.py

    section "15. FULL SOURCE — PHASE 6D SAFE-CORE TESTS"
    cat tests/test_batch6_phase6d_safe_core.py

    section "16. FULL SOURCE — EXPLAINABLE RCA"
    cat app/langgraph/explainable_rca.py
fi

section "ANALYSIS COMPLETE"
echo "No application or test files were modified."
echo "No tests, migrations, deployments, or services were executed."
echo "Use --full to include complete selected source files."
