/* Phase 6: Cross-Cluster Intelligence Panel (Pearl White / Light Spatial Liquid Glass)
 * - Strictly uses textContent / createElement (safe DOM APIs only).
 * - ES2019 compatible (no optional chaining / nullish coalescing) for Node 12+ CI checks.
 * - Read-only; never executes Kubernetes mutations or autonomous remediation.
 */
(function (root) {
  "use strict";

  var API_BASE = "/api/v1/cross-cluster";

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function renderPill(label, variant) {
    return el("span", "cc-pill cc-pill--" + variant, label);
  }

  function renderComparisonPanel(container, payload) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }

    var comp = (payload && payload.comparison) || {};
    var resDiff = (payload && payload.resource_diff) || {};
    var secDiff = (payload && payload.security_diff) || {};
    var explanation = (payload && payload.explanation) || null;

    var header = el("div", "cc-card-header");
    header.appendChild(el("h3", "cc-title", "Cross-Cluster Comparison"));

    var badges = el("div", "cc-badge-row");
    if (comp.contains_synthetic_data) {
      badges.appendChild(renderPill("SYNTHETIC TEST DATA", "synthetic"));
    }
    badges.appendChild(
      renderPill(comp.comparison_status || "unknown", comp.comparison_status || "partial")
    );
    if (comp.stale_snapshot_a || comp.stale_snapshot_b) {
      badges.appendChild(renderPill("STALE SNAPSHOT", "stale"));
    }
    badges.appendChild(renderPill("READ-ONLY", "readonly"));
    header.appendChild(badges);
    container.appendChild(header);

    var findings = []
      .concat(comp.findings || [])
      .concat(resDiff.findings || [])
      .concat(secDiff.findings || []);

    var missing = []
      .concat(comp.missing_evidence || [])
      .concat(resDiff.missing_evidence || [])
      .concat(secDiff.missing_evidence || []);

    var grid = el("div", "cc-findings-grid");
    if (!findings.length) {
      grid.appendChild(
        el(
          "div",
          "cc-empty",
          missing.length
            ? "No drift detected in available sections, but evidence is incomplete."
            : "No drift detected between the compared snapshots."
        )
      );
    } else {
      findings.forEach(function (f) {
        var row = el("div", "cc-finding-row");
        var meta = el("div", "cc-finding-meta");
        meta.appendChild(renderPill(f.severity || "info", f.severity || "info"));
        meta.appendChild(el("span", "cc-field-path", f.field_path || ""));
        if (f.candidate_only) {
          meta.appendChild(renderPill("name_only candidate", "stale"));
        }
        row.appendChild(meta);
        row.appendChild(
          el(
            "div",
            "cc-diff-values",
            "A: " + String(f.cluster_a_value || "—") + "  |  B: " + String(f.cluster_b_value || "—")
          )
        );
        if (f.note) {
          row.appendChild(el("div", "cc-finding-note", f.note));
        }
        grid.appendChild(row);
      });
    }
    container.appendChild(grid);

    if (missing.length) {
      var missBox = el("div", "cc-section-box cc-missing-box");
      missBox.appendChild(el("h4", "cc-subtitle", "Missing Evidence"));
      missing.forEach(function (m) {
        missBox.appendChild(
          el(
            "div",
            "cc-list-item",
            String(m.cluster_id || "") + " / " + String(m.section || "") + " (" + String(m.status || "") + "): " + String(m.reason || "")
          )
        );
      });
      container.appendChild(missBox);
    }

    if (explanation) {
      var expBox = el("div", "cc-section-box cc-explainer-box");
      expBox.appendChild(
        el("h4", "cc-subtitle", "Grounded Analysis (Confidence: " + String(explanation.confidence || "low") + ")")
      );
      (explanation.hypotheses || []).forEach(function (h) {
        expBox.appendChild(el("div", "cc-list-item", "Hypothesis: " + h));
      });
      (explanation.safe_next_steps || []).forEach(function (s) {
        expBox.appendChild(el("div", "cc-list-item", "Next (read-only): " + s));
      });
      expBox.appendChild(
        el("div", "cc-disclaimer", "Autonomous remediation is disabled. Proposals require human review.")
      );
      container.appendChild(expBox);
    }
  }

  root.KubeInsightCrossCluster = {
    API_BASE: API_BASE,
    renderComparisonPanel: renderComparisonPanel
  };
})(typeof window !== "undefined" ? window : globalThis);
