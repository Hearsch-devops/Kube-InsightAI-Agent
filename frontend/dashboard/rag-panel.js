/* Kube-InsightAI V2.0 — RAG Frontend Integration (Feature-Flagged & Cluster-Aware)
 *
 * Integrates with existing:
 *   - window.KubeAuth.apiFetch / window.KubeAuth.getUser
 *   - window.KubeMultiCluster.getActiveClusterId & "kube:cluster-changed" event
 *
 * Does NOT modify standalone frontend/assistant/assistant.js.
 * Does NOT store or display decrypted/encrypted API keys.
 * Backend authorization remains strictly authoritative.
 */

(function (global) {
  "use strict";

  const state = {
    activeClusterId: null,
    featureEnabled: false,
    backend: "chroma",
    abortController: null,
    cachedResults: [],
    retrievalStatus: "unavailable", // loading | available | empty | unavailable | error
    lastError: null,
  };

  function isAdminUser() {
    const user =
      global.KubeAuth && typeof global.KubeAuth.getUser === "function"
        ? global.KubeAuth.getUser()
        : null;
    return Boolean(user && String(user.role || "").toLowerCase() === "admin");
  }

  function escapeText(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function sanitizeClientError(err, fallback) {
    if (!err) return fallback || "Unable to load retrieved knowledge.";
    const status = err.status || err.statusCode;
    if (status === 401) return "Authentication required to access knowledge retrieval.";
    if (status === 403) return "You are not authorized to access knowledge for this cluster.";
    return fallback || "Knowledge retrieval is temporarily unavailable.";
  }

  function getActiveClusterId() {
    if (
      global.KubeMultiCluster &&
      typeof global.KubeMultiCluster.getActiveClusterId === "function"
    ) {
      return global.KubeMultiCluster.getActiveClusterId() || null;
    }
    return state.activeClusterId;
  }

  function invalidateClusterContext(nextClusterId) {
    if (state.abortController) {
      state.abortController.abort();
      state.abortController = null;
    }
    state.activeClusterId = nextClusterId || null;
    state.cachedResults = [];
    state.lastError = null;
    state.retrievalStatus = state.featureEnabled ? "empty" : "unavailable";
  }

  async function apiFetchJson(url, options) {
    if (!global.KubeAuth || typeof global.KubeAuth.apiFetch !== "function") {
      const err = new Error("Auth client unavailable");
      err.status = 401;
      throw err;
    }
    const res = await global.KubeAuth.apiFetch(url, options);
    if (!res.ok) {
      const err = new Error(`HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return res.json();
  }

  async function loadRagHealth() {
    try {
      const data = await apiFetchJson("/api/rag/health", { method: "GET" });
      state.backend = data.backend || "chroma";
      state.featureEnabled = Boolean(
        data.pgvector_rag_enabled && global.KUBE_RAG_UI_ENABLED !== false
      );
      state.retrievalStatus = state.featureEnabled ? "empty" : "unavailable";
      return data;
    } catch (err) {
      state.featureEnabled = false;
      state.retrievalStatus = "unavailable";
      state.lastError = sanitizeClientError(err, "RAG status unavailable.");
      return null;
    }
  }

  async function retrieveKnowledge(query, options) {
    const opts = options || {};
    if (!state.featureEnabled) {
      state.retrievalStatus = "unavailable";
      state.cachedResults = [];
      return { status: "unavailable", results: [] };
    }
    if (!query || !String(query).trim()) {
      state.retrievalStatus = "empty";
      state.cachedResults = [];
      return { status: "empty", results: [] };
    }

    if (state.abortController) {
      state.abortController.abort();
    }
    const controller = new AbortController();
    state.abortController = controller;
    const requestedClusterId =
      opts.clusterId !== undefined ? opts.clusterId : getActiveClusterId();

    state.retrievalStatus = "loading";
    state.lastError = null;

    try {
      const data = await apiFetchJson("/api/rag/retrieve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          query: String(query).trim(),
          cluster_id: requestedClusterId || null,
          include_global: opts.includeGlobal !== false,
          include_incident_scope: opts.includeIncidentScope !== false,
          top_k: opts.topK || 5,
          min_similarity: opts.minSimilarity != null ? opts.minSimilarity : 0.25,
        }),
      });

      // Discard stale response if user switched clusters mid-flight.
      if (getActiveClusterId() !== requestedClusterId) {
        return { status: "stale_discarded", results: [] };
      }

      const results = Array.isArray(data.results) ? data.results : [];
      state.cachedResults = results;
      state.retrievalStatus = results.length > 0 ? "available" : "empty";
      return { status: state.retrievalStatus, results };
    } catch (err) {
      if (err && err.name === "AbortError") {
        return { status: "aborted", results: [] };
      }
      state.cachedResults = [];
      state.retrievalStatus = "error";
      state.lastError = sanitizeClientError(err);
      return { status: "error", results: [], error: state.lastError };
    } finally {
      if (state.abortController === controller) {
        state.abortController = null;
      }
    }
  }

  function renderCitationsHtml(citations) {
    const list = Array.isArray(citations) ? citations : [];
    if (list.length === 0) {
      return '<div class="kvi-rag-state">No relevant retrieved knowledge found for this query.</div>';
    }
    return list
      .map((item, idx) => {
        const scope = escapeText(item.scope || "global");
        const scopeClass =
          scope === "incident"
            ? "kvi-rag-badge--incident"
            : scope === "cluster"
              ? "kvi-rag-badge--cluster"
              : "kvi-rag-badge--global";
        const label = escapeText(item.label || `RAG-${idx + 1}`);
        const title = escapeText(item.title || item.source_identifier || "Source");
        const source = escapeText(item.source_identifier || "unknown");
        const excerpt = escapeText(item.content || item.excerpt || "No excerpt available.");
        const staleTag = item.stale_warning || item.indexing_status === "stale"
          ? '<span class="kvi-rag-badge kvi-rag-badge--stale">Stale</span>'
          : "";
        return (
          `<div class="kvi-rag-citation-item" data-rag-citation="${label}">` +
          `<button type="button" class="kvi-rag-citation-toggle" aria-expanded="false" data-rag-toggle="${idx}">` +
          `<span><strong>[${label}]</strong> ${title}</span>` +
          `<span><span class="kvi-rag-badge kvi-rag-badge--historical">Historical Ref</span> ` +
          `<span class="kvi-rag-badge ${scopeClass}">${scope}</span> ${staleTag}</span>` +
          `</button>` +
          `<div class="kvi-rag-excerpt" data-rag-excerpt="${idx}" hidden>` +
          `<div><strong>Source:</strong> ${source} · <strong>Chunk:</strong> ${escapeText(item.chunk_index)}</div>` +
          `<div>${excerpt}</div>` +
          `</div></div>`
        );
      })
      .join("");
  }

  function bindCitationToggles(rootEl) {
    if (!rootEl || typeof rootEl.querySelectorAll !== "function") return;
    rootEl.querySelectorAll("[data-rag-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.getAttribute("data-rag-toggle");
        const box = rootEl.querySelector(`[data-rag-excerpt="${id}"]`);
        if (!box) return;
        const expanded = btn.getAttribute("aria-expanded") === "true";
        btn.setAttribute("aria-expanded", String(!expanded));
        box.hidden = expanded;
      });
    });
  }

  function renderEvidenceSplitHtml(liveSummary, citations) {
    const safeLive = escapeText(liveSummary || "No live cluster evidence attached.");
    return (
      '<div class="kvi-rag-evidence-split">' +
      '<div class="kvi-rag-card">' +
      '<div class="kvi-rag-header"><strong>Live Cluster Evidence</strong>' +
      '<span class="kvi-rag-badge kvi-rag-badge--live">Observed Current State</span></div>' +
      `<div class="kvi-rag-excerpt">${safeLive}</div></div>` +
      '<div class="kvi-rag-card">' +
      '<div class="kvi-rag-header"><strong>Runbooks &amp; Historical Knowledge</strong>' +
      '<span class="kvi-rag-badge kvi-rag-badge--historical">Reference Only</span></div>' +
      `<div class="kvi-rag-citations">${renderCitationsHtml(citations)}</div></div>` +
      "</div>"
    );
  }

  function renderStatusBannerHtml(status, message) {
    const map = {
      loading: "Searching authorized cluster knowledge…",
      available: "Retrieved knowledge attached below.",
      empty: "No relevant knowledge documents matched this query.",
      unavailable: "RAG knowledge retrieval is currently disabled by feature flag.",
      error: message || "Knowledge retrieval failed. Showing live evidence only.",
    };
    const cls = status === "error" ? "kvi-rag-state kvi-rag-state--error" : "kvi-rag-state";
    return `<div class="${cls}" data-rag-status="${escapeText(status)}">${escapeText(map[status] || message || "")}</div>`;
  }

  function renderAssistantCitations(containerEl, citations, status, errorMsg) {
    if (!containerEl) return;
    if (status === "available") {
      containerEl.innerHTML = `<div class="kvi-rag-citations">${renderCitationsHtml(citations)}</div>`;
      bindCitationToggles(containerEl);
      return;
    }
    containerEl.innerHTML = renderStatusBannerHtml(status, errorMsg);
  }

  function renderInvestigationSection(containerEl, payload) {
    if (!containerEl) return;
    const p = payload || {};
    if (!state.featureEnabled && p.status !== "available") {
      containerEl.innerHTML = renderStatusBannerHtml("unavailable");
      return;
    }
    containerEl.innerHTML =
      renderStatusBannerHtml(p.status || "empty", p.error) +
      renderEvidenceSplitHtml(p.liveEvidence, p.citations);
    bindCitationToggles(containerEl);
  }

  async function renderAdminRagPage(containerEl) {
    if (!containerEl) return;
    if (!isAdminUser()) {
      containerEl.innerHTML = renderStatusBannerHtml(
        "error",
        "Administrator role required to view RAG configuration and indexing status."
      );
      return;
    }

    containerEl.innerHTML = renderStatusBannerHtml("loading");
    try {
      const [health, configs, docs] = await Promise.all([
        apiFetchJson("/api/rag/health", { method: "GET" }),
        apiFetchJson("/api/rag/embedding-configs", { method: "GET" }),
        apiFetchJson(
          `/api/rag/documents${getActiveClusterId() ? `?cluster_id=${encodeURIComponent(getActiveClusterId())}` : ""}`,
          { method: "GET" }
        ),
      ]);

      const cfgRows = (configs || [])
        .map(
          (c) =>
            `<tr><td>${escapeText(c.provider_name)}</td>` +
            `<td>${escapeText(c.embedding_model_id)}</td>` +
            `<td>${escapeText(c.embedding_dimensions)}</td>` +
            `<td>${c.has_api_key ? "Configured (Encrypted)" : "Missing"}</td>` +
            `<td>${c.is_default ? "Default" : "Secondary"}</td></tr>`
        )
        .join("");

      const docRows = (docs || [])
        .map(
          (d) =>
            `<tr><td>${escapeText(d.source_identifier)}</td>` +
            `<td><span class="kvi-rag-badge kvi-rag-badge--${escapeText(d.scope)}">${escapeText(d.scope)}</span></td>` +
            `<td>${escapeText(d.indexing_status)}</td>` +
            `<td>${escapeText(d.error_message || "—")}</td></tr>`
        )
        .join("");

      containerEl.innerHTML =
        '<div class="kvi-rag-panel">' +
        `<div class="kvi-rag-card"><div class="kvi-rag-header"><h3>RAG Subsystem Status</h3>` +
        `<span class="kvi-rag-badge kvi-rag-badge--historical">Backend: ${escapeText(health.backend)}</span></div>` +
        `<div>Chat Authority: <strong>${escapeText(health.chat_config_authority)}</strong> · ` +
        `Embedding Authority: <strong>${escapeText(health.embedding_config_authority)}</strong></div></div>` +
        '<div class="kvi-rag-card"><h3>Embedding Providers (Credentials Redacted)</h3>' +
        '<div class="kvi-rag-table-wrap"><table class="kvi-rag-table"><thead><tr>' +
        '<th>Provider</th><th>Model</th><th>Dims</th><th>Key Status</th><th>Role</th></tr></thead>' +
        `<tbody>${cfgRows || '<tr><td colspan="5">No embedding providers configured.</td></tr>'}</tbody></table></div></div>` +
        '<div class="kvi-rag-card"><h3>Indexed Knowledge Documents</h3>' +
        '<div class="kvi-rag-table-wrap"><table class="kvi-rag-table"><thead><tr>' +
        '<th>Source</th><th>Scope</th><th>Status</th><th>Last Error</th></tr></thead>' +
        `<tbody>${docRows || '<tr><td colspan="4">No documents indexed for this scope.</td></tr>'}</tbody></table></div></div>` +
        "</div>";
    } catch (err) {
      containerEl.innerHTML = renderStatusBannerHtml("error", sanitizeClientError(err));
    }
  }

  // Subscribe to existing multi-cluster change event to prevent stale cross-cluster context.
  if (typeof global.addEventListener === "function") {
    global.addEventListener("kube:cluster-changed", (event) => {
      const nextId = event && event.detail ? event.detail.clusterId || event.detail.id : null;
      invalidateClusterContext(nextId);
      const adminContainer =
        typeof document !== "undefined" ? document.getElementById("ragAdminContainer") : null;
      if (adminContainer && !adminContainer.hidden && isAdminUser()) {
        renderAdminRagPage(adminContainer);
      }
    });
  }

  global.KubeRAGPanel = {
    state,
    isAdminUser,
    escapeText,
    sanitizeClientError,
    invalidateClusterContext,
    loadRagHealth,
    retrieveKnowledge,
    renderCitationsHtml,
    renderEvidenceSplitHtml,
    renderStatusBannerHtml,
    renderAssistantCitations,
    renderInvestigationSection,
    renderAdminRagPage,
  };
})(typeof window !== "undefined" ? window : globalThis);
