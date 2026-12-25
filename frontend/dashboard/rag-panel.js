/* Kube-InsightAI V2.0 — RAG Frontend Integration (Immediate Render, Cluster-Aware)
 *
 * Rendering rule:
 *   1. Non-admin users immediately see an explicit Access Denied card (zero API calls).
 *   2. Authorized admins immediately see ALL 6 administration sections synchronously
 *      with known baseline provisioning status (no await before DOM renders).
 *   3. Authenticated GET /api/rag/health updates status badges/fields IN PLACE.
 *   4. 401, 403, 503, network errors, or malformed JSON update only the notice banner
 *      and NEVER blank out the page.
 *   5. Operational controls remain disabled until schema_tables.provisioned === true.
 *
 * Integrates with:
 *   - window.KubeAuth.apiFetch / window.KubeAuth.getUser
 *   - window.KubeMultiCluster.getActiveClusterId & "kube:cluster-changed" event
 *
 * Does NOT modify standalone frontend/assistant/assistant.js.
 * Does NOT store, log, or display decrypted/encrypted API keys or tokens.
 */

(function (global) {
  "use strict";

  const KNOWN_BASELINE_HEALTH = {
    backend: "pgvector",
    pgvector_rag_enabled: true,
    chat_config_authority: "llm_config",
    embedding_config_authority: "llm_provider_configs",
    alembic_revision: "20261216_0001",
    target_migration_revision: "20261223_0005",
    migration_status: "pending",
    operational_readiness: "not_ready",
    readiness_reason: "RAG schema is not provisioned (migration 20261223_0005 pending).",
    pgvector_extension: {
      installed: true,
      version: "0.8.7",
      status: "available",
    },
    schema_tables: {
      required: ["llm_provider_configs", "rag_documents", "rag_chunks"],
      present: [],
      missing: ["llm_provider_configs", "rag_documents", "rag_chunks"],
      provisioned: false,
    },
    evaluation_status: "not_run",
    latest_evaluation: null,
  };

  const state = {
    initialized: false,
    activeClusterId: null,
    featureEnabled: false,
    backend: "chroma",
    schemaProvisioned: false,
    migrationStatus: "pending",
    operationalReadiness: "not_ready",
    alembicRevision: "20261216_0001",
    lastHealth: null,
    editingConfigId: null,
    abortController: null,
    adminAbortController: null,
    adminRequestSeq: 0,
    retrieveRequestSeq: 0,
    cachedResults: [],
    cachedConfigs: [],
    cachedDocuments: [],
    retrievalStatus: "unavailable",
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
    if (status === 401) return "Authentication required to access RAG administration.";
    if (status === 403) return "You are not authorized to access knowledge for this cluster.";
    if (status === 503) {
      return "RAG schema is not provisioned (migration 20261223_0005 pending).";
    }
    if (err.detail && typeof err.detail === "string") {
      return err.detail;
    }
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
    if (state.adminAbortController) {
      state.adminAbortController.abort();
      state.adminAbortController = null;
    }
    state.adminRequestSeq += 1;
    state.retrieveRequestSeq += 1;
    state.activeClusterId = nextClusterId || null;
    state.cachedResults = [];
    state.cachedDocuments = [];
    state.lastError = null;
    state.retrievalStatus =
      state.featureEnabled && state.schemaProvisioned ? "empty" : "unavailable";
  }

  async function apiFetchJson(url, options) {
    if (!global.KubeAuth || typeof global.KubeAuth.apiFetch !== "function") {
      const err = new Error("Auth client unavailable");
      err.status = 401;
      throw err;
    }
    const res = await global.KubeAuth.apiFetch(url, options);
    if (!res.ok) {
      let detail = "";
      try {
        const body = await res.json();
        if (body && typeof body.detail === "string") {
          detail = body.detail;
        }
      } catch (_ignore) {
        // non-JSON error body
      }
      const err = new Error(detail || `HTTP ${res.status}`);
      err.status = res.status;
      err.detail = detail;
      throw err;
    }
    return res.json();
  }

  function applyHealthState(data) {
    const d = data && typeof data === "object" ? data : {};
    state.lastHealth = d;
    state.backend = d.backend || "chroma";
    state.alembicRevision = d.alembic_revision || null;
    state.schemaProvisioned = Boolean(
      d.schema_tables && d.schema_tables.provisioned === true
    );
    state.migrationStatus =
      d.migration_status || (state.schemaProvisioned ? "applied" : "pending");
    state.operationalReadiness =
      d.operational_readiness ||
      (state.schemaProvisioned && d.default_embedding_config && d.default_embedding_config.enabled
        ? "ready"
        : "not_ready");
    state.featureEnabled = Boolean(
      d.pgvector_rag_enabled && global.KUBE_RAG_UI_ENABLED !== false
    );
    state.retrievalStatus =
      state.featureEnabled && state.schemaProvisioned && state.operationalReadiness === "ready"
        ? "empty"
        : "unavailable";
  }

  async function loadRagHealth(options) {
    const opts = options || {};
    try {
      const data = await apiFetchJson("/api/rag/health", {
        method: "GET",
        signal: opts.signal,
      });
      applyHealthState(data);
      return data;
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw err;
      }
      state.featureEnabled = false;
      state.schemaProvisioned = false;
      state.operationalReadiness = "not_ready";
      state.retrievalStatus = "unavailable";
      state.lastError = sanitizeClientError(err, "RAG status unavailable.");
      return null;
    }
  }

  async function retrieveKnowledge(query, options) {
    const opts = options || {};
    if (!state.featureEnabled || !state.schemaProvisioned) {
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
    const reqSeq = ++state.retrieveRequestSeq;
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

      if (
        reqSeq !== state.retrieveRequestSeq ||
        getActiveClusterId() !== requestedClusterId
      ) {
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
      if (
        reqSeq !== state.retrieveRequestSeq ||
        getActiveClusterId() !== requestedClusterId
      ) {
        return { status: "stale_discarded", results: [] };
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
        const staleTag =
          item.stale_warning || item.indexing_status === "stale"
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
      if (btn.getAttribute("data-rag-bound") === "true") return;
      btn.setAttribute("data-rag-bound", "true");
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
      loading: "Checking authenticated RAG provisioning status…",
      available: "Retrieved knowledge attached below.",
      empty: "No relevant knowledge documents matched this query.",
      unavailable: "RAG knowledge retrieval is not currently available.",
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

  function renderAccessDeniedHtml() {
    return (
      '<div class="kvi-rag-card kvi-rag-access-denied" data-rag-access="denied">' +
      '<div class="kvi-rag-header"><h3>Access Denied</h3>' +
      '<span class="kvi-rag-badge kvi-rag-badge--failed">Administrator Role Required</span></div>' +
      '<div class="kvi-rag-state kvi-rag-state--error">' +
      "You do not have permission to view or manage RAG embedding configuration and indexing status. " +
      "Sign in with an authorized application administrator account." +
      "</div></div>"
    );
  }

  function buildProvisioningDisplay(health) {
    const h = health && typeof health === "object" ? health : KNOWN_BASELINE_HEALTH;
    const ext = h.pgvector_extension || {};
    const extText = ext.installed
      ? `Available${ext.version ? ` (${ext.version})` : ""}`
      : ext.status === "sqlite_test"
        ? "SQLite Test Mode"
        : "Missing";
    const schemaProvisioned = Boolean(
      h.schema_tables && h.schema_tables.provisioned === true
    );
    const schemaText = schemaProvisioned ? "Provisioned" : "Not provisioned";
    const targetRev = h.target_migration_revision || "20261223_0005";
    const migrationText =
      h.migration_status === "applied" ? "Applied" : `Pending (${targetRev})`;
    const ready = h.operational_readiness === "ready";
    const readinessText = ready ? "Ready" : "Not ready";
    const missing =
      h.schema_tables && Array.isArray(h.schema_tables.missing)
        ? h.schema_tables.missing
        : [];
    let evalStatus;
    let evalBadgeClass = schemaProvisioned ? "historical" : "pending";
    if (h.evaluation_status === "passed") {
      evalStatus = "Passed";
      evalBadgeClass = "ready";
    } else if (h.evaluation_status === "warning") {
      evalStatus = "Warning";
      evalBadgeClass = "pending";
    } else if (h.evaluation_status === "ready_for_eval") {
      evalStatus = "Ready for evaluation";
      evalBadgeClass = "historical";
    } else if (schemaProvisioned) {
      evalStatus = "Not run yet";
      evalBadgeClass = "historical";
    } else {
      evalStatus = "Not configured — migration pending";
      evalBadgeClass = "pending";
    }
    return {
      extText,
      extBadge: ext.installed || ext.status === "sqlite_test" ? "ready" : "failed",
      schemaProvisioned,
      schemaText,
      schemaBadge: schemaProvisioned ? "ready" : "pending",
      migrationText,
      migrationBadge: h.migration_status === "applied" ? "ready" : "pending",
      ready,
      readinessText,
      readinessBadge: ready ? "ready" : "failed",
      reason:
        h.readiness_reason ||
        (ready ? "Operational." : `RAG schema is not provisioned (migration ${targetRev} pending).`),
      alembicRev: h.alembic_revision || "unknown",
      targetRev,
      missingTables: missing,
      evalStatus,
      evalBadgeClass,
      latestEvaluation: h.latest_evaluation || null,
    };
  }

  function renderEvaluationResults(containerEl, evalData) {
    const resEl = containerEl.querySelector("#ragEvalResults");
    const metaEl = containerEl.querySelector("#ragEvalMeta");
    const badgeEl = containerEl.querySelector("#ragEvalBadge");
    const runBtn = containerEl.querySelector("#ragRunEvalBtn");
    if (!evalData || !evalData.ran_at) {
      if (resEl) resEl.innerHTML = "";
      return;
    }
    if (badgeEl) {
      const passed = evalData.status === "passed";
      badgeEl.textContent = passed ? "Passed" : "Warning";
      badgeEl.className = `kvi-rag-badge kvi-rag-badge--${passed ? "ready" : "pending"}`;
    }
    if (metaEl) {
      const ranText = evalData.ran_at
        ? new Date(evalData.ran_at).toLocaleString()
        : "just now";
      metaEl.textContent =
        `Last run: ${ranText} · ${evalData.total_queries} probe queries · ` +
        `Model: ${evalData.active_model_id} (${evalData.active_dimensions} dims)`;
    }
    if (runBtn) {
      runBtn.textContent = "Re-run Evaluation";
    }
    if (!resEl) return;
    const rows = Array.isArray(evalData.per_query) ? evalData.per_query : [];
    const tableRows = rows
      .map(
        (q) =>
          `<tr>` +
          `<td>${escapeText(q.query)}</td>` +
          `<td>${escapeText(q.expected_source)}</td>` +
          `<td>${escapeText(q.top_match)}</td>` +
          `<td>${escapeText(q.isolation)}</td>` +
          `</tr>`
      )
      .join("");
    resEl.innerHTML =
      `<div class="kvi-rag-status-grid" style="margin-bottom:12px;">` +
      `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">Recall@${escapeText(evalData.top_k || 3)}</span>` +
      `<span class="kvi-rag-stat-value">${Number(evalData.recall_at_k || 0).toFixed(2)}</span></div>` +
      `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">MRR</span>` +
      `<span class="kvi-rag-stat-value">${Number(evalData.mrr || 0).toFixed(2)}</span></div>` +
      `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">Cluster Leaks</span>` +
      `<span class="kvi-rag-stat-value">${escapeText(evalData.cross_cluster_leaks || 0)}</span></div>` +
      `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">Empty Guard</span>` +
      `<span class="kvi-rag-stat-value">${escapeText(evalData.missing_knowledge_passed || 0)}/${escapeText(evalData.missing_knowledge_total || 1)}</span></div>` +
      `</div>` +
      `<div class="kvi-rag-table-wrap"><table class="kvi-rag-table"><thead><tr>` +
      `<th>Probe Query</th><th>Expected Source</th><th>Top Match</th><th>Isolation</th>` +
      `</tr></thead><tbody>${tableRows}</tbody></table></div>`;
  }

  function resetEmbeddingForm(containerEl) {
    state.editingConfigId = null;
    const form = containerEl.querySelector("#ragEmbeddingConfigForm");
    if (form) form.reset();
    const modelInput = containerEl.querySelector("#ragModelId");
    if (modelInput && !modelInput.value) modelInput.value = "models/gemini-embedding-001";
    const dimsInput = containerEl.querySelector("#ragDimensions");
    if (dimsInput && !dimsInput.value) dimsInput.value = "768";
    const submitBtn = containerEl.querySelector("#ragSaveConfigBtn");
    if (submitBtn) submitBtn.textContent = "Save Embedding Provider";
    const cancelBtn = containerEl.querySelector("#ragCancelEditConfigBtn");
    if (cancelBtn) cancelBtn.hidden = true;
  }

  function buildStaticAdminShellHtml(prov, requestedClusterId) {
    const disabledAttr = prov.schemaProvisioned ? "" : " disabled";
    const clusterLabel = requestedClusterId
      ? `Active cluster: ${escapeText(requestedClusterId)}`
      : "Scope: Global knowledge only (no cluster selected)";
    const missingTablesText = prov.missingTables.length
      ? `Missing tables: ${escapeText(prov.missingTables.join(", "))}.`
      : "All required RAG tables present.";

    return (
      '<div class="kvi-rag-panel" data-rag-shell="ready">' +
      `<div id="ragStatusNotice" class="kvi-rag-state kvi-rag-state--error" data-rag-provisioning="${prov.schemaProvisioned ? "ready" : "pending"}">` +
      (prov.schemaProvisioned
        ? "Checking live RAG status…"
        : `<strong>Schema Not Provisioned:</strong> ${escapeText(prov.reason)} Operational controls are disabled until migration <code>${escapeText(prov.targetRev)}</code> is applied.`) +
      "</div>" +

      // Section A: RAG Provisioning Status
      '<section class="kvi-rag-card" data-rag-section="provisioning">' +
      '<div class="kvi-rag-header"><h3>RAG Provisioning Status</h3>' +
      `<span id="ragReadinessBadge" class="kvi-rag-badge kvi-rag-badge--${prov.readinessBadge}">${escapeText(prov.readinessText)}</span></div>` +
      '<div class="kvi-rag-status-grid">' +
      '<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">PostgreSQL Extension</span>' +
      `<span id="ragExtValue" class="kvi-rag-stat-value">${escapeText(prov.extText)}</span></div>` +
      '<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">RAG Schema</span>' +
      `<span id="ragSchemaValue" class="kvi-rag-stat-value">${escapeText(prov.schemaText)}</span></div>` +
      '<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">Migration</span>' +
      `<span id="ragMigrationValue" class="kvi-rag-stat-value">${escapeText(prov.migrationText)}</span></div>` +
      '<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">Operational Readiness</span>' +
      `<span id="ragReadinessValue" class="kvi-rag-stat-value">${escapeText(prov.readinessText)}</span></div>` +
      "</div>" +
      `<div id="ragHealthMeta" class="kvi-rag-meta">` +
      `Backend: <strong>pgvector</strong> · Flag: <strong>enabled</strong> · Alembic Revision: <strong>${escapeText(prov.alembicRev)}</strong> · ` +
      `Chat Authority: <strong>llm_config</strong> · Embedding Authority: <strong>llm_provider_configs</strong><br>` +
      `${missingTablesText}</div></section>` +

      // Section B: Embedding Provider Configuration
      '<section class="kvi-rag-card" data-rag-section="embedding-config">' +
      '<div class="kvi-rag-header"><h3>Embedding Provider Configuration</h3>' +
      '<span class="kvi-rag-badge kvi-rag-badge--historical">Credentials Redacted</span></div>' +
      '<div class="kvi-rag-table-wrap"><table class="kvi-rag-table"><thead><tr>' +
      "<th>Provider</th><th>Model</th><th>Dims</th><th>Key Status</th><th>Role</th><th>Actions</th></tr></thead>" +
      `<tbody id="ragConfigsBody"><tr><td colspan="6">${prov.schemaProvisioned ? "Loading embedding providers…" : "Unavailable — RAG schema not provisioned."}</td></tr></tbody></table></div>` +
      '<form id="ragEmbeddingConfigForm" class="kvi-rag-form-grid">' +
      `<div class="kvi-rag-field"><label for="ragProviderName">Provider Name</label><input id="ragProviderName" class="kvi-rag-input" type="text" placeholder="gemini-default" data-rag-control="true"${disabledAttr}></div>` +
      `<div class="kvi-rag-field"><label for="ragProviderType">Provider Type</label><select id="ragProviderType" class="kvi-rag-select" data-rag-control="true"${disabledAttr}><option value="gemini">gemini</option><option value="openai">openai</option><option value="openai_compatible">openai_compatible</option></select></div>` +
      `<div class="kvi-rag-field"><label for="ragModelId">Embedding Model</label><input id="ragModelId" class="kvi-rag-input" type="text" value="models/gemini-embedding-001" data-rag-control="true"${disabledAttr}></div>` +
      `<div class="kvi-rag-field"><label for="ragDimensions">Dimensions</label><input id="ragDimensions" class="kvi-rag-input" type="number" value="768" min="1" max="3072" data-rag-control="true"${disabledAttr}></div>` +
      `<div class="kvi-rag-field"><label for="ragEndpoint">API Endpoint</label><input id="ragEndpoint" class="kvi-rag-input" type="url" placeholder="https://generativelanguage.googleapis.com/v1beta/openai" data-rag-control="true"${disabledAttr}></div>` +
      `<div class="kvi-rag-field"><label for="ragApiToken">API Key / Token (write-only)</label><input id="ragApiToken" class="kvi-rag-input" type="password" autocomplete="new-password" placeholder="Never displayed after save" data-rag-control="true"${disabledAttr}></div>` +
      '<div class="kvi-rag-field kvi-rag-field--full"><div class="kvi-rag-actions">' +
      `<button type="submit" id="ragSaveConfigBtn" class="kvi-rag-btn" data-rag-control="true"${disabledAttr}>Save Embedding Provider</button>` +
      `<button type="button" id="ragCancelEditConfigBtn" class="kvi-rag-btn kvi-rag-btn--secondary" hidden>Cancel Edit</button>` +
      '<span id="ragConfigMsg" class="kvi-rag-meta" role="status" aria-live="polite">' +
      (prov.schemaProvisioned ? "" : "Disabled until migration 20261223_0005 is applied.") +
      "</span></div></div></form></section>" +

      // Section C: Markdown Document Ingestion
      '<section class="kvi-rag-card" data-rag-section="ingestion">' +
      '<div class="kvi-rag-header"><h3>Markdown Document Ingestion</h3>' +
      `<span class="kvi-rag-badge kvi-rag-badge--cluster">${clusterLabel}</span></div>` +
      '<div class="kvi-rag-meta">Upload or paste Markdown runbooks (.md) scoped as Global or Active Cluster knowledge. ' +
      (prov.schemaProvisioned ? "" : "Upload is disabled until rag_documents and rag_chunks are created by migration 20261223_0005.") +
      "</div>" +
      '<form id="ragIngestForm" class="kvi-rag-form-grid">' +
      `<div class="kvi-rag-field"><label for="ragDocSource">Source Identifier</label><input id="ragDocSource" class="kvi-rag-input" type="text" placeholder="runbooks/crashloop.md" data-rag-control="true"${disabledAttr}></div>` +
      `<div class="kvi-rag-field"><label for="ragDocTitle">Title</label><input id="ragDocTitle" class="kvi-rag-input" type="text" placeholder="CrashLoopBackOff Runbook" data-rag-control="true"${disabledAttr}></div>` +
      `<div class="kvi-rag-field"><label for="ragDocScope">Knowledge Scope</label><select id="ragDocScope" class="kvi-rag-select" data-rag-control="true"${disabledAttr}><option value="global">Global</option><option value="cluster">Active Cluster</option></select></div>` +
      `<div class="kvi-rag-field"><label for="ragDocFile">Upload .md File</label><input id="ragDocFile" class="kvi-rag-input" type="file" accept=".md,.markdown,text/markdown,text/plain" data-rag-control="true"${disabledAttr}></div>` +
      `<div class="kvi-rag-field kvi-rag-field--full"><label for="ragDocContent">Markdown Content</label><textarea id="ragDocContent" class="kvi-rag-textarea" placeholder="Paste Markdown runbook content or select a .md file above..." data-rag-control="true"${disabledAttr}></textarea></div>` +
      '<div class="kvi-rag-field kvi-rag-field--full"><div class="kvi-rag-actions">' +
      `<button type="submit" class="kvi-rag-btn" data-rag-control="true"${disabledAttr}>Ingest &amp; Index Document</button>` +
      '<span id="ragIngestMsg" class="kvi-rag-meta" role="status" aria-live="polite"></span>' +
      "</div></div></form></section>" +

      // Section D: Document Management
      '<section class="kvi-rag-card" data-rag-section="documents">' +
      '<div class="kvi-rag-header"><h3>Document Management</h3>' +
      `<button type="button" id="ragReconcileBtn" class="kvi-rag-btn kvi-rag-btn--secondary" data-rag-control="true"${disabledAttr}>Reconcile Status</button></div>` +
      '<div class="kvi-rag-table-wrap"><table class="kvi-rag-table"><thead><tr>' +
      "<th>Source</th><th>Scope</th><th>Cluster</th><th>Status</th><th>Last Error</th><th>Action</th></tr></thead>" +
      `<tbody id="ragDocsBody"><tr><td colspan="6">${prov.schemaProvisioned ? "Loading documents…" : "No documents available — RAG schema not provisioned (migration 20261223_0005 pending)."}</td></tr></tbody></table></div></section>` +

      // Section E: Retrieval Diagnostics
      '<section class="kvi-rag-card" data-rag-section="diagnostics">' +
      '<div class="kvi-rag-header"><h3>Retrieval Diagnostics</h3>' +
      '<span class="kvi-rag-badge kvi-rag-badge--live">Live vs Historical Split</span></div>' +
      '<form id="ragDiagForm" class="kvi-rag-form-grid">' +
      `<div class="kvi-rag-field kvi-rag-field--full"><label for="ragDiagQuery">Test Query</label><input id="ragDiagQuery" class="kvi-rag-input" type="text" placeholder="e.g. CrashLoopBackOff memory limit" data-rag-control="true"${disabledAttr}></div>` +
      '<div class="kvi-rag-field kvi-rag-field--full"><div class="kvi-rag-actions">' +
      `<button type="submit" class="kvi-rag-btn" data-rag-control="true"${disabledAttr}>Run Retrieval Diagnostic</button>` +
      "</div></div></form>" +
      `<div id="ragDiagResults" class="kvi-rag-meta">${prov.schemaProvisioned ? "Enter a query to inspect authorized retrieval results." : "Retrieval diagnostics unavailable until migration 20261223_0005 creates the RAG schema and an embedding provider is configured."}</div></section>` +

      // Section F: Evaluation Status
      '<section class="kvi-rag-card" data-rag-section="evaluation">' +
      '<div class="kvi-rag-header"><h3>RAG Evaluation Status</h3>' +
      `<span id="ragEvalBadge" class="kvi-rag-badge kvi-rag-badge--${prov.evalBadgeClass}">${escapeText(prov.evalStatus)}</span></div>` +
      `<div id="ragEvalMeta" class="kvi-rag-meta">${prov.schemaProvisioned ? "Schema is provisioned. Run offline/runtime evaluation against indexed documents before enabling production reliance." : "Evaluation is not configured yet because llm_provider_configs, rag_documents, and rag_chunks are not provisioned."}</div>` +
      '<div class="kvi-rag-actions" style="margin-top:12px;">' +
      `<button type="button" id="ragRunEvalBtn" class="kvi-rag-btn" data-rag-control="true"${disabledAttr}>Run Evaluation</button>` +
      '<span id="ragEvalRunMsg" class="kvi-rag-meta" role="status" aria-live="polite"></span>' +
      "</div>" +
      '<div id="ragEvalResults" style="margin-top:12px;"></div>' +
      "</section>" +
      "</div>"
    );
  }

  function setControlsDisabled(containerEl, disabled) {
    if (!containerEl || typeof containerEl.querySelectorAll !== "function") return;
    containerEl.querySelectorAll('[data-rag-control="true"]').forEach((el) => {
      el.disabled = Boolean(disabled);
    });
  }

  function updateText(containerEl, selector, text) {
    const el = containerEl.querySelector(selector);
    if (el) el.textContent = text;
  }

  function applyProvisioningToDom(containerEl, health, prov) {
    updateText(containerEl, "#ragExtValue", prov.extText);
    updateText(containerEl, "#ragSchemaValue", prov.schemaText);
    updateText(containerEl, "#ragMigrationValue", prov.migrationText);
    updateText(containerEl, "#ragReadinessValue", prov.readinessText);

    const evalBadge = containerEl.querySelector("#ragEvalBadge");
    if (evalBadge) {
      evalBadge.textContent = prov.evalStatus;
      evalBadge.className = `kvi-rag-badge kvi-rag-badge--${prov.evalBadgeClass}`;
    }

    const badge = containerEl.querySelector("#ragReadinessBadge");
    if (badge) {
      badge.textContent = prov.readinessText;
      badge.className = `kvi-rag-badge kvi-rag-badge--${prov.readinessBadge}`;
    }

    const meta = containerEl.querySelector("#ragHealthMeta");
    if (meta) {
      const missingText = prov.missingTables.length
        ? `Missing tables: ${escapeText(prov.missingTables.join(", "))}.`
        : "All required RAG tables present.";
      meta.innerHTML =
        `Backend: <strong>${escapeText((health && health.backend) || "pgvector")}</strong> · ` +
        `Flag: <strong>${health && health.pgvector_rag_enabled ? "enabled" : "disabled"}</strong> · ` +
        `Alembic Revision: <strong>${escapeText(prov.alembicRev)}</strong> · ` +
        `Chat Authority: <strong>${escapeText((health && health.chat_config_authority) || "llm_config")}</strong> · ` +
        `Embedding Authority: <strong>${escapeText((health && health.embedding_config_authority) || "llm_provider_configs")}</strong><br>` +
        `${missingText}`;
    }

    const notice = containerEl.querySelector("#ragStatusNotice");
    if (notice) {
      if (prov.ready) {
        notice.className = "kvi-rag-state";
        notice.innerHTML = "RAG subsystem is provisioned and ready for embedding configuration and document indexing.";
      } else {
        notice.className = "kvi-rag-state kvi-rag-state--error";
        notice.innerHTML =
          `<strong>${prov.schemaProvisioned ? "Not Ready:" : "Schema Not Provisioned:"}</strong> ` +
          `${escapeText(prov.reason)}`;
      }
    }

    setControlsDisabled(containerEl, !prov.schemaProvisioned);

    updateText(
      containerEl,
      "#ragConfigMsg",
      prov.schemaProvisioned ? "" : "Disabled until migration 20261223_0005 is applied."
    );
    updateText(
      containerEl,
      "#ragEvalMeta",
      prov.schemaProvisioned
        ? "Schema is provisioned. Click Run Evaluation to test retrieval quality and cluster isolation against indexed documents."
        : "Evaluation is not configured yet because llm_provider_configs, rag_documents, and rag_chunks are not provisioned."
    );

    if (prov.latestEvaluation) {
      renderEvaluationResults(containerEl, prov.latestEvaluation);
    }
  }

  function renderTablesInPlace(containerEl, configs, docs, schemaProvisioned) {
    const disabledAttr = schemaProvisioned ? "" : " disabled";
    const cfgBody = containerEl.querySelector("#ragConfigsBody");
    if (cfgBody) {
      cfgBody.innerHTML = configs.length
        ? configs
            .map(
              (c) =>
                `<tr><td>${escapeText(c.provider_name)}</td>` +
                `<td>${escapeText(c.embedding_model_id)}</td>` +
                `<td>${escapeText(c.embedding_dimensions)}</td>` +
                `<td>${c.has_api_key ? "Configured (Encrypted)" : "Missing"}</td>` +
                `<td>${c.is_default ? "Default" : "Secondary"}</td>` +
                `<td style="white-space:nowrap;">` +
                `<button type="button" class="kvi-rag-btn kvi-rag-btn--secondary" data-rag-edit-config="${escapeText(c.id)}" data-rag-control="true"${disabledAttr}>Edit</button> ` +
                `<button type="button" class="kvi-rag-btn kvi-rag-btn--danger" data-rag-delete-config="${escapeText(c.id)}" data-rag-control="true"${disabledAttr}>Delete</button>` +
                `</td></tr>`
            )
            .join("")
        : `<tr><td colspan="6">${schemaProvisioned ? "No embedding providers configured." : "Unavailable — RAG schema not provisioned."}</td></tr>`;
    }

    const docBody = containerEl.querySelector("#ragDocsBody");
    if (docBody) {
      docBody.innerHTML = docs.length
        ? docs
            .map(
              (d) =>
                `<tr><td>${escapeText(d.source_identifier)}</td>` +
                `<td><span class="kvi-rag-badge kvi-rag-badge--${escapeText(d.scope)}">${escapeText(d.scope)}</span></td>` +
                `<td>${escapeText(d.cluster_id || "global")}</td>` +
                `<td>${escapeText(d.indexing_status)}</td>` +
                `<td>${escapeText(d.error_message || "—")}</td>` +
                `<td><button type="button" class="kvi-rag-btn kvi-rag-btn--danger" data-rag-delete="${escapeText(d.id)}" data-rag-control="true"${disabledAttr}>Delete</button></td></tr>`
            )
            .join("")
        : `<tr><td colspan="6">${schemaProvisioned ? "No documents indexed for this scope." : "No documents available — RAG schema not provisioned (migration 20261223_0005 pending)."}</td></tr>`;
    }
  }

  function bindAdminHandlers(containerEl, activeClusterId) {
    const cancelEditBtn = containerEl.querySelector("#ragCancelEditConfigBtn");
    if (cancelEditBtn && cancelEditBtn.getAttribute("data-rag-bound") !== "true") {
      cancelEditBtn.setAttribute("data-rag-bound", "true");
      cancelEditBtn.addEventListener("click", () => {
        resetEmbeddingForm(containerEl);
        const msg = containerEl.querySelector("#ragConfigMsg");
        if (msg) msg.textContent = "Edit cancelled.";
      });
    }

    const cfgForm = containerEl.querySelector("#ragEmbeddingConfigForm");
    if (cfgForm && cfgForm.getAttribute("data-rag-bound") !== "true") {
      cfgForm.setAttribute("data-rag-bound", "true");
      cfgForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!state.schemaProvisioned) return;
        const msg = containerEl.querySelector("#ragConfigMsg");
        const editingId = state.editingConfigId;
        const existing = editingId
          ? state.cachedConfigs.find((item) => String(item.id) === String(editingId))
          : null;
        if (msg) msg.textContent = editingId ? "Updating…" : "Saving…";
        try {
          const payload = {
            provider_name: containerEl.querySelector("#ragProviderName").value.trim(),
            provider_type: containerEl.querySelector("#ragProviderType").value,
            embedding_model_id: containerEl.querySelector("#ragModelId").value.trim(),
            embedding_dimensions: Number(containerEl.querySelector("#ragDimensions").value || 768),
            api_endpoint: containerEl.querySelector("#ragEndpoint").value.trim(),
            api_token: containerEl.querySelector("#ragApiToken").value,
            enabled: existing ? Boolean(existing.enabled) : true,
            is_default: existing ? Boolean(existing.is_default) : true,
          };
          const url = editingId
            ? `/api/rag/embedding-configs/${encodeURIComponent(editingId)}`
            : "/api/rag/embedding-configs";
          const method = editingId ? "PUT" : "POST";
          await apiFetchJson(url, {
            method,
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          resetEmbeddingForm(containerEl);
          await renderAdminRagPage(containerEl);
          const refreshedMsg = containerEl.querySelector("#ragConfigMsg");
          if (refreshedMsg) {
            refreshedMsg.textContent = editingId
              ? "Embedding provider updated."
              : "Saved (credentials encrypted server-side).";
          }
        } catch (err) {
          if (msg) msg.textContent = sanitizeClientError(err, "Failed to save embedding config.");
        }
      });
    }

    if (typeof containerEl.querySelectorAll === "function") {
      containerEl.querySelectorAll("[data-rag-edit-config]").forEach((btn) => {
        if (btn.getAttribute("data-rag-bound") === "true") return;
        btn.setAttribute("data-rag-bound", "true");
        btn.addEventListener("click", () => {
          if (!state.schemaProvisioned) return;
          const cfgId = btn.getAttribute("data-rag-edit-config");
          const cfg = state.cachedConfigs.find((item) => String(item.id) === String(cfgId));
          if (!cfg) return;
          state.editingConfigId = cfg.id;
          const nameEl = containerEl.querySelector("#ragProviderName");
          const typeEl = containerEl.querySelector("#ragProviderType");
          const modelEl = containerEl.querySelector("#ragModelId");
          const dimsEl = containerEl.querySelector("#ragDimensions");
          const endpointEl = containerEl.querySelector("#ragEndpoint");
          const tokenEl = containerEl.querySelector("#ragApiToken");
          const submitBtn = containerEl.querySelector("#ragSaveConfigBtn");
          const cancelBtn = containerEl.querySelector("#ragCancelEditConfigBtn");
          const msg = containerEl.querySelector("#ragConfigMsg");
          if (nameEl) nameEl.value = cfg.provider_name || "";
          if (typeEl) typeEl.value = cfg.provider_type || "gemini";
          if (modelEl) modelEl.value = cfg.embedding_model_id || "";
          if (dimsEl) dimsEl.value = String(cfg.embedding_dimensions || 768);
          if (endpointEl) endpointEl.value = cfg.api_endpoint || "";
          if (tokenEl) tokenEl.value = "";
          if (submitBtn) submitBtn.textContent = "Update Embedding Provider";
          if (cancelBtn) cancelBtn.hidden = false;
          if (msg) {
            msg.textContent = `Editing "${cfg.provider_name}". Leave API Key blank to keep the saved encrypted key.`;
          }
          if (nameEl) {
            nameEl.scrollIntoView({ behavior: "smooth", block: "center" });
            nameEl.focus();
          }
        });
      });

      containerEl.querySelectorAll("[data-rag-delete-config]").forEach((btn) => {
        if (btn.getAttribute("data-rag-bound") === "true") return;
        btn.setAttribute("data-rag-bound", "true");
        btn.addEventListener("click", async () => {
          if (!state.schemaProvisioned) return;
          const cfgId = btn.getAttribute("data-rag-delete-config");
          if (!cfgId) return;
          const cfg = state.cachedConfigs.find((item) => String(item.id) === String(cfgId));
          const label = cfg ? cfg.provider_name : "this embedding provider";
          if (!global.confirm(`Delete embedding provider "${label}"?`)) return;
          const msg = containerEl.querySelector("#ragConfigMsg");
          btn.disabled = true;
          try {
            await apiFetchJson(`/api/rag/embedding-configs/${encodeURIComponent(cfgId)}`, {
              method: "DELETE",
            });
            if (String(state.editingConfigId) === String(cfgId)) {
              resetEmbeddingForm(containerEl);
            }
            await renderAdminRagPage(containerEl);
            const refreshedMsg = containerEl.querySelector("#ragConfigMsg");
            if (refreshedMsg) refreshedMsg.textContent = `Deleted "${label}".`;
          } catch (err) {
            btn.disabled = false;
            if (msg) msg.textContent = sanitizeClientError(err, "Failed to delete embedding provider.");
          }
        });
      });
    }

    const fileInput = containerEl.querySelector("#ragDocFile");
    if (fileInput && fileInput.getAttribute("data-rag-bound") !== "true") {
      fileInput.setAttribute("data-rag-bound", "true");
      fileInput.addEventListener("change", async () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        const text = await file.text();
        const contentEl = containerEl.querySelector("#ragDocContent");
        const srcEl = containerEl.querySelector("#ragDocSource");
        if (contentEl) contentEl.value = text;
        if (srcEl && !srcEl.value.trim()) srcEl.value = file.name;
      });
    }

    const ingestForm = containerEl.querySelector("#ragIngestForm");
    if (ingestForm && ingestForm.getAttribute("data-rag-bound") !== "true") {
      ingestForm.setAttribute("data-rag-bound", "true");
      ingestForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!state.schemaProvisioned) return;
        const msg = containerEl.querySelector("#ragIngestMsg");
        const scope = containerEl.querySelector("#ragDocScope").value;
        const clusterId = scope === "cluster" ? activeClusterId : null;
        if (scope === "cluster" && !clusterId) {
          if (msg) msg.textContent = "Select an active cluster before ingesting cluster-scoped knowledge.";
          return;
        }
        if (msg) msg.textContent = "Indexing…";
        try {
          await apiFetchJson("/api/rag/documents/ingest", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              source_identifier: containerEl.querySelector("#ragDocSource").value.trim(),
              title: containerEl.querySelector("#ragDocTitle").value.trim() || "Runbook",
              content: containerEl.querySelector("#ragDocContent").value,
              scope,
              cluster_id: clusterId,
            }),
          });
          if (msg) msg.textContent = "Document indexed.";
          await renderAdminRagPage(containerEl);
        } catch (err) {
          if (msg) msg.textContent = sanitizeClientError(err, "Failed to index document.");
        }
      });
    }

    const reconcileBtn = containerEl.querySelector("#ragReconcileBtn");
    if (reconcileBtn && reconcileBtn.getAttribute("data-rag-bound") !== "true") {
      reconcileBtn.setAttribute("data-rag-bound", "true");
      reconcileBtn.addEventListener("click", async () => {
        if (!state.schemaProvisioned) return;
        try {
          await apiFetchJson("/api/rag/documents/reconcile", { method: "POST" });
          await renderAdminRagPage(containerEl);
        } catch (_err) {
          await renderAdminRagPage(containerEl);
        }
      });
    }

    if (typeof containerEl.querySelectorAll === "function") {
      containerEl.querySelectorAll("[data-rag-delete]").forEach((btn) => {
        if (btn.getAttribute("data-rag-bound") === "true") return;
        btn.setAttribute("data-rag-bound", "true");
        btn.addEventListener("click", async () => {
          if (!state.schemaProvisioned) return;
          const docId = btn.getAttribute("data-rag-delete");
          if (!docId) return;
          try {
            await apiFetchJson(`/api/rag/documents/${encodeURIComponent(docId)}`, {
              method: "DELETE",
            });
            await renderAdminRagPage(containerEl);
          } catch (_err) {
            await renderAdminRagPage(containerEl);
          }
        });
      });
    }

    const diagForm = containerEl.querySelector("#ragDiagForm");
    if (diagForm && diagForm.getAttribute("data-rag-bound") !== "true") {
      diagForm.setAttribute("data-rag-bound", "true");
      diagForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!state.schemaProvisioned) return;
        const out = containerEl.querySelector("#ragDiagResults");
        const query = containerEl.querySelector("#ragDiagQuery").value.trim();
        if (!out) return;
        out.innerHTML = renderStatusBannerHtml("loading");
        const res = await retrieveKnowledge(query, { clusterId: activeClusterId });
        if (res.status === "stale_discarded" || res.status === "aborted") {
          return;
        }
        renderInvestigationSection(out, {
          status: res.status,
          error: res.error,
          liveEvidence: "Diagnostics query only — no live pod/event evidence attached.",
          citations: res.results,
        });
      });
    }

    const runEvalBtn = containerEl.querySelector("#ragRunEvalBtn");
    if (runEvalBtn && runEvalBtn.getAttribute("data-rag-bound") !== "true") {
      runEvalBtn.setAttribute("data-rag-bound", "true");
      runEvalBtn.addEventListener("click", async () => {
        if (!state.schemaProvisioned) return;
        const msgEl = containerEl.querySelector("#ragEvalRunMsg");
        const badgeEl = containerEl.querySelector("#ragEvalBadge");
        runEvalBtn.disabled = true;
        runEvalBtn.textContent = "Running…";
        if (badgeEl) {
          badgeEl.textContent = "Running";
          badgeEl.className = "kvi-rag-badge kvi-rag-badge--historical";
        }
        if (msgEl) msgEl.textContent = "Running probe queries against indexed documents…";
        try {
          const out = await apiFetchJson("/api/rag/evaluation/run", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ top_k: 3 }),
          });
          if (msgEl) msgEl.textContent = "";
          renderEvaluationResults(containerEl, out);
        } catch (err) {
          if (badgeEl) {
            badgeEl.textContent = "Not run yet";
            badgeEl.className = "kvi-rag-badge kvi-rag-badge--historical";
          }
          if (msgEl) msgEl.textContent = sanitizeClientError(err, "Evaluation failed.");
          runEvalBtn.textContent = "Run Evaluation";
        } finally {
          runEvalBtn.disabled = !state.schemaProvisioned;
        }
      });
    }
  }


  async function renderAdminRagPage(containerEl) {
      const isRagPageActive = () => {
        const pageEl = document.getElementById("ragConfigPage");
        return Boolean(pageEl && !pageEl.classList.contains("hidden"));
      };

      if (!containerEl || !isRagPageActive()) return;
      containerEl.hidden = false;

      if (!isAdminUser()) {
        containerEl.innerHTML = renderAccessDeniedHtml();
        return;
      }

      if (state.adminAbortController) {
        state.adminAbortController.abort();
      }

      const controller = new AbortController();
      state.adminAbortController = controller;
      const reqSeq = ++state.adminRequestSeq;
      const requestedClusterId = getActiveClusterId();

      // STEP 1 & 2: Render complete 6-section static layout + known baseline synchronously.
      // Never wait for or blank on API calls.
      const baselineProv = buildProvisioningDisplay(KNOWN_BASELINE_HEALTH);
      containerEl.innerHTML = buildStaticAdminShellHtml(
        baselineProv,
        requestedClusterId
      );
      bindAdminHandlers(containerEl, requestedClusterId);

      // STEP 3: Fetch authenticated /api/rag/health asynchronously and update in place.
      try {
        const health = await apiFetchJson("/api/rag/health", {
          method: "GET",
          signal: controller.signal,
        });

        if (
          reqSeq !== state.adminRequestSeq ||
          getActiveClusterId() !== requestedClusterId ||
          !isRagPageActive()
        ) {
          return;
        }

        applyHealthState(health);
        const prov = buildProvisioningDisplay(health);
        applyProvisioningToDom(containerEl, health, prov);

        let configs = [];
        let docs = [];

        if (prov.schemaProvisioned) {
          try {
            const docUrl = `/api/rag/documents${
              requestedClusterId
                ? `?cluster_id=${encodeURIComponent(requestedClusterId)}`
                : ""
            }`;

            const [cfgRes, docRes] = await Promise.all([
              apiFetchJson("/api/rag/embedding-configs", {
                method: "GET",
                signal: controller.signal,
              }),
              apiFetchJson(docUrl, {
                method: "GET",
                signal: controller.signal,
              }),
            ]);

            if (
              reqSeq !== state.adminRequestSeq ||
              getActiveClusterId() !== requestedClusterId ||
              !isRagPageActive()
            ) {
              return;
            }

            configs = Array.isArray(cfgRes) ? cfgRes : [];
            docs = Array.isArray(docRes) ? docRes : [];
          } catch (err) {
            if (err && err.name === "AbortError") return;

            if (
              reqSeq !== state.adminRequestSeq ||
              !isRagPageActive()
            ) {
              return;
            }

            const notice = containerEl.querySelector("#ragStatusNotice");
            if (notice) {
              notice.className = "kvi-rag-state kvi-rag-state--error";
              notice.textContent = sanitizeClientError(
                err,
                "Unable to load RAG data."
              );
            }
          }
        }

        if (
          reqSeq !== state.adminRequestSeq ||
          getActiveClusterId() !== requestedClusterId ||
          !isRagPageActive()
        ) {
          return;
        }

        state.cachedConfigs = configs;
        state.cachedDocuments = docs;

        renderTablesInPlace(
          containerEl,
          configs,
          docs,
          prov.schemaProvisioned
        );
        bindAdminHandlers(containerEl, requestedClusterId);

      } catch (err) {
        if (err && err.name === "AbortError") return;

        if (
          reqSeq !== state.adminRequestSeq ||
          !isRagPageActive()
        ) {
          return;
        }

        // STEP 5: Preserve ALL 6 sections — update ONLY the status notice banner.
        const notice = containerEl.querySelector("#ragStatusNotice");

        if (notice) {
          notice.className = "kvi-rag-state kvi-rag-state--error";
          notice.textContent = sanitizeClientError(
            err,
            "Live RAG status check failed. Displaying baseline provisioning status."
          );
        }

        setControlsDisabled(containerEl, true);

      } finally {
        if (state.adminAbortController === controller) {
          state.adminAbortController = null;
        }
      }
  }

  function cancelAdminRagRender() {
    state.adminRequestSeq++;

    if (state.adminAbortController) {
      state.adminAbortController.abort();
      state.adminAbortController = null;
    }
  }

  function init() {
    if (state.initialized) return;
    state.initialized = true;

    if (typeof global.addEventListener === "function") {
      global.addEventListener("kube:cluster-changed", (event) => {
        const nextId =
          event && event.detail ? event.detail.clusterId || event.detail.id : null;
        invalidateClusterContext(nextId);
        const pageEl =
          typeof document !== "undefined" ? document.getElementById("ragConfigPage") : null;
        const adminContainer =
          typeof document !== "undefined" ? document.getElementById("ragAdminContainer") : null;
        if (
          adminContainer &&
          pageEl &&
          pageEl.classList &&
          !pageEl.classList.contains("hidden")
        ) {
          renderAdminRagPage(adminContainer);
        }
      });
    }
  }

  init();

  global.KubeRAGPanel = {
    state,
    init,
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
    cancelAdminRagRender,
    buildProvisioningDisplay,
    buildStaticAdminShellHtml,
  };
})(typeof window !== "undefined" ? window : globalThis);