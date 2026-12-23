/* Kube-InsightAI V2.0 — RAG Frontend Integration (Cluster-Aware & Provisioning-Aware)
 *
 * Integrates with existing:
 *   - window.KubeAuth.apiFetch / window.KubeAuth.getUser
 *   - window.KubeMultiCluster.getActiveClusterId & "kube:cluster-changed" event
 *
 * Does NOT modify standalone frontend/assistant/assistant.js.
 * Does NOT store, log, or display decrypted/encrypted API keys or tokens.
 * Backend authentication and authorization remain strictly authoritative.
 */

(function (global) {
  "use strict";

  const state = {
    initialized: false,
    activeClusterId: null,
    featureEnabled: false,
    backend: "chroma",
    schemaProvisioned: false,
    migrationStatus: "pending",
    operationalReadiness: "not_ready",
    alembicRevision: null,
    lastHealth: null,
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
    const d = data || {};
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
      loading: "Loading authorized RAG status and cluster knowledge…",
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
    const h = health || {};
    const ext = h.pgvector_extension || {};
    const extText = ext.installed
      ? `Available${ext.version ? ` (v${ext.version})` : ""}`
      : ext.status === "sqlite_test"
        ? "SQLite Test Mode"
        : "Missing";
    const schemaProvisioned = Boolean(
      h.schema_tables && h.schema_tables.provisioned === true
    );
    const schemaText = schemaProvisioned ? "Provisioned" : "Not provisioned";
    const migrationText =
      h.migration_status === "applied"
        ? "Applied"
        : `Pending (${h.target_migration_revision || "20261223_0005"})`;
    const ready = h.operational_readiness === "ready";
    const readinessText = ready ? "Ready" : "Not ready";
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
      reason: h.readiness_reason || (ready ? "Operational." : "RAG schema or embedding config not ready."),
      alembicRev: h.alembic_revision || "unknown",
      evalStatus:
        h.evaluation_status === "ready_for_eval"
          ? "Ready for evaluation"
          : "Pending schema provisioning",
    };
  }

  async function renderAdminRagPage(containerEl) {
    if (!containerEl) return;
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

    containerEl.innerHTML = renderStatusBannerHtml("loading");

    try {
      const health = await apiFetchJson("/api/rag/health", {
        method: "GET",
        signal: controller.signal,
      });
      if (reqSeq !== state.adminRequestSeq || getActiveClusterId() !== requestedClusterId) {
        return;
      }
      applyHealthState(health);

      const prov = buildProvisioningDisplay(health);
      let configs = [];
      let docs = [];
      let subError = null;

      if (prov.schemaProvisioned) {
        try {
          const docUrl = `/api/rag/documents${
            requestedClusterId ? `?cluster_id=${encodeURIComponent(requestedClusterId)}` : ""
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
          if (reqSeq !== state.adminRequestSeq || getActiveClusterId() !== requestedClusterId) {
            return;
          }
          configs = Array.isArray(cfgRes) ? cfgRes : [];
          docs = Array.isArray(docRes) ? docRes : [];
        } catch (err) {
          if (err && err.name === "AbortError") return;
          subError = sanitizeClientError(err);
        }
      }

      state.cachedConfigs = configs;
      state.cachedDocuments = docs;

      const disabledAttr = prov.schemaProvisioned ? "" : " disabled";
      const cfgRows = configs
        .map(
          (c) =>
            `<tr><td>${escapeText(c.provider_name)}</td>` +
            `<td>${escapeText(c.embedding_model_id)}</td>` +
            `<td>${escapeText(c.embedding_dimensions)}</td>` +
            `<td>${c.has_api_key ? "Configured (Encrypted)" : "Missing"}</td>` +
            `<td>${c.is_default ? "Default" : "Secondary"}</td></tr>`
        )
        .join("");

      const docRows = docs
        .map(
          (d) =>
            `<tr><td>${escapeText(d.source_identifier)}</td>` +
            `<td><span class="kvi-rag-badge kvi-rag-badge--${escapeText(d.scope)}">${escapeText(d.scope)}</span></td>` +
            `<td>${escapeText(d.cluster_id || "global")}</td>` +
            `<td>${escapeText(d.indexing_status)}</td>` +
            `<td>${escapeText(d.error_message || "—")}</td>` +
            `<td><button type="button" class="kvi-rag-btn kvi-rag-btn--danger" data-rag-delete="${escapeText(d.id)}"${disabledAttr}>Delete</button></td></tr>`
        )
        .join("");

      const pendingBanner = prov.schemaProvisioned
        ? ""
        : `<div class="kvi-rag-state kvi-rag-state--error" data-rag-provisioning="pending">` +
          `<strong>Schema Not Provisioned:</strong> ${escapeText(prov.reason)} ` +
          `Controls are read-only until migration <code>${escapeText(health.target_migration_revision || "20261223_0005")}</code> is applied.` +
          `</div>`;

      const subErrorBanner = subError
        ? `<div class="kvi-rag-state kvi-rag-state--error">${escapeText(subError)}</div>`
        : "";

      const missingTablesList =
        health.schema_tables && Array.isArray(health.schema_tables.missing) && health.schema_tables.missing.length
          ? `Missing tables: ${escapeText(health.schema_tables.missing.join(", "))}.`
          : "All required RAG tables present.";

      const clusterLabel = requestedClusterId
        ? `Active cluster: ${escapeText(requestedClusterId)}`
        : "Scope: Global knowledge only (no cluster selected)";

      containerEl.innerHTML =
        '<div class="kvi-rag-panel">' +
        pendingBanner +
        subErrorBanner +
        '<div class="kvi-rag-card">' +
        '<div class="kvi-rag-header"><h3>RAG System Health &amp; Provisioning</h3>' +
        `<span class="kvi-rag-badge kvi-rag-badge--${prov.readinessBadge}">${escapeText(prov.readinessText)}</span></div>` +
        '<div class="kvi-rag-status-grid">' +
        `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">PostgreSQL Extension</span>` +
        `<span class="kvi-rag-stat-value">${escapeText(prov.extText)}</span></div>` +
        `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">RAG Schema</span>` +
        `<span class="kvi-rag-stat-value">${escapeText(prov.schemaText)}</span></div>` +
        `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">Migration Status</span>` +
        `<span class="kvi-rag-stat-value">${escapeText(prov.migrationText)}</span></div>` +
        `<div class="kvi-rag-stat"><span class="kvi-rag-stat-label">RAG Operational Readiness</span>` +
        `<span class="kvi-rag-stat-value">${escapeText(prov.readinessText)}</span></div>` +
        '</div>' +
        `<div class="kvi-rag-meta">` +
        `Backend: <strong>${escapeText(health.backend || "chroma")}</strong> · ` +
        `Flag: <strong>${health.pgvector_rag_enabled ? "enabled" : "disabled"}</strong> · ` +
        `Alembic Revision: <strong>${escapeText(prov.alembicRev)}</strong> · ` +
        `Chat Authority: <strong>${escapeText(health.chat_config_authority || "llm_config")}</strong> · ` +
        `Embedding Authority: <strong>${escapeText(health.embedding_config_authority || "llm_provider_configs")}</strong><br>` +
        `${missingTablesList}</div></div>` +

        '<div class="kvi-rag-card">' +
        '<div class="kvi-rag-header"><h3>Embedding Provider Configuration</h3>' +
        '<span class="kvi-rag-badge kvi-rag-badge--historical">Credentials Redacted</span></div>' +
        '<div class="kvi-rag-table-wrap"><table class="kvi-rag-table"><thead><tr>' +
        '<th>Provider</th><th>Model</th><th>Dims</th><th>Key Status</th><th>Role</th></tr></thead>' +
        `<tbody>${cfgRows || `<tr><td colspan="5">${prov.schemaProvisioned ? "No embedding providers configured." : "Unavailable — RAG schema not provisioned."}</td></tr>`}</tbody></table></div>` +
        '<form id="ragEmbeddingConfigForm" class="kvi-rag-form-grid">' +
        `<div class="kvi-rag-field"><label for="ragProviderName">Provider Name</label><input id="ragProviderName" class="kvi-rag-input" type="text" placeholder="gemini-default"${disabledAttr}></div>` +
        `<div class="kvi-rag-field"><label for="ragProviderType">Provider Type</label><select id="ragProviderType" class="kvi-rag-select"${disabledAttr}><option value="gemini">gemini</option><option value="openai">openai</option><option value="openai_compatible">openai_compatible</option></select></div>` +
        `<div class="kvi-rag-field"><label for="ragModelId">Embedding Model</label><input id="ragModelId" class="kvi-rag-input" type="text" value="models/gemini-embedding-001"${disabledAttr}></div>` +
        `<div class="kvi-rag-field"><label for="ragDimensions">Dimensions</label><input id="ragDimensions" class="kvi-rag-input" type="number" value="768" min="1" max="3072"${disabledAttr}></div>` +
        `<div class="kvi-rag-field"><label for="ragEndpoint">API Endpoint</label><input id="ragEndpoint" class="kvi-rag-input" type="url" placeholder="https://..."${disabledAttr}></div>` +
        `<div class="kvi-rag-field"><label for="ragApiToken">API Key / Token (write-only)</label><input id="ragApiToken" class="kvi-rag-input" type="password" autocomplete="new-password" placeholder="Never displayed after save"${disabledAttr}></div>` +
        `<div class="kvi-rag-field kvi-rag-field--full"><div class="kvi-rag-actions">` +
        `<button type="submit" class="kvi-rag-btn"${disabledAttr}>Save Embedding Provider</button>` +
        `<span id="ragConfigMsg" class="kvi-rag-meta" role="status" aria-live="polite"></span>` +
        '</div></div></form></div>' +

        '<div class="kvi-rag-card">' +
        '<div class="kvi-rag-header"><h3>Document Ingestion &amp; Indexing</h3>' +
        `<span class="kvi-rag-badge kvi-rag-badge--cluster">${clusterLabel}</span></div>` +
        '<form id="ragIngestForm" class="kvi-rag-form-grid">' +
        `<div class="kvi-rag-field"><label for="ragDocSource">Source Identifier</label><input id="ragDocSource" class="kvi-rag-input" type="text" placeholder="runbooks/crashloop.md"${disabledAttr}></div>` +
        `<div class="kvi-rag-field"><label for="ragDocTitle">Title</label><input id="ragDocTitle" class="kvi-rag-input" type="text" placeholder="CrashLoopBackOff Runbook"${disabledAttr}></div>` +
        `<div class="kvi-rag-field"><label for="ragDocScope">Knowledge Scope</label><select id="ragDocScope" class="kvi-rag-select"${disabledAttr}><option value="global">Global</option><option value="cluster">Active Cluster</option></select></div>` +
        `<div class="kvi-rag-field"><label for="ragDocFile">Upload .md File</label><input id="ragDocFile" class="kvi-rag-input" type="file" accept=".md,.markdown,text/markdown,text/plain"${disabledAttr}></div>` +
        `<div class="kvi-rag-field kvi-rag-field--full"><label for="ragDocContent">Markdown Content</label><textarea id="ragDocContent" class="kvi-rag-textarea" placeholder="Paste Markdown runbook content or select a .md file above..."${disabledAttr}></textarea></div>` +
        `<div class="kvi-rag-field kvi-rag-field--full"><div class="kvi-rag-actions">` +
        `<button type="submit" class="kvi-rag-btn"${disabledAttr}>Ingest &amp; Index Document</button>` +
        `<span id="ragIngestMsg" class="kvi-rag-meta" role="status" aria-live="polite"></span>` +
        '</div></div></form></div>' +

        '<div class="kvi-rag-card">' +
        '<div class="kvi-rag-header"><h3>Global &amp; Cluster Knowledge Documents</h3>' +
        `<button type="button" id="ragReconcileBtn" class="kvi-rag-btn kvi-rag-btn--secondary"${disabledAttr}>Reconcile Status</button></div>` +
        '<div class="kvi-rag-table-wrap"><table class="kvi-rag-table"><thead><tr>' +
        '<th>Source</th><th>Scope</th><th>Cluster</th><th>Status</th><th>Last Error</th><th>Action</th></tr></thead>' +
        `<tbody>${docRows || `<tr><td colspan="6">${prov.schemaProvisioned ? "No documents indexed for this scope." : "Unavailable — RAG schema not provisioned."}</td></tr>`}</tbody></table></div></div>` +

        '<div class="kvi-rag-card">' +
        '<div class="kvi-rag-header"><h3>Retrieval Diagnostics</h3>' +
        '<span class="kvi-rag-badge kvi-rag-badge--live">Live vs Historical Split</span></div>' +
        '<form id="ragDiagForm" class="kvi-rag-form-grid">' +
        `<div class="kvi-rag-field kvi-rag-field--full"><label for="ragDiagQuery">Test Query</label><input id="ragDiagQuery" class="kvi-rag-input" type="text" placeholder="e.g. CrashLoopBackOff memory limit"${disabledAttr}></div>` +
        `<div class="kvi-rag-field kvi-rag-field--full"><div class="kvi-rag-actions">` +
        `<button type="submit" class="kvi-rag-btn"${disabledAttr}>Run Retrieval Diagnostic</button>` +
        '</div></div></form>' +
        `<div id="ragDiagResults" class="kvi-rag-meta">${prov.schemaProvisioned ? "Enter a query to inspect authorized retrieval results." : "Retrieval diagnostics disabled until migration 20261223_0005 is applied."}</div></div>` +

        '<div class="kvi-rag-card">' +
        '<div class="kvi-rag-header"><h3>RAG Evaluation Status</h3>' +
        `<span class="kvi-rag-badge kvi-rag-badge--${prov.schemaProvisioned ? "historical" : "pending"}">${escapeText(prov.evalStatus)}</span></div>` +
        `<div class="kvi-rag-meta">${prov.schemaProvisioned ? "Schema is provisioned. Run offline/runtime evaluation against indexed documents before enabling production reliance." : "No evaluation metrics available yet because RAG schema tables (llm_provider_configs, rag_documents, rag_chunks) are not provisioned."}</div></div>` +
        "</div>";

      if (prov.schemaProvisioned) {
        bindAdminHandlers(containerEl, requestedClusterId);
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (reqSeq !== state.adminRequestSeq) return;
      containerEl.innerHTML = renderStatusBannerHtml("error", sanitizeClientError(err));
    } finally {
      if (state.adminAbortController === controller) {
        state.adminAbortController = null;
      }
    }
  }

  function bindAdminHandlers(containerEl, activeClusterId) {
    const cfgForm = containerEl.querySelector("#ragEmbeddingConfigForm");
    if (cfgForm) {
      cfgForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const msg = containerEl.querySelector("#ragConfigMsg");
        if (msg) msg.textContent = "Saving…";
        try {
          await apiFetchJson("/api/rag/embedding-configs", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              provider_name: containerEl.querySelector("#ragProviderName").value.trim(),
              provider_type: containerEl.querySelector("#ragProviderType").value,
              embedding_model_id: containerEl.querySelector("#ragModelId").value.trim(),
              embedding_dimensions: Number(containerEl.querySelector("#ragDimensions").value || 768),
              api_endpoint: containerEl.querySelector("#ragEndpoint").value.trim(),
              api_token: containerEl.querySelector("#ragApiToken").value,
              enabled: true,
              is_default: true,
            }),
          });
          containerEl.querySelector("#ragApiToken").value = "";
          if (msg) msg.textContent = "Saved (credentials encrypted server-side).";
          await renderAdminRagPage(containerEl);
        } catch (err) {
          if (msg) msg.textContent = sanitizeClientError(err, "Failed to save embedding config.");
        }
      });
    }

    const fileInput = containerEl.querySelector("#ragDocFile");
    if (fileInput) {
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
    if (ingestForm) {
      ingestForm.addEventListener("submit", async (e) => {
        e.preventDefault();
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
    if (reconcileBtn) {
      reconcileBtn.addEventListener("click", async () => {
        try {
          await apiFetchJson("/api/rag/documents/reconcile", { method: "POST" });
          await renderAdminRagPage(containerEl);
        } catch (_err) {
          await renderAdminRagPage(containerEl);
        }
      });
    }

    containerEl.querySelectorAll("[data-rag-delete]").forEach((btn) => {
      btn.addEventListener("click", async () => {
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

    const diagForm = containerEl.querySelector("#ragDiagForm");
    if (diagForm) {
      diagForm.addEventListener("submit", async (e) => {
        e.preventDefault();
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
    buildProvisioningDisplay,
  };
})(typeof window !== "undefined" ? window : globalThis);
