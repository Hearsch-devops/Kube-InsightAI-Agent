/* Kube-InsightAI V2.0 — Phase A Incident Intelligence UI (Read-Only MVP + Create + Read-Only Verify)
 *
 * Uses existing Phase A endpoints only:
 *   - GET  /api/incidents?cluster_id=...&namespace=...&lifecycle_status=...&limit=25&offset=0
 *   - POST /api/incidents
 *   - GET  /api/incidents/{incident_id}?cluster_id=...
 *   - POST /api/incidents/{incident_id}/verify
 *
 * Lifecycle states: all six DB states (open, investigating, mitigating, resolved, closed, reopened).
 * Severity: intentionally deferred (no severity column, filter, or badge).
 *
 * Integrates with:
 *   - window.KubeAuth.apiFetch
 *   - window.KubeMultiCluster.getActiveClusterId & "kube:cluster-changed" event
 *   - window.KubeInvestigationView.renderInvestigationExperience (optional enhancement)
 */

(function (global) {
  "use strict";

  const LIFECYCLE_STATES = [
    "open",
    "investigating",
    "mitigating",
    "resolved",
    "closed",
    "reopened",
  ];

  const PROVENANCE_LABELS = {
    llm_classified: "AI Classified",
    reference_validated: "Reference Validated",
    operator_confirmed: "Operator Confirmed",
    semantically_verified: "Semantically Verified",
  };

  const PAGE_LIMIT = 25;

  const state = {
    container: null,
    clusterId: "",
    clusters: [],
    namespaceFilter: "",
    statusFilter: "",
    offset: 0,
    incidents: [],
    selectedId: null,
    detail: null,
    activeDetailTab: "overview",
    notice: null, // { level: "info"|"warn"|"error", text: string }
    loadingList: false,
    loadingDetail: false,
    verifying: false,
    modalOpen: false,
    modalError: "",
    submittingCreate: false,
  };

  function esc(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(value) {
    if (!value) return "—";
    try {
      return new Date(value).toLocaleString();
    } catch (_) {
      return String(value);
    }
  }

  function apiFetch(url, options) {
    if (global.KubeAuth && typeof global.KubeAuth.apiFetch === "function") {
      return global.KubeAuth.apiFetch(url, options);
    }
    return fetch(url, options);
  }

  function getActiveClusterFromHost() {
    if (
      global.KubeMultiCluster &&
      typeof global.KubeMultiCluster.getActiveClusterId === "function"
    ) {
      return global.KubeMultiCluster.getActiveClusterId() || "";
    }
    return "";
  }

  function setNotice(level, text) {
    state.notice = text ? { level, text } : null;
  }

  async function loadClustersIfNeeded() {
    try {
      const resp = await apiFetch("/api/clusters");
      if (!resp.ok) return;
      const data = await resp.json();
      const list = Array.isArray(data)
        ? data
        : Array.isArray(data?.clusters)
          ? data.clusters
          : [];
      state.clusters = list
        .filter((c) => c && c.id && c.status !== "revoked")
        .map((c) => ({
          id: String(c.id),
          name: c.name || c.display_name || String(c.id),
        }));
    } catch (_) {
      // Keep cluster selector graceful if endpoint is unavailable.
    }

    const hostCluster = getActiveClusterFromHost();
    if (!state.clusterId) {
      if (hostCluster && state.clusters.some((c) => c.id === hostCluster)) {
        state.clusterId = hostCluster;
      } else if (state.clusters.length > 0) {
        state.clusterId = state.clusters[0].id;
      } else if (hostCluster) {
        state.clusterId = hostCluster;
      }
    }
  }

  async function fetchIncidents() {
    if (!state.clusterId) {
      state.incidents = [];
      setNotice("warn", "Select an authorized cluster to view incidents.");
      render();
      return;
    }

    state.loadingList = true;
    setNotice(null, "");
    render();

    const params = new URLSearchParams({
      cluster_id: state.clusterId,
      limit: String(PAGE_LIMIT),
      offset: String(state.offset),
    });
    if (state.namespaceFilter.trim()) {
      params.set("namespace", state.namespaceFilter.trim());
    }
    if (state.statusFilter) {
      params.set("lifecycle_status", state.statusFilter);
    }

    try {
      const resp = await apiFetch(`/api/incidents?${params.toString()}`);
      if (resp.status === 503) {
        state.incidents = [];
        setNotice(
          "warn",
          "Incident memory schema is not migrated yet (HTTP 503). Ask the DBA to apply Batch 5 migrations."
        );
      } else if (resp.status === 404) {
        state.incidents = [];
        setNotice("error", "Cluster or incident not found (HTTP 404).");
      } else if (resp.status === 401 || resp.status === 403) {
        state.incidents = [];
        setNotice("error", `Access denied while loading incidents (HTTP ${resp.status}).`);
      } else if (!resp.ok) {
        state.incidents = [];
        setNotice("error", `Failed to load incidents (HTTP ${resp.status}).`);
      } else {
        const data = await resp.json();
        state.incidents = Array.isArray(data?.incidents) ? data.incidents : [];
        if (
          state.selectedId &&
          !state.incidents.some((inc) => inc.id === state.selectedId)
        ) {
          state.selectedId = null;
          state.detail = null;
        }
      }
    } catch (err) {
      state.incidents = [];
      setNotice("error", `Network error while loading incidents: ${err?.message || err}`);
    } finally {
      state.loadingList = false;
      render();
    }
  }

  async function fetchIncidentDetail(incidentId) {
    if (!incidentId || !state.clusterId) return;
    state.selectedId = incidentId;
    state.loadingDetail = true;
    state.detail = null;
    state.activeDetailTab = "overview";
    render();

    const params = new URLSearchParams({ cluster_id: state.clusterId });
    try {
      const resp = await apiFetch(
        `/api/incidents/${encodeURIComponent(incidentId)}?${params.toString()}`
      );
      if (resp.status === 503) {
        setNotice(
          "warn",
          "Incident memory schema is not migrated yet (HTTP 503)."
        );
      } else if (!resp.ok) {
        setNotice("error", `Failed to load incident detail (HTTP ${resp.status}).`);
      } else {
        state.detail = await resp.json();
      }
    } catch (err) {
      setNotice("error", `Network error while loading detail: ${err?.message || err}`);
    } finally {
      state.loadingDetail = false;
      render();
    }
  }

  async function runVerify() {
    if (!state.selectedId || !state.clusterId || state.verifying) return;
    state.verifying = true;
    setNotice("info", "Running read-only resolution verification...");
    render();

    try {
      const resp = await apiFetch(
        `/api/incidents/${encodeURIComponent(state.selectedId)}/verify`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cluster_id: state.clusterId }),
        }
      );
      if (!resp.ok) {
        const errBody = await resp.json().catch(() => ({}));
        setNotice(
          "error",
          errBody?.detail || `Verification failed (HTTP ${resp.status}).`
        );
      } else {
        setNotice("info", "Read-only resolution verification completed.");
        await fetchIncidentDetail(state.selectedId);
        await fetchIncidents();
      }
    } catch (err) {
      setNotice("error", `Verification network error: ${err?.message || err}`);
    } finally {
      state.verifying = false;
      render();
    }
  }

  async function submitCreateIncident(formData) {
    if (state.submittingCreate || !state.clusterId) return;
    state.submittingCreate = true;
    state.modalError = "";
    render();

    const symptomCodes = String(formData.symptom_codes || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const payload = {
      cluster_id: state.clusterId,
      namespace: formData.namespace || "default",
      title: formData.title || "",
      summary: formData.summary || "",
      resource_kind: formData.resource_kind || null,
      resource_name: formData.resource_name || null,
      workload_name: formData.workload_name || null,
      symptom_codes: symptomCodes,
    };

    try {
      const resp = await apiFetch("/api/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!resp.ok) {
        const errBody = await resp.json().catch(() => ({}));
        state.modalError =
          errBody?.detail || `Could not create incident (HTTP ${resp.status}).`;
      } else {
        const data = await resp.json();
        state.modalOpen = false;
        state.modalError = "";
        setNotice(
          "info",
          data?.created
            ? "Incident created."
            : "Matching active incident found (deduplicated)."
        );
        await fetchIncidents();
        if (data?.incident?.id) {
          await fetchIncidentDetail(data.incident.id);
        }
      }
    } catch (err) {
      state.modalError = `Network error: ${err?.message || err}`;
    } finally {
      state.submittingCreate = false;
      render();
    }
  }

  function renderKpis() {
    const counts = {};
    for (const s of LIFECYCLE_STATES) counts[s] = 0;
    for (const inc of state.incidents) {
      const st = inc.lifecycle_status;
      if (st in counts) counts[st] += 1;
    }
    return `
      <div class="kvi-inc-kpis" aria-label="Lifecycle status counts for current page">
        ${LIFECYCLE_STATES.map(
          (st) => `
          <div class="kvi-inc-kpi">
            <span class="kvi-inc-kpi-label">${esc(st)}</span>
            <span class="kvi-inc-kpi-value">${counts[st]}</span>
          </div>`
        ).join("")}
      </div>
      <div class="kvi-inc-muted">Counts reflect the currently loaded page (${state.incidents.length} items). Cluster-wide totals arrive in Phase C.</div>
    `;
  }

  function renderDetailBody() {
    if (state.loadingDetail) {
      return `<p class="kvi-inc-muted">Loading incident detail...</p>`;
    }
    if (!state.detail || !state.detail.incident) {
      return `<p class="kvi-inc-muted">Select an incident on the left to inspect its provenance, investigations, remediations, verifications, and knowledge history.</p>`;
    }

    const inc = state.detail.incident;
    const investigations = Array.isArray(state.detail.investigations)
      ? state.detail.investigations
      : [];
    const remediations = Array.isArray(state.detail.remediations)
      ? state.detail.remediations
      : [];
    const verifications = Array.isArray(state.detail.verifications)
      ? state.detail.verifications
      : [];
    const knowledgeHistory = Array.isArray(state.detail.knowledge_history)
      ? state.detail.knowledge_history
      : [];

    const provLabel = PROVENANCE_LABELS[inc.rca_provenance] || inc.rca_provenance || "Unknown";

    let tabHtml = "";
    if (state.activeDetailTab === "overview") {
      tabHtml = `
        <div class="kvi-inc-section-item">
          <strong>Summary (redacted)</strong>
          <p>${esc(inc.summary_redacted || "No summary recorded.")}</p>
        </div>
        <div class="kvi-inc-section-item">
          <strong>Target &amp; Symptoms</strong>
          <div class="kvi-inc-row-meta">
            <span>Namespace: ${esc(inc.namespace || "—")}</span>
            <span>Kind: ${esc(inc.resource_kind || "—")}</span>
            <span>Resource: ${esc(inc.resource_name || "—")}</span>
            <span>Workload: ${esc(inc.workload_name || "—")}</span>
          </div>
          <div class="kvi-inc-badges" style="margin-top:6px;">
            ${(inc.symptom_codes || []).length
              ? inc.symptom_codes.map((c) => `<span class="kvi-inc-badge">${esc(c)}</span>`).join("")
              : `<span class="kvi-inc-muted">No symptom codes</span>`}
          </div>
        </div>
        <div class="kvi-inc-section-item">
          <strong>Verification &amp; Causality Notice</strong>
          <p class="kvi-inc-muted">
            Verification status: <strong>${esc(inc.verification_status)}</strong> · Clean run streak: <strong>${esc(inc.clean_run_streak)}</strong>.
            ${inc.operator_confirmed_at
              ? " Confirmed workload recovery; does not prove RCA causality."
              : " Resolution confirmation requires governance approval in Phase B."}
          </p>
        </div>
      `;
    } else if (state.activeDetailTab === "investigations") {
      tabHtml = investigations.length
        ? investigations
            .map(
              (inv, idx) => `
              <div class="kvi-inc-section-item">
                <strong>Investigation #${idx + 1}</strong>
                <div class="kvi-inc-muted">${esc(inv.created_at ? formatDate(inv.created_at) : "")}</div>
                <p>${esc(inv.summary_redacted || inv.rca_summary || JSON.stringify(inv))}</p>
              </div>`
            )
            .join("")
        : `<p class="kvi-inc-muted">No investigations recorded for this incident.</p>`;
    } else if (state.activeDetailTab === "remediations") {
      tabHtml = remediations.length
        ? remediations
            .map(
              (rem, idx) => `
              <div class="kvi-inc-section-item">
                <strong>Remediation #${idx + 1}</strong>
                <p>${esc(rem.action_summary || rem.status || JSON.stringify(rem))}</p>
              </div>`
            )
            .join("")
        : `<p class="kvi-inc-muted">No remediation records linked.</p>`;
    } else if (state.activeDetailTab === "verifications") {
      tabHtml = verifications.length
        ? verifications
            .map(
              (v) => `
              <div class="kvi-inc-section-item">
                <div class="kvi-inc-badges">
                  <span class="kvi-inc-badge">${esc(v.outcome || v.status || "run")}</span>
                  <span class="kvi-inc-muted">${esc(formatDate(v.created_at || v.verified_at))}</span>
                </div>
                <p class="kvi-inc-muted">${esc(v.summary || v.reason || "Read-only verification run")}</p>
              </div>`
            )
            .join("")
        : `<p class="kvi-inc-muted">No verification runs recorded yet.</p>`;
    } else if (state.activeDetailTab === "knowledge") {
      tabHtml = knowledgeHistory.length
        ? knowledgeHistory
            .map(
              (k) => `
              <div class="kvi-inc-section-item">
                <div class="kvi-inc-badges">
                  <span class="kvi-inc-badge">${esc(k.status || "record")}</span>
                  <span class="kvi-inc-muted">${esc(formatDate(k.created_at))}</span>
                </div>
                <p>${esc(k.summary_redacted || k.reason || JSON.stringify(k))}</p>
              </div>`
            )
            .join("")
        : `<p class="kvi-inc-muted">No incident knowledge promotions recorded.</p>`;
    }

    return `
      <div class="kvi-inc-detail-head">
        <div>
          <h3 style="margin:0 0 6px 0;">${esc(inc.title)}</h3>
          <div class="kvi-inc-badges">
            <span class="kvi-inc-badge status-${esc(inc.lifecycle_status)}">${esc(inc.lifecycle_status)}</span>
            <span class="kvi-inc-badge prov-${esc(inc.rca_provenance)}">${esc(provLabel)}</span>
            <span class="kvi-inc-badge">Verification: ${esc(inc.verification_status)} (${esc(inc.clean_run_streak)})</span>
          </div>
          <div class="kvi-inc-muted" style="margin-top:6px;">
            Created: ${esc(formatDate(inc.created_at))} · Updated: ${esc(formatDate(inc.updated_at))}
          </div>
        </div>
        <div class="kvi-inc-badges">
          <button type="button" class="kvi-inc-btn" data-inc-action="verify" ${state.verifying ? "disabled" : ""}>
            ${state.verifying ? "Verifying..." : "Verify Recovery"}
          </button>
        </div>
      </div>

      <div class="kvi-inc-subtabs" role="tablist">
        ${[
          ["overview", "Overview"],
          ["investigations", `Investigations (${investigations.length})`],
          ["remediations", `Remediations (${remediations.length})`],
          ["verifications", `Verifications (${verifications.length})`],
          ["knowledge", `Knowledge (${knowledgeHistory.length})`],
        ]
          .map(
            ([id, label]) => `
            <button type="button" class="kvi-inc-subtab ${state.activeDetailTab === id ? "active" : ""}" data-inc-subtab="${id}">
              ${esc(label)}
            </button>`
          )
          .join("")}
      </div>

      <div id="kviIncTabContent">${tabHtml}</div>
    `;
  }

  function renderModal() {
    if (!state.modalOpen) return "";
    return `
      <div class="kvi-inc-modal-backdrop" role="dialog" aria-modal="true" aria-label="Create Incident">
        <form class="kvi-inc-modal" id="kviIncCreateForm">
          <h3 style="margin:0;">Create Incident</h3>
          ${state.modalError ? `<div class="kvi-inc-banner error">${esc(state.modalError)}</div>` : ""}
          <div class="kvi-inc-modal-row">
            <div class="kvi-inc-field">
              <label for="incCreateNs">Namespace</label>
              <input id="incCreateNs" name="namespace" required value="default" maxlength="63" />
            </div>
            <div class="kvi-inc-field">
              <label for="incCreateKind">Resource Kind</label>
              <input id="incCreateKind" name="resource_kind" placeholder="Pod, Deployment..." maxlength="63" />
            </div>
          </div>
          <div class="kvi-inc-modal-row">
            <div class="kvi-inc-field">
              <label for="incCreateRes">Resource Name</label>
              <input id="incCreateRes" name="resource_name" placeholder="api-pod-..." maxlength="253" />
            </div>
            <div class="kvi-inc-field">
              <label for="incCreateWorkload">Workload Name</label>
              <input id="incCreateWorkload" name="workload_name" placeholder="api-server" maxlength="253" />
            </div>
          </div>
          <div class="kvi-inc-field">
            <label for="incCreateTitle">Title</label>
            <input id="incCreateTitle" name="title" required maxlength="255" placeholder="CrashLoopBackOff in payments API" />
          </div>
          <div class="kvi-inc-field">
            <label for="incCreateSummary">Summary</label>
            <textarea id="incCreateSummary" name="summary" rows="3" maxlength="4000" placeholder="Observed symptoms and context"></textarea>
          </div>
          <div class="kvi-inc-field">
            <label for="incCreateSymptoms">Symptom Codes (comma-separated)</label>
            <input id="incCreateSymptoms" name="symptom_codes" placeholder="CrashLoopBackOff, OOMKilled" />
          </div>
          <div class="kvi-inc-modal-actions">
            <button type="button" class="kvi-inc-btn" data-inc-action="close-modal">Cancel</button>
            <button type="submit" class="kvi-inc-btn primary" ${state.submittingCreate ? "disabled" : ""}>
              ${state.submittingCreate ? "Creating..." : "Create Incident"}
            </button>
          </div>
        </form>
      </div>
    `;
  }

  function render() {
    if (!state.container) return;

    const clusterOptions = state.clusters.length
      ? state.clusters
          .map(
            (c) =>
              `<option value="${esc(c.id)}" ${c.id === state.clusterId ? "selected" : ""}>${esc(c.name)}</option>`
          )
          .join("")
      : state.clusterId
        ? `<option value="${esc(state.clusterId)}" selected>${esc(state.clusterId)}</option>`
        : `<option value="">No clusters available</option>`;

    state.container.innerHTML = `
      <div class="kvi-inc-shell">
        <div class="kvi-inc-toolbar">
          <div class="kvi-inc-field">
            <label for="kviIncCluster">Cluster</label>
            <select id="kviIncCluster">${clusterOptions}</select>
          </div>
          <div class="kvi-inc-field">
            <label for="kviIncNamespace">Namespace</label>
            <input id="kviIncNamespace" type="text" placeholder="All namespaces" value="${esc(state.namespaceFilter)}" />
          </div>
          <div class="kvi-inc-field">
            <label for="kviIncStatus">Lifecycle Status</label>
            <select id="kviIncStatus">
              <option value="">All 6 states</option>
              ${LIFECYCLE_STATES.map(
                (st) =>
                  `<option value="${esc(st)}" ${st === state.statusFilter ? "selected" : ""}>${esc(st)}</option>`
              ).join("")}
            </select>
          </div>
          <div class="kvi-inc-actions">
            <button type="button" class="kvi-inc-btn" data-inc-action="refresh" ${state.loadingList ? "disabled" : ""}>
              ${state.loadingList ? "Loading..." : "Refresh"}
            </button>
            <button type="button" class="kvi-inc-btn primary" data-inc-action="open-modal" ${!state.clusterId ? "disabled" : ""}>
              Create Incident
            </button>
          </div>
        </div>

        ${state.notice ? `<div class="kvi-inc-banner ${esc(state.notice.level)}">${esc(state.notice.text)}</div>` : ""}

        ${renderKpis()}

        <div class="kvi-inc-split">
          <div class="kvi-inc-list-card">
            <strong>Incidents (${state.incidents.length})</strong>
            <div class="kvi-inc-list">
              ${
                state.loadingList
                  ? `<p class="kvi-inc-muted">Loading incidents...</p>`
                  : state.incidents.length
                    ? state.incidents
                        .map((inc) => {
                          const provLabel = PROVENANCE_LABELS[inc.rca_provenance] || inc.rca_provenance || "";
                          return `
                          <button type="button" class="kvi-inc-row ${inc.id === state.selectedId ? "selected" : ""}" data-inc-id="${esc(inc.id)}">
                            <span class="kvi-inc-row-title">${esc(inc.title)}</span>
                            <span class="kvi-inc-badges">
                              <span class="kvi-inc-badge status-${esc(inc.lifecycle_status)}">${esc(inc.lifecycle_status)}</span>
                              <span class="kvi-inc-badge prov-${esc(inc.rca_provenance)}">${esc(provLabel)}</span>
                            </span>
                            <span class="kvi-inc-row-meta">
                              <span>ns: ${esc(inc.namespace || "—")}</span>
                              <span>verify: ${esc(inc.verification_status)} (${esc(inc.clean_run_streak)})</span>
                            </span>
                          </button>`;
                        })
                        .join("")
                    : `<p class="kvi-inc-muted">No incidents matched the current filters.</p>`
              }
            </div>
            <div class="kvi-inc-pagination">
              <button type="button" class="kvi-inc-btn" data-inc-action="prev" ${state.offset === 0 || state.loadingList ? "disabled" : ""}>Prev</button>
              <span>Offset ${state.offset}</span>
              <button type="button" class="kvi-inc-btn" data-inc-action="next" ${state.incidents.length < PAGE_LIMIT || state.loadingList ? "disabled" : ""}>Next</button>
            </div>
          </div>

          <div class="kvi-inc-detail-card">
            ${renderDetailBody()}
          </div>
        </div>
      </div>
      ${renderModal()}
    `;

    bindEvents();
  }

  function bindEvents() {
    if (!state.container) return;

    state.container.querySelector("#kviIncCluster")?.addEventListener("change", (e) => {
      state.clusterId = e.target.value;
      state.offset = 0;
      state.selectedId = null;
      state.detail = null;
      fetchIncidents();
    });

    state.container.querySelector("#kviIncStatus")?.addEventListener("change", (e) => {
      state.statusFilter = e.target.value;
      state.offset = 0;
      fetchIncidents();
    });

    const nsInput = state.container.querySelector("#kviIncNamespace");
    nsInput?.addEventListener("change", (e) => {
      state.namespaceFilter = e.target.value;
      state.offset = 0;
      fetchIncidents();
    });

    state.container.querySelectorAll("[data-inc-id]").forEach((btn) => {
      btn.addEventListener("click", () => fetchIncidentDetail(btn.dataset.incId));
    });

    state.container.querySelectorAll("[data-inc-subtab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeDetailTab = btn.dataset.incSubtab;
        render();
      });
    });

    state.container.querySelectorAll("[data-inc-action]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const action = btn.dataset.incAction;
        if (action === "refresh") fetchIncidents();
        else if (action === "prev" && state.offset >= PAGE_LIMIT) {
          state.offset -= PAGE_LIMIT;
          fetchIncidents();
        } else if (action === "next") {
          state.offset += PAGE_LIMIT;
          fetchIncidents();
        } else if (action === "verify") runVerify();
        else if (action === "open-modal") {
          state.modalOpen = true;
          state.modalError = "";
          render();
        } else if (action === "close-modal") {
          state.modalOpen = false;
          state.modalError = "";
          render();
        }
      });
    });

    state.container.querySelector("#kviIncCreateForm")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      submitCreateIncident(Object.fromEntries(fd.entries()));
    });
  }

  async function loadIncidentsPage(containerEl) {
    if (containerEl) state.container = containerEl;
    if (!state.container) return;
    render();
    await loadClustersIfNeeded();
    await fetchIncidents();
  }

  function clearState() {
    state.selectedId = null;
    state.detail = null;
    state.incidents = [];
    state.notice = null;
  }

  global.addEventListener("kube:cluster-changed", (event) => {
    const nextCluster = event?.detail?.clusterId || getActiveClusterFromHost();
    if (nextCluster && nextCluster !== state.clusterId) {
      state.clusterId = nextCluster;
      state.offset = 0;
      state.selectedId = null;
      state.detail = null;
      if (state.container) fetchIncidents();
    }
  });

  global.KubeIncidentsPanel = {
    LIFECYCLE_STATES,
    loadIncidentsPage,
    clearState,
  };
})(window);
