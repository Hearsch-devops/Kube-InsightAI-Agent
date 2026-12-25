/* Kube-InsightAI V2.0 — Phase B Incident Intelligence UI
 *
 * Phase A + Phase B endpoints:
 *   - GET  /api/incidents?cluster_id=...&namespace=...&lifecycle_status=...&limit=25&offset=0
 *   - POST /api/incidents
 *   - GET  /api/incidents/{incident_id}?cluster_id=...
 *   - POST /api/incidents/{incident_id}/verify
 *   - POST /api/incidents/{incident_id}/lifecycle
 *   - POST /api/incidents/{incident_id}/confirm
 *   - POST /api/incidents/{incident_id}/retract
 *   - GET  /api/incidents/{incident_id}/knowledge/eligibility?cluster_id=...
 *   - POST /api/incidents/{incident_id}/knowledge/promote
 *   - POST /api/incident-knowledge/{record_id}/stale
 *   - POST /api/incident-knowledge/{record_id}/supersede
 *   - POST /api/incident-knowledge/{record_id}/retract
 *
 * Lifecycle states: all six DB states (open, investigating, mitigating, resolved, closed, reopened).
 * Transition to 'resolved' is routed exclusively through /confirm (requires approver/admin + 2 clean runs).
 * Severity: intentionally deferred (no severity column, filter, or badge).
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

  // Mirrors app/services/incident_service.py ALLOWED_LIFECYCLE_TRANSITIONS.
  // Direct transition to 'resolved' is excluded and routed via Confirm Resolution.
  const ALLOWED_LIFECYCLE_TRANSITIONS = {
    open: ["investigating", "mitigating", "closed"],
    investigating: ["mitigating", "open", "closed"],
    mitigating: ["investigating", "open", "closed"],
    resolved: ["closed", "reopened"],
    closed: ["reopened"],
    reopened: ["investigating", "mitigating", "closed"],
  };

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
    notice: null,
    loadingList: false,
    loadingDetail: false,
    verifying: false,
    mutating: false,
    eligibility: null,
    summaryCounts: null,
    relatedItems: null,
    loadingRelated: false,
    specialistFlagChecked: false,
    multiAgentEnabled: false,
    runningSpecialists: false,
    specialistResult: null,
    specialistError: "",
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

  async function fetchSummary() {
    if (!state.clusterId) {
      state.summaryCounts = null;
      return;
    }
    try {
      const params = new URLSearchParams({ cluster_id: state.clusterId });
      const resp = await apiFetch(`/api/incidents/summary?${params.toString()}`);
      if (!resp.ok) {
        state.summaryCounts = null;
        return;
      }
      const data = await resp.json();
      state.summaryCounts = data && data.by_lifecycle_status ? data : null;
    } catch (_) {
      state.summaryCounts = null;
    }
    render();
  }

  async function fetchRelated(incidentId) {
    if (!incidentId || !state.clusterId) return;
    state.loadingRelated = true;
    state.relatedItems = null;
    render();
    try {
      const params = new URLSearchParams({ cluster_id: state.clusterId, limit: "5" });
      const resp = await apiFetch(
        `/api/incidents/${encodeURIComponent(incidentId)}/related?${params.toString()}`
      );
      if (!resp.ok) {
        state.relatedItems = [];
      } else {
        const data = await resp.json();
        state.relatedItems = Array.isArray(data?.related) ? data.related : [];
      }
    } catch (_) {
      state.relatedItems = [];
    } finally {
      state.loadingRelated = false;
      render();
    }
  }

  async function checkMultiAgentStatus() {
    if (state.specialistFlagChecked) return;
    state.specialistFlagChecked = true;
    try {
      const resp = await apiFetch("/api/v1/ai-evolution/status");
      if (!resp.ok) {
        state.multiAgentEnabled = false;
      } else {
        const data = await resp.json();
        state.multiAgentEnabled = Boolean(data?.feature_flags?.multi_agent_enabled);
      }
    } catch (_) {
      state.multiAgentEnabled = false;
    }
    render();
  }

  async function runSpecialistDiagnosis() {
    if (!state.multiAgentEnabled || !state.detail?.incident || state.runningSpecialists) return;
    const inc = state.detail.incident;
    state.runningSpecialists = true;
    state.specialistError = "";
    render();

    const payload = {
      cluster_id: state.clusterId,
      namespace: inc.namespace || "default",
      workload: inc.workload_name || inc.resource_name || inc.title || "unknown",
      incident_type: "general",
      symptom_codes: Array.isArray(inc.symptom_codes) ? inc.symptom_codes : [],
      incident_id: inc.id,
    };

    try {
      const resp = await apiFetch("/api/v1/ai-evolution/investigations/multi-agent", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!resp.ok) {
        const errBody = await resp.json().catch(() => ({}));
        state.specialistError = errBody?.detail || `Specialist run failed (HTTP ${resp.status}).`;
      } else {
        state.specialistResult = await resp.json();
        if (state.specialistResult?.persisted_investigation_id) {
          await fetchIncidentDetail(inc.id, true);
        }
      }
    } catch (err) {
      state.specialistError = `Network error: ${err?.message || err}`;
    } finally {
      state.runningSpecialists = false;
      render();
    }
  }

  function renderSpecialistPanel() {
    const flagBadge = state.multiAgentEnabled
      ? `<span class="kvi-inc-badge status-resolved">Enabled</span>`
      : `<span class="kvi-inc-badge">Disabled (AI_EVOLUTION_MULTI_AGENT_ENABLED=false)</span>`;

    const res = state.specialistResult;
    let bodyHtml = "";
    if (state.specialistError) {
      bodyHtml += `<div class="kvi-inc-banner error" style="margin-bottom:8px;">${esc(state.specialistError)}</div>`;
    }
    if (res) {
      const execs = Array.isArray(res.specialist_executions) ? res.specialist_executions : [];
      const conflicts = Array.isArray(res.conflicts) ? res.conflicts : [];
      const findings = Array.isArray(res.findings) ? res.findings : [];
      const confPct = Math.round(Number(res.confidence || 0) * 100);

      bodyHtml += `
        <div class="kvi-spec-strip" aria-label="Specialist execution statuses">
          ${execs
            .map(
              (e) =>
                `<span class="kvi-spec-pill st-${esc(e.status)}">${esc(e.specialist_id)}: ${esc(e.status)} (${esc(e.duration_ms)}ms, ${esc(e.evidence_items_collected)})</span>`
            )
            .join("")}
        </div>
        <div class="kvi-spec-diagnosis">
          <div class="kvi-inc-badges" style="margin-bottom:6px;">
            <span class="kvi-inc-badge">${esc(res.probable_root_cause_kind || "hypothesis")}</span>
            <span class="kvi-inc-badge">Confidence: ${confPct}%</span>
            <span class="kvi-inc-badge status-mitigating">Human verification required</span>
            ${res.incomplete_evidence ? `<span class="kvi-inc-badge status-reopened">Incomplete evidence</span>` : ""}
          </div>
          <p style="margin:4px 0;"><strong>Unified Diagnosis:</strong> ${esc(res.probable_root_cause || "Insufficient evidence.")}</p>
          <p class="kvi-inc-muted" style="margin:0;">${esc(res.confidence_justification || "")}</p>
        </div>
        ${conflicts.length
          ? `<div style="margin-bottom:8px;"><strong>Disagreements (${conflicts.length})</strong>
              ${conflicts
                .map(
                  (c) =>
                    `<div class="kvi-spec-conflict"><strong>${esc(c.claim_key)}</strong> on ${esc(c.resource_identity)} — ${esc((c.specialists || []).join(", "))} (penalty: -${esc(c.confidence_penalty)})</div>`
                )
                .join("")}
            </div>`
          : ""}
        ${findings.length
          ? `<div><strong>Evidence Findings (${findings.length})</strong>
              ${findings
                .map(
                  (f) => `
                  <details class="kvi-spec-finding">
                    <summary>${esc(f.specialist_id)} · ${esc(f.resource_kind || "Resource")} ${esc(f.resource_name || "")} · ${esc(f.severity || "info")} (${esc(f.evidence_freshness || "")})</summary>
                    <div class="kvi-inc-muted" style="margin-top:4px;">
                      UID: ${esc(f.resource_uid || "—")} · Op: ${esc(f.mcp_operation || "—")} · Observed: ${esc(formatDate(f.observation_timestamp))}
                    </div>
                    <p style="margin:4px 0;">${esc(f.description || "")}</p>
                    <div class="kvi-inc-muted">Refs: ${esc((f.supporting_evidence_refs || []).join(", ") || "none")}</div>
                  </details>`
                )
                .join("")}
            </div>`
          : ""}
      `;
    }

    return `
      <div class="kvi-spec-panel">
        <div class="kvi-spec-header">
          <div class="kvi-inc-badges">
            <strong>Specialist Intelligence</strong>
            ${flagBadge}
          </div>
          <button type="button" class="kvi-inc-btn primary" data-inc-action="run-specialists" ${!state.multiAgentEnabled || state.runningSpecialists ? "disabled" : ""}>
            ${state.runningSpecialists ? "Running..." : "Run Specialist Diagnosis"}
          </button>
        </div>
        ${bodyHtml || `<p class="kvi-inc-muted" style="margin:0;">Read-only five-specialist diagnosis (Workload, Logs/Events, Metrics, Network, Config). Runs only when enabled by feature flag.</p>`}
      </div>
    `;
  }

  async function fetchIncidents() {
    if (!state.clusterId) {
      state.incidents = [];
      setNotice("warn", "Select an authorized cluster to view incidents.");
      render();
      return;
    }

    state.loadingList = true;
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
          state.eligibility = null;
    state.relatedItems = null;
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

  async function fetchIncidentDetail(incidentId, preserveTab) {
    if (!incidentId || !state.clusterId) return;
    state.selectedId = incidentId;
    state.loadingDetail = true;
    state.eligibility = null;
    if (!preserveTab) {
      state.specialistResult = null;
      state.specialistError = "";
      state.detail = null;
      state.activeDetailTab = "overview";
    }
    render();

    const params = new URLSearchParams({ cluster_id: state.clusterId });
    try {
      const resp = await apiFetch(
        `/api/incidents/${encodeURIComponent(incidentId)}?${params.toString()}`
      );
      if (resp.status === 503) {
        setNotice("warn", "Incident memory schema is not migrated yet (HTTP 503).");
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

  async function postIncidentAction(url, body, successMsg, preserveTab) {
    if (state.mutating) return;
    state.mutating = true;
    render();

    try {
      const resp = await apiFetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!resp.ok) {
        const errBody = await resp.json().catch(() => ({}));
        setNotice("error", errBody?.detail || `Action failed (HTTP ${resp.status}).`);
      } else {
        setNotice("info", successMsg);
        if (state.selectedId) {
          await fetchIncidentDetail(state.selectedId, preserveTab);
        }
        await Promise.all([fetchSummary(), fetchIncidents()]);
      }
    } catch (err) {
      setNotice("error", `Network error: ${err?.message || err}`);
    } finally {
      state.mutating = false;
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
        setNotice("error", errBody?.detail || `Verification failed (HTTP ${resp.status}).`);
      } else {
        setNotice("info", "Read-only resolution verification completed.");
        await fetchIncidentDetail(state.selectedId, true);
        await fetchIncidents();
      }
    } catch (err) {
      setNotice("error", `Verification network error: ${err?.message || err}`);
    } finally {
      state.verifying = false;
      render();
    }
  }

  async function checkKnowledgeEligibility() {
    if (!state.selectedId || !state.clusterId) return;
    try {
      const params = new URLSearchParams({ cluster_id: state.clusterId });
      const resp = await apiFetch(
        `/api/incidents/${encodeURIComponent(state.selectedId)}/knowledge/eligibility?${params.toString()}`
      );
      if (!resp.ok) {
        const errBody = await resp.json().catch(() => ({}));
        setNotice("error", errBody?.detail || `Eligibility check failed (HTTP ${resp.status}).`);
      } else {
        state.eligibility = await resp.json();
        state.activeDetailTab = "knowledge";
      }
    } catch (err) {
      setNotice("error", `Network error: ${err?.message || err}`);
    }
    render();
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
    const usingSummary = Boolean(state.summaryCounts && state.summaryCounts.by_lifecycle_status);
    if (usingSummary) {
      for (const s of LIFECYCLE_STATES) {
        counts[s] = Number(state.summaryCounts.by_lifecycle_status[s] || 0);
      }
    } else {
      for (const inc of state.incidents) {
        const st = inc.lifecycle_status;
        if (st in counts) counts[st] += 1;
      }
    }
    const labelNote = usingSummary
      ? `Cluster-wide active totals (${Number(state.summaryCounts.total || 0)} total).`
      : `Counts reflect the currently loaded page (${state.incidents.length} items).`;
    return `
      <div class="kvi-inc-kpis" aria-label="Lifecycle status counts">
        ${LIFECYCLE_STATES.map(
          (st) => `
          <div class="kvi-inc-kpi">
            <span class="kvi-inc-kpi-label">${esc(st)}</span>
            <span class="kvi-inc-kpi-value">${counts[st]}</span>
          </div>`
        ).join("")}
      </div>
      <div class="kvi-inc-muted">${esc(labelNote)}</div>
    `;
  }

  function renderLifecycleControls(inc) {
    const nextStates = ALLOWED_LIFECYCLE_TRANSITIONS[inc.lifecycle_status] || [];
    const canConfirm =
      inc.verification_status === "recovered" && Number(inc.clean_run_streak || 0) >= 2;
    return `
      <div class="kvi-inc-section-item">
        <strong>Lifecycle &amp; Governance</strong>
        <div class="kvi-inc-badges" style="margin-top:8px; align-items:center;">
          ${nextStates.length
            ? `
            <select id="kviIncNextStatus" style="padding:6px 10px;border-radius:8px;border:1px solid rgba(15,23,42,0.14);">
              ${nextStates.map((st) => `<option value="${esc(st)}">${esc(st)}</option>`).join("")}
            </select>
            <input id="kviIncLifecycleReason" type="text" placeholder="Optional reason" maxlength="300" style="padding:6px 10px;border-radius:8px;border:1px solid rgba(15,23,42,0.14);min-width:160px;" />
            <button type="button" class="kvi-inc-btn" data-inc-action="lifecycle" ${state.mutating ? "disabled" : ""}>Transition</button>
          `
            : `<span class="kvi-inc-muted">No direct transitions available.</span>`}
        </div>
        <div class="kvi-inc-badges" style="margin-top:8px;">
          <button type="button" class="kvi-inc-btn primary" data-inc-action="confirm" ${state.mutating || !canConfirm ? "disabled" : ""}>
            Confirm Resolution
          </button>
          <button type="button" class="kvi-inc-btn" data-inc-action="retract" ${state.mutating ? "disabled" : ""}>
            Retract Incident
          </button>
        </div>
        <p class="kvi-inc-muted" style="margin:6px 0 0 0;">
          Confirm Resolution requires role <strong>approver</strong> or <strong>admin</strong>, <code>verification_status=recovered</code>, and <code>clean_run_streak &gt;= 2</code>.
        </p>
      </div>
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
        ${renderLifecycleControls(inc)}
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
              : " Confirmed recovery requires governance approval."}
          </p>
        </div>
      `;
    } else if (state.activeDetailTab === "investigations") {
      tabHtml = renderSpecialistPanel() + (investigations.length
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
        : `<p class="kvi-inc-muted">No investigations recorded for this incident.</p>`);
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
      const eligHtml = state.eligibility
        ? `<div class="kvi-inc-section-item">
            <strong>Eligibility Check</strong>
            <div class="kvi-inc-badges" style="margin-top:4px;">
              <span class="kvi-inc-badge">${state.eligibility.eligible ? "Eligible" : "Not Eligible"}</span>
            </div>
            <p class="kvi-inc-muted">${esc((state.eligibility.reasons || []).join("; ") || state.eligibility.reason || "Evaluated against active policy.")}</p>
          </div>`
        : "";

      tabHtml = `
        <div class="kvi-inc-badges" style="margin-bottom:10px;">
          <button type="button" class="kvi-inc-btn" data-inc-action="check-eligibility" ${state.mutating ? "disabled" : ""}>Check Eligibility</button>
          <button type="button" class="kvi-inc-btn primary" data-inc-action="promote-knowledge" ${state.mutating ? "disabled" : ""}>Promote to Knowledge</button>
        </div>
        ${eligHtml}
        ${knowledgeHistory.length
          ? knowledgeHistory
              .map(
                (k) => `
                <div class="kvi-inc-section-item">
                  <div class="kvi-inc-badges">
                    <span class="kvi-inc-badge">${esc(k.status || "record")}</span>
                    <span class="kvi-inc-muted">${esc(formatDate(k.created_at))}</span>
                  </div>
                  <p>${esc(k.summary_redacted || k.reason || JSON.stringify(k))}</p>
                  ${k.id
                    ? `<div class="kvi-inc-badges" style="margin-top:6px;">
                        <button type="button" class="kvi-inc-btn" data-inc-knowledge="stale" data-record-id="${esc(k.id)}" ${state.mutating ? "disabled" : ""}>Mark Stale</button>
                        <button type="button" class="kvi-inc-btn" data-inc-knowledge="supersede" data-record-id="${esc(k.id)}" ${state.mutating ? "disabled" : ""}>Supersede</button>
                        <button type="button" class="kvi-inc-btn" data-inc-knowledge="retract" data-record-id="${esc(k.id)}" ${state.mutating ? "disabled" : ""}>Retract</button>
                      </div>`
                    : ""}
                </div>`
              )
              .join("")
          : `<p class="kvi-inc-muted">No incident knowledge promotions recorded.</p>`}
      `;
    } else if (state.activeDetailTab === "related") {
      if (state.loadingRelated) {
        tabHtml = `<p class="kvi-inc-muted">Loading related incidents...</p>`;
      } else {
        const items = Array.isArray(state.relatedItems) ? state.relatedItems : [];
        tabHtml = items.length
          ? items
              .map((r) => {
                const rid = r.incident_id || r.id || "";
                return `
                <div class="kvi-inc-section-item">
                  <div class="kvi-inc-badges">
                    <strong>${esc(r.title || rid)}</strong>
                    ${r.match_classification ? `<span class="kvi-inc-badge">${esc(r.match_classification)}</span>` : ""}
                  </div>
                  <p class="kvi-inc-muted">${esc(r.summary_redacted || r.namespace || "")}</p>
                  ${rid ? `<button type="button" class="kvi-inc-btn" data-inc-id="${esc(rid)}">Open Incident</button>` : ""}
                </div>`;
              })
              .join("")
          : `<p class="kvi-inc-muted">No related same-cluster incidents found.</p>`;
      }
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
          ["related", `Related${Array.isArray(state.relatedItems) ? ` (${state.relatedItems.length})` : ""}`],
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
      state.eligibility = null;
      fetchIncidents();
    });

    state.container.querySelector("#kviIncStatus")?.addEventListener("change", (e) => {
      state.statusFilter = e.target.value;
      state.offset = 0;
      fetchIncidents();
    });

    state.container.querySelector("#kviIncNamespace")?.addEventListener("change", (e) => {
      state.namespaceFilter = e.target.value;
      state.offset = 0;
      fetchIncidents();
    });

    state.container.querySelectorAll("[data-inc-id]").forEach((btn) => {
      btn.addEventListener("click", () => fetchIncidentDetail(btn.dataset.incId, false));
    });

    state.container.querySelectorAll("[data-inc-subtab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeDetailTab = btn.dataset.incSubtab;
        if (state.activeDetailTab === "investigations") {
          checkMultiAgentStatus();
        }
        if (state.activeDetailTab === "related" && state.selectedId && state.relatedItems === null && !state.loadingRelated) {
          fetchRelated(state.selectedId);
          return;
        }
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
        } else if (action === "verify") {
          runVerify();
        } else if (action === "lifecycle" && state.selectedId) {
          const nextStatus = state.container.querySelector("#kviIncNextStatus")?.value;
          const reason = state.container.querySelector("#kviIncLifecycleReason")?.value || null;
          if (!nextStatus) return;
          postIncidentAction(
            `/api/incidents/${encodeURIComponent(state.selectedId)}/lifecycle`,
            { cluster_id: state.clusterId, lifecycle_status: nextStatus, reason },
            `Transitioned incident to '${nextStatus}'.`,
            true
          );
        } else if (action === "confirm" && state.selectedId) {
          const note = global.prompt("Optional confirmation note:") ?? "";
          postIncidentAction(
            `/api/incidents/${encodeURIComponent(state.selectedId)}/confirm`,
            { cluster_id: state.clusterId, note },
            "Resolution confirmed.",
            true
          );
        } else if (action === "retract" && state.selectedId) {
          const reason = global.prompt("Required retraction reason:");
          if (!reason || !reason.trim()) return;
          postIncidentAction(
            `/api/incidents/${encodeURIComponent(state.selectedId)}/retract`,
            { cluster_id: state.clusterId, reason: reason.trim() },
            "Incident retracted.",
            true
          );
        } else if (action === "run-specialists") {
          runSpecialistDiagnosis();
        } else if (action === "check-eligibility") {
          checkKnowledgeEligibility();
        } else if (action === "promote-knowledge" && state.selectedId) {
          const override = global.prompt("Optional summary override (leave blank for default):");
          postIncidentAction(
            `/api/incidents/${encodeURIComponent(state.selectedId)}/knowledge/promote`,
            {
              cluster_id: state.clusterId,
              summary_override: override && override.trim() ? override.trim() : null,
            },
            "Incident promoted to knowledge memory.",
            true
          );
        } else if (action === "open-modal") {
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

    state.container.querySelectorAll("[data-inc-knowledge]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const op = btn.dataset.incKnowledge;
        const recordId = btn.dataset.recordId;
        if (!recordId) return;
        if (op === "stale") {
          const reason = global.prompt("Reason for marking stale:", "Marked stale due to cluster drift.");
          if (reason === null) return;
          postIncidentAction(
            `/api/incident-knowledge/${encodeURIComponent(recordId)}/stale`,
            { cluster_id: state.clusterId, reason: reason.trim() || "Marked stale due to cluster drift." },
            "Knowledge record marked stale.",
            true
          );
        } else if (op === "supersede") {
          const override = global.prompt("Optional replacement summary override:");
          if (override === null) return;
          postIncidentAction(
            `/api/incident-knowledge/${encodeURIComponent(recordId)}/supersede`,
            { cluster_id: state.clusterId, summary_override: override.trim() || null },
            "Knowledge record superseded.",
            true
          );
        } else if (op === "retract") {
          const reason = global.prompt("Required retraction reason:");
          if (!reason || !reason.trim()) return;
          postIncidentAction(
            `/api/incident-knowledge/${encodeURIComponent(recordId)}/retract`,
            { cluster_id: state.clusterId, reason: reason.trim() },
            "Knowledge record retracted.",
            true
          );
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
    state.eligibility = null;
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
      state.eligibility = null;
      if (state.container) fetchIncidents();
    }
  });

  global.KubeIncidentsPanel = {
    LIFECYCLE_STATES,
    ALLOWED_LIFECYCLE_TRANSITIONS,
    loadIncidentsPage,
    clearState,
  };
})(window);
