/* ==========================================================================
   KUBE-INSIGHTAI V2.0 — MULTI-CLUSTER MANAGEMENT (BATCH 5)
   Integrates with existing window.KubeAuth.apiFetch, #clusterSelector,
   #namespaceSelector, #clustersPage, and the AI Assistant drawer.

   Security rules enforced:
   - Never persist one-time enrollment tokens in localStorage, sessionStorage,
     cookies, URLs, or console logs.
   - Clear transient token state immediately when the enrollment modal closes.
   - Escape all cluster metadata before rendering into the DOM.
   - Remote cluster remediation remains strictly disabled.
   ========================================================================== */

(() => {
    "use strict";

    const ACTIVE_CLUSTER_STORAGE_KEY = "kubeInsightActiveClusterId";
    const POLL_INTERVAL_MS = 15000;

    const STATUS_META = {
        connected: { label: "Connected", cls: "mc-status-connected" },
        connecting: { label: "Connecting", cls: "mc-status-connecting" },
        enrolling: { label: "Enrolling", cls: "mc-status-enrolling" },
        pending: { label: "Pending enrollment", cls: "mc-status-pending" },
        disconnected: { label: "Disconnected", cls: "mc-status-disconnected" },
        degraded: { label: "Degraded", cls: "mc-status-degraded" },
        revoked: { label: "Revoked", cls: "mc-status-revoked" },
        error: { label: "Error", cls: "mc-status-error" },
    };

    const state = {
        clusters: [],
        activeClusterId: sessionStorage.getItem(ACTIVE_CLUSTER_STORAGE_KEY) || "local",
        activeClusterRequestSeq: 0,
        pollTimer: null,
        pollInFlight: false,
        // Transient one-time enrollment token kept strictly in memory only.
        transientEnrollment: null,
        pendingRevokeClusterId: null,
        submitting: false,
    };

    function escapeHtml(raw) {
        const div = document.createElement("div");
        div.textContent = raw == null ? "" : String(raw);
        return div.innerHTML;
    }

    function formatDate(iso) {
        if (!iso) return "—";
        const dt = new Date(iso);
        if (Number.isNaN(dt.getTime())) return "—";
        return dt.toLocaleString();
    }

    function isAdmin() {
        const user = window.KubeAuth && typeof window.KubeAuth.getUser === "function"
            ? window.KubeAuth.getUser()
            : null;
        return Boolean(user && user.role === "admin");
    }

    function getStatusInfo(status) {
        const key = String(status || "error").toLowerCase();
        return STATUS_META[key] || STATUS_META.error;
    }

    function showToast(message) {
        const toast = document.getElementById("mcToast");
        if (!toast) return;
        toast.textContent = message;
        toast.classList.remove("hidden");
        window.clearTimeout(toast._mcHideTimer);
        toast._mcHideTimer = window.setTimeout(() => {
            toast.classList.add("hidden");
        }, 3200);
    }

    function setBanner(message, kind = "info") {
        const banner = document.getElementById("mcBanner");
        if (!banner) return;
        if (!message) {
            banner.classList.add("hidden");
            banner.textContent = "";
            banner.classList.remove("is-error", "is-warning");
            return;
        }
        banner.textContent = message;
        banner.classList.remove("hidden", "is-error", "is-warning");
        if (kind === "error") banner.classList.add("is-error");
        if (kind === "warning") banner.classList.add("is-warning");
    }

    async function copyToClipboard(text, buttonEl, label) {
        if (!text) {
            showToast(`Nothing to copy for ${label.toLowerCase()}.`);
            return;
        }

        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(text);
            } else {
                const textarea = document.createElement("textarea");
                textarea.value = text;
                textarea.style.position = "fixed";
                textarea.style.opacity = "0";
                textarea.style.pointerEvents = "none";

                document.body.appendChild(textarea);
                textarea.focus();
                textarea.select();

                const copied = document.execCommand("copy");
                textarea.remove();

                if (!copied) {
                    throw new Error("Clipboard fallback failed");
                }
            }

            showToast(`${label} copied.`);

            if (buttonEl) {
                const orig = buttonEl.textContent;
                buttonEl.textContent = "Copied";

                window.setTimeout(() => {
                    buttonEl.textContent = orig;
                }, 1500);
            }
        } catch (error) {
            console.error("Clipboard copy failed:", error);
            showToast(`Could not copy ${label.toLowerCase()}.`);
        }
    }

    function getActiveClusterObject() {
        if (state.activeClusterId === "local") {
            return (
                state.clusters.find((c) => c.connection_method === "local") || {
                    id: "local",
                    name: "Local Cluster",
                    connection_method: "local",
                    status: "connected",
                }
            );
        }
        return state.clusters.find((c) => c.id === state.activeClusterId) || null;
    }

    function updateAssistantClusterIndicator() {
        const indicator = document.getElementById("mcAssistantActiveCluster");
        if (!indicator) return;
        const active = getActiveClusterObject();
        const name = active ? active.name : "Local Cluster";
        indicator.textContent = `Investigating: ${name}`;
    }

    function setActiveClusterId(clusterId, { announce = false, reason = "" } = {}) {
        state.activeClusterId = clusterId || "local";
        state.activeClusterRequestSeq += 1;
        sessionStorage.setItem(ACTIVE_CLUSTER_STORAGE_KEY, state.activeClusterId);

        const selector = document.getElementById("clusterSelector");
        if (selector && selector.value !== state.activeClusterId) {
            selector.value = state.activeClusterId;
        }

        updateAssistantClusterIndicator();
        renderClusterCards();

        const active = getActiveClusterObject();
        window.dispatchEvent(
            new CustomEvent("kube:cluster-changed", {
                detail: {
                    clusterId: state.activeClusterId,
                    cluster: active,
                    requestSeq: state.activeClusterRequestSeq,
                },
            })
        );

        if (announce && reason) {
            setBanner(reason, "warning");
        }
        refreshActiveClusterNamespaces(state.activeClusterRequestSeq);
    }

    function populateClusterSelector() {
        const selector = document.getElementById("clusterSelector");
        if (!selector) return;

        selector.innerHTML = "";
        const selectable = state.clusters.filter(
            (c) => String(c.status).toLowerCase() !== "revoked"
        );

        if (selectable.length === 0) {
            const opt = document.createElement("option");
            opt.value = "local";
            opt.textContent = "Local Cluster";
            selector.appendChild(opt);
            state.activeClusterId = "local";
            return;
        }

        selectable.forEach((cluster) => {
            const opt = document.createElement("option");
            opt.value = cluster.connection_method === "local" ? "local" : cluster.id;
            const statusInfo = getStatusInfo(cluster.status);
            opt.textContent =
                cluster.connection_method === "local"
                    ? `${cluster.name} (Local)`
                    : `${cluster.name} (${statusInfo.label})`;
            selector.appendChild(opt);
        });

        const currentValid = Array.from(selector.options).some(
            (o) => o.value === state.activeClusterId
        );
        if (!currentValid) {
            const wasRemote = state.activeClusterId !== "local";
            state.activeClusterId = "local";
            sessionStorage.setItem(ACTIVE_CLUSTER_STORAGE_KEY, "local");
            if (wasRemote) {
                setBanner(
                    "Previously selected cluster is no longer available or was revoked. Switched to Local Cluster.",
                    "warning"
                );
            }
        }
        selector.value = state.activeClusterId;
        updateAssistantClusterIndicator();
    }

    async function refreshActiveClusterNamespaces(requestSeq) {
        const nsSelector = document.getElementById("namespaceSelector");
        if (!nsSelector) return;

        const active = getActiveClusterObject();
        const isRemote = active && active.connection_method === "agent";

        // Clear previous cluster's namespaces immediately to prevent cross-cluster leakage.
        nsSelector.innerHTML = `<option value="">Loading...</option>`;

        if (isRemote && active.status !== "connected") {
            nsSelector.innerHTML = `<option value="">Cluster ${escapeHtml(
                getStatusInfo(active.status).label
            )}</option>`;
            setBanner(
                `Remote cluster '${active.name}' is currently ${getStatusInfo(
                    active.status
                ).label.toLowerCase()}. No fallback to Local Cluster is performed.`,
                "error"
            );
            return;
        }

        try {
            const query =
                state.activeClusterId && state.activeClusterId !== "local"
                    ? `?cluster_id=${encodeURIComponent(state.activeClusterId)}`
                    : "";
            const res = await window.KubeAuth.apiFetch(`/api/cluster/namespaces${query}`);
            if (requestSeq !== state.activeClusterRequestSeq) return; // Discard stale response.

            if (!res.ok) {
                nsSelector.innerHTML = `<option value="">Unavailable</option>`;
                return;
            }
            const data = await res.json();
            if (requestSeq !== state.activeClusterRequestSeq) return;

            const namespaces = Array.isArray(data) ? data : data.namespaces || [];
            nsSelector.innerHTML = "";
            if (namespaces.length === 0) {
                nsSelector.innerHTML = `<option value="">No namespaces</option>`;
                return;
            }
            namespaces.forEach((ns) => {
                const name = typeof ns === "string" ? ns : ns.name;
                if (!name) return;
                const opt = document.createElement("option");
                opt.value = name;
                opt.textContent = name;
                nsSelector.appendChild(opt);
            });
            setBanner("");
        } catch {
            if (requestSeq !== state.activeClusterRequestSeq) return;
            nsSelector.innerHTML = `<option value="">Unavailable</option>`;
        }
    }

    function renderClusterCards() {
        const grid = document.getElementById("mcClusterGrid");
        if (!grid) return;

        const addBtn = document.getElementById("mcAddClusterBtn");
        if (addBtn) {
            addBtn.classList.toggle("hidden", !isAdmin());
        }

        if (state.clusters.length === 0) {
            grid.innerHTML = `<p class="mc-cluster-desc">No registered clusters found.</p>`;
            return;
        }

        grid.innerHTML = "";
        state.clusters.forEach((cluster) => {
            const isLocal = cluster.connection_method === "local";
            const isRevoked = String(cluster.status).toLowerCase() === "revoked";
            const statusInfo = getStatusInfo(cluster.status);
            const activeKey = isLocal ? "local" : cluster.id;
            const isActive = state.activeClusterId === activeKey;

            const card = document.createElement("article");
            card.className = `mc-cluster-card${isActive ? " is-active" : ""}`;
            card.dataset.clusterId = cluster.id;

            card.innerHTML = `
                <div class="mc-cluster-card-top">
                    <div>
                        <h3 class="mc-cluster-name">${escapeHtml(cluster.name)}</h3>
                        <p class="mc-cluster-desc">${escapeHtml(
                            cluster.description || "No description provided."
                        )}</p>
                    </div>
                </div>
                <div class="mc-badge-row">
                    <span class="mc-status-badge ${statusInfo.cls}" role="status">
                        <span class="mc-status-dot" aria-hidden="true"></span>
                        ${escapeHtml(statusInfo.label)}
                    </span>
                    ${
                        isLocal
                            ? `<span class="mc-local-badge">Default Local</span>`
                            : `<span class="mc-local-badge">Remote Agent</span>`
                    }
                    ${
                        !isLocal
                            ? `<span class="mc-status-badge mc-status-disconnected" title="Remote remediation is disabled in this release">Read-only</span>`
                            : ""
                    }
                </div>
                <div class="mc-cluster-meta">
                    <div><strong>Cluster ID</strong><span>${escapeHtml(cluster.id)}</span></div>
                    <div><strong>Kubernetes</strong><span>${escapeHtml(
                        cluster.kubernetes_version || "—"
                    )}</span></div>
                    <div><strong>Last Heartbeat</strong><span>${escapeHtml(
                        formatDate(cluster.last_seen_at)
                    )}</span></div>
                    <div><strong>Created</strong><span>${escapeHtml(
                        formatDate(cluster.created_at)
                    )}</span></div>
                </div>
                <div class="mc-card-actions">
                    <button type="button" class="mc-btn" data-mc-action="details" aria-label="View details for ${escapeHtml(
                        cluster.name
                    )}">Details</button>
                    <button type="button" class="mc-btn" data-mc-action="copy-id" aria-label="Copy ID for ${escapeHtml(
                        cluster.name
                    )}">Copy ID</button>
                    ${
                        !isLocal && !isRevoked && isAdmin()
                            ? `<button type="button" class="mc-btn" data-mc-action="regen-token">Regenerate Enrollment Token</button>
                               <button type="button" class="mc-btn mc-btn-danger" data-mc-action="revoke">Revoke</button>`
                            : ""
                    }
                </div>
            `;

            card.querySelectorAll("[data-mc-action]").forEach((btn) => {
                btn.addEventListener("click", () => handleCardAction(btn.dataset.mcAction, cluster, btn));
            });
            grid.appendChild(card);
        });
    }

    async function handleCardAction(action, cluster, btn) {
        if (action === "copy-id") {
            await copyToClipboard(cluster.id, btn, "Cluster ID");
            return;
        }
        if (action === "details") {
            await openClusterDetailsModal(cluster);
            return;
        }
        if (action === "regen-token") {
            const ok = window.confirm(
                `Generate a new one-time enrollment token for "${cluster.name}"?\n\nAny previous unused token will be immediately invalidated.`
            );
            if (!ok) return;
            await regenerateEnrollmentToken(cluster);
            return;
        }
        if (action === "revoke") {
            openRevokeModal(cluster);
        }
    }

    async function loadClusters({ silent = false } = {}) {
        if (!window.KubeAuth || !window.KubeAuth.getToken()) return;
        if (state.pollInFlight) return;
        state.pollInFlight = true;
        try {
            const res = await window.KubeAuth.apiFetch("/api/clusters");
            if (!res.ok) {
                if (!silent) setBanner("Unable to load registered clusters.", "error");
                return;
            }
            const data = await res.json();
            state.clusters = Array.isArray(data.clusters) ? data.clusters : [];
            populateClusterSelector();
            renderClusterCards();
        } catch {
            if (!silent) setBanner("Network error loading clusters.", "error");
        } finally {
            state.pollInFlight = false;
        }
    }

    // ---- Add Cluster Modal ----
    function openAddClusterModal() {
        const modal = document.getElementById("mcAddClusterModal");
        const err = document.getElementById("mcAddClusterError");
        if (err) {
            err.textContent = "";
            err.classList.add("hidden");
        }
        document.getElementById("mcClusterNameInput").value = "";
        document.getElementById("mcClusterDescInput").value = "";
        modal.classList.remove("hidden");
        document.getElementById("mcClusterNameInput").focus();
    }

    function closeAddClusterModal() {
        const modal = document.getElementById("mcAddClusterModal");
        if (modal) modal.classList.add("hidden");
    }

    async function submitAddCluster(event) {
        event.preventDefault();
        if (state.submitting) return;

        const nameInput = document.getElementById("mcClusterNameInput");
        const descInput = document.getElementById("mcClusterDescInput");
        const err = document.getElementById("mcAddClusterError");
        const submitBtn = document.getElementById("mcAddClusterSubmit");

        const name = nameInput.value.trim();
        const description = descInput.value.trim();

        if (!name || name.length > 100) {
            err.textContent = "Cluster name is required (max 100 characters).";
            err.classList.remove("hidden");
            return;
        }
        if (description.length > 500) {
            err.textContent = "Description must be 500 characters or fewer.";
            err.classList.remove("hidden");
            return;
        }

        state.submitting = true;
        submitBtn.disabled = true;
        err.classList.add("hidden");

        try {
            const res = await window.KubeAuth.apiFetch("/api/clusters/register", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    name,
                    description: description || null,
                    connection_method: "agent",
                }),
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok || !data.success) {
                err.textContent = data.detail || "Unable to register cluster.";
                err.classList.remove("hidden");
                return;
            }
            closeAddClusterModal();
            openEnrollmentModal(
                data.cluster.name,
                data.cluster.id,
                data.cluster.status,
                data.enrollment,
                data.installation
            );
            await loadClusters({ silent: true });
        } catch {
            err.textContent = "Network error while registering cluster.";
            err.classList.remove("hidden");
        } finally {
            state.submitting = false;
            submitBtn.disabled = false;
        }
    }

    async function regenerateEnrollmentToken(cluster) {
        try {
            const res = await window.KubeAuth.apiFetch(
                `/api/clusters/${encodeURIComponent(cluster.id)}/enrollment-token`,
                { method: "POST" }
            );
            const data = await res.json().catch(() => ({}));
            if (!res.ok || !data.success) {
                showToast(data.detail || "Unable to regenerate enrollment token.");
                return;
            }
            openEnrollmentModal(
                cluster.name,
                cluster.id,
                cluster.status,
                data.enrollment,
                data.installation
            );
            await loadClusters({ silent: true });
        } catch {
            showToast("Network error regenerating enrollment token.");
        }
    }

    // ---- One-Time Enrollment Modal (zero persistence) ----
    function openEnrollmentModal(name, clusterId, status, enrollment, installation) {
        state.transientEnrollment = {
            token: enrollment && enrollment.token ? enrollment.token : "",
            command: installation && installation.command ? installation.command : "",
        };
        document.getElementById("mcEnrollClusterName").textContent = name || "";
        document.getElementById("mcEnrollClusterId").textContent = clusterId || "";
        document.getElementById("mcEnrollStatus").textContent = getStatusInfo(status).label;
        document.getElementById("mcEnrollToken").textContent = state.transientEnrollment.token;
        document.getElementById("mcEnrollExpiry").textContent = formatDate(
            enrollment && enrollment.expires_at
        );
        document.getElementById("mcEnrollCommand").textContent = state.transientEnrollment.command;
        document.getElementById("mcEnrollInstructions").textContent =
            (installation && installation.instructions) ||
            "Run this command on the target Kubernetes administration server and paste the token when prompted.";
        document.getElementById("mcEnrollmentModal").classList.remove("hidden");
    }

    function closeEnrollmentModal() {
        // Strictly clear plaintext enrollment token from DOM and memory on close.
        state.transientEnrollment = null;
        const tokenEl = document.getElementById("mcEnrollToken");
        const cmdEl = document.getElementById("mcEnrollCommand");
        if (tokenEl) tokenEl.textContent = "";
        if (cmdEl) cmdEl.textContent = "";
        const modal = document.getElementById("mcEnrollmentModal");
        if (modal) modal.classList.add("hidden");
    }

    // ---- Cluster Details Modal ----
    async function openClusterDetailsModal(cluster) {
        const body = document.getElementById("mcDetailsBody");
        body.innerHTML = `<p class="mc-cluster-desc">Loading details...</p>`;
        document.getElementById("mcDetailsModal").classList.remove("hidden");

        let enrollmentInfo = null;
        try {
            const res = await window.KubeAuth.apiFetch(
                `/api/clusters/${encodeURIComponent(cluster.id)}/enrollment-status`
            );
            if (res.ok) {
                const payload = await res.json();
                enrollmentInfo = payload.enrollment_status || null;
            }
        } catch {
            enrollmentInfo = null;
        }

        const statusInfo = getStatusInfo(cluster.status);
        body.innerHTML = `
            <div class="mc-cluster-meta">
                <div><strong>Name</strong><span>${escapeHtml(cluster.name)}</span></div>
                <div><strong>Status</strong><span>${escapeHtml(statusInfo.label)}</span></div>
                <div><strong>Cluster ID</strong><span>${escapeHtml(cluster.id)}</span></div>
                <div><strong>Method</strong><span>${escapeHtml(cluster.connection_method)}</span></div>
                <div><strong>Kubernetes</strong><span>${escapeHtml(cluster.kubernetes_version || "—")}</span></div>
                <div><strong>Last Heartbeat</strong><span>${escapeHtml(formatDate(cluster.last_seen_at))}</span></div>
                <div><strong>Created</strong><span>${escapeHtml(formatDate(cluster.created_at))}</span></div>
                <div><strong>Revoked</strong><span>${escapeHtml(formatDate(cluster.revoked_at))}</span></div>
                <div><strong>Active Token Exists</strong><span>${
                    enrollmentInfo ? (enrollmentInfo.has_active_enrollment_token ? "Yes" : "No") : "—"
                }</span></div>
                <div><strong>Agent Credential Issued</strong><span>${
                    enrollmentInfo ? (enrollmentInfo.agent_credential_issued ? "Yes" : "No") : "—"
                }</span></div>
            </div>
        `;
    }

    function closeDetailsModal() {
        const modal = document.getElementById("mcDetailsModal");
        if (modal) modal.classList.add("hidden");
    }

    // ---- Revoke Cluster Modal ----
    function openRevokeModal(cluster) {
        if (cluster.connection_method === "local") return;
        state.pendingRevokeClusterId = cluster.id;
        document.getElementById("mcRevokeClusterName").textContent = cluster.name;
        document.getElementById("mcRevokeModal").classList.remove("hidden");
    }

    function closeRevokeModal() {
        state.pendingRevokeClusterId = null;
        const modal = document.getElementById("mcRevokeModal");
        if (modal) modal.classList.add("hidden");
    }

    async function confirmRevokeCluster() {
        const clusterId = state.pendingRevokeClusterId;
        if (!clusterId || state.submitting) return;
        const btn = document.getElementById("mcRevokeConfirmBtn");
        state.submitting = true;
        btn.disabled = true;

        try {
            const res = await window.KubeAuth.apiFetch(
                `/api/clusters/${encodeURIComponent(clusterId)}/revoke`,
                { method: "POST" }
            );
            const data = await res.json().catch(() => ({}));
            if (!res.ok || !data.success) {
                showToast(data.detail || "Unable to revoke cluster.");
                return;
            }
            closeRevokeModal();
            showToast("Cluster revoked successfully.");
            await loadClusters({ silent: true });
            if (state.activeClusterId === clusterId) {
                setActiveClusterId("local", {
                    announce: true,
                    reason: "The active cluster was revoked. Switched back to Local Cluster.",
                });
            }
        } catch {
            showToast("Network error while revoking cluster.");
        } finally {
            state.submitting = false;
            btn.disabled = false;
        }
    }

    function startPolling() {
        if (state.pollTimer) return;
        state.pollTimer = window.setInterval(() => {
            const page = document.getElementById("clustersPage");
            if (document.hidden || !page || page.classList.contains("hidden")) return;
            loadClusters({ silent: true });
        }, POLL_INTERVAL_MS);
    }

    function bindEvents() {
        const selector = document.getElementById("clusterSelector");
        if (selector) {
            selector.addEventListener("change", () => {
                setActiveClusterId(selector.value);
            });
        }

        const addBtn = document.getElementById("mcAddClusterBtn");
        if (addBtn) addBtn.addEventListener("click", openAddClusterModal);

        const refreshBtn = document.getElementById("mcRefreshRegistryBtn");
        if (refreshBtn) refreshBtn.addEventListener("click", () => loadClusters());

        const addForm = document.getElementById("mcAddClusterForm");
        if (addForm) addForm.addEventListener("submit", submitAddCluster);

        const closeAdd = document.getElementById("mcAddClusterCancel");
        if (closeAdd) closeAdd.addEventListener("click", closeAddClusterModal);

        const closeEnroll = document.getElementById("mcEnrollCloseBtn");
        if (closeEnroll) closeEnroll.addEventListener("click", closeEnrollmentModal);

        const copyTokenBtn = document.getElementById("mcCopyTokenBtn");
        if (copyTokenBtn) {
            copyTokenBtn.addEventListener("click", () => {
                if (state.transientEnrollment && state.transientEnrollment.token) {
                    copyToClipboard(state.transientEnrollment.token, copyTokenBtn, "Enrollment token");
                }
            });
        }

        const copyCmdBtn = document.getElementById("mcCopyCommandBtn");
        if (copyCmdBtn) {
            copyCmdBtn.addEventListener("click", () => {
                if (state.transientEnrollment && state.transientEnrollment.command) {
                    copyToClipboard(state.transientEnrollment.command, copyCmdBtn, "Install command");
                }
            });
        }

        const closeDetails = document.getElementById("mcDetailsCloseBtn");
        if (closeDetails) closeDetails.addEventListener("click", closeDetailsModal);

        const cancelRevoke = document.getElementById("mcRevokeCancelBtn");
        if (cancelRevoke) cancelRevoke.addEventListener("click", closeRevokeModal);

        const confirmRevoke = document.getElementById("mcRevokeConfirmBtn");
        if (confirmRevoke) confirmRevoke.addEventListener("click", confirmRevokeCluster);

        window.addEventListener("beforeunload", () => {
            if (state.pollTimer) window.clearInterval(state.pollTimer);
            state.transientEnrollment = null;
        });

        // Keyboard Escape closes open modals safely.
        document.addEventListener("keydown", (e) => {
            if (e.key !== "Escape") return;
            closeAddClusterModal();
            closeEnrollmentModal();
            closeDetailsModal();
            closeRevokeModal();
        });
    }

    window.KubeMultiCluster = {
        getActiveClusterId: () => state.activeClusterId,
        getActiveCluster: getActiveClusterObject,
        refresh: () => loadClusters(),
        setActiveCluster: (id) => setActiveClusterId(id),
    };

    document.addEventListener("DOMContentLoaded", () => {
        bindEvents();
        updateAssistantClusterIndicator();
        loadClusters({ silent: true });
        startPolling();
    });
})();
