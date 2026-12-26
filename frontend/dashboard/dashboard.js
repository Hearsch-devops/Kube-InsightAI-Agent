// Kube-InsightAI V2.0 — Dashboard interactions
// Dashboard mock data + live Kube-InsightAI assistant
// Backend: FastAPI → LangGraph → RAG

document.addEventListener("DOMContentLoaded", async () => {

    function getActiveClusterId() {
        if (
            window.KubeMultiCluster &&
            typeof window.KubeMultiCluster.getActiveClusterId === "function"
        ) {
            return window.KubeMultiCluster.getActiveClusterId() || "local";
        }
        return "local";
    }

    let activeClusterSeq = 0;
    let mainChatRequestSeq = 0;
    let assistantSidebarRequestSeq = 0;
    let clustersNamespacesRequestSeq = 0;
    let clustersPageRequestSeq = 0;

    function getActiveClusterSeq() {
        return activeClusterSeq;
    }

    function withClusterQuery(url, clusterIdOverride) {
        const clusterId = clusterIdOverride || getActiveClusterId();
        if (!clusterId) return url;
        const parsed = new URL(url, window.location.origin);
        if (clusterIdOverride || !parsed.searchParams.has("cluster_id")) {
            parsed.searchParams.set("cluster_id", clusterId);
        }
        return `${parsed.pathname}${parsed.search}`;
    }

    
    const logsNamespace = document.getElementById("logsNamespace");
    const logsPod = document.getElementById("logsPod");
    const logsContainer = document.getElementById("logsContainer");
    const loginView = document.getElementById("loginView");
    const loginForm = document.getElementById("loginForm");
    const loginUsername = document.getElementById("loginUsername");
    const loginPassword = document.getElementById("loginPassword");
    const loginError = document.getElementById("loginError");
    const loginButton = document.getElementById("loginButton");
    const appShell = document.querySelector(".app-shell");

    function showLogin(message = "") {
        loginView.classList.remove("hidden");
        appShell.classList.add("hidden");
        loginError.textContent = message;
        loginError.classList.toggle("hidden", !message);
    }

    function showDashboard() {
        const user = window.KubeAuth.getUser();

        loginView.classList.add("hidden");
        appShell.classList.remove("hidden");

        document.getElementById("userSession").classList.remove("hidden");

        document.getElementById("currentUsername").textContent =
            user?.username || "";

        document.getElementById("currentUserRole").textContent =
            user?.role || "";

        // Show Remediation Approvals only to admin and approver.
        configureRemediationAccess();
    }

    document.getElementById("logoutButton").addEventListener("click", () => {
        if (typeof invalidateIncidentMemoryContext === "function") invalidateIncidentMemoryContext({ clearCurrentInvestigation: true });
        // Hide privileged remediation UI immediately.
        remediationTab.classList.add("hidden");
        remediationPage.classList.add("hidden");

        window.KubeAuth.clearSession();

        loginPassword.value = "";
        showLogin();
    });

    loginForm.addEventListener("submit", async (event) => {
        event.preventDefault();

        loginError.textContent = "";
        loginError.classList.add("hidden");
        loginButton.disabled = true;
        loginButton.textContent = "Signing in...";

        try {
            await window.KubeAuth.login(
                loginUsername.value.trim(),
                loginPassword.value
            );

            // Reload so the existing dashboard initializes
            // only after the saved session is restored.
            window.location.reload();
        } catch (error) {
            showLogin(error.message || "Unable to sign in.");
        } finally {
            loginButton.disabled = false;
            loginButton.textContent = "Sign in";
        }
    });

    window.addEventListener("auth:unauthorized", () => {
        window.KubeAuth.clearSession();

        if (assistantPanel) {
            assistantPanel.classList.remove("open", "fullpage");
            document.body.classList.remove("assistant-fullpage-open");
        }

        loginPassword.value = "";
        showLogin("Your session has expired. Please sign in again.");
    });

    const currentUser = await window.KubeAuth.restoreSession();

    if (!currentUser) {
        showLogin();
        return;
    }

    showDashboard();

    // Settings & Access Management — Pearl White V2
    const usersTableBody = document.getElementById("usersTableBody");
    const usersStatus = document.getElementById("usersStatus");
    const addUserButton = document.getElementById("addUserButton");
    const addUserPanel = document.getElementById("addUserPanel");
    const addUserForm = document.getElementById("addUserForm");
    const addUserStatus = document.getElementById("addUserStatus");
    const cancelAddUserButton = document.getElementById("cancelAddUserButton");

    const backToOverview = document.getElementById("backToOverview");
    const assistantLauncher = document.getElementById("assistantLauncher");
    const assistantPanel = document.getElementById("assistantPanel");
    const closeAssistant = document.getElementById("closeAssistant");
    const refreshButton = document.getElementById("refreshButton");
    const namespaceSelector = document.getElementById("namespaceSelector");
    const dashboardView = document.getElementById("dashboardView");
    const secondaryView = document.getElementById("secondaryView");
    const secondaryTitle = document.getElementById("secondaryTitle");
    const clustersPage = document.getElementById("clustersPage");
    const settingsPage = document.getElementById("settingsPage");
    const llmConfigPage = document.getElementById("llmConfigPage");
    const llmConfigNavItem = document.querySelector(
        '.page-tab[data-page="llm-config"], .nav-item[data-page="llm-config"]'
    );
    const ragConfigNavBtn = document.getElementById("ragConfigNavBtn");
    const ragConfigPage = document.getElementById("ragConfigPage");
    const ragAdminContainer = document.getElementById("ragAdminContainer");
    const incidentsNavBtn = document.getElementById("incidentsNavBtn");
    const incidentsPage = document.getElementById("incidentsPage");
    const incidentsContainer = document.getElementById("incidentsContainer");
    const placeholderPage = document.getElementById("placeholderPage");
    const remediationPage = document.getElementById("remediationPage");
    const historyPage = document.getElementById("historyPage");
    const historyList = document.getElementById("historyList");
    const historyStatus = document.getElementById("historyStatus");
    const historySearch = document.getElementById("historySearch");
    const refreshHistoryButton = document.getElementById("refreshHistory");

    let investigationHistory = [];
    const logsPage = document.getElementById("logsPage");
    const recommendationsPage = document.getElementById(
        "recommendationsPage"
    );
    const clustersNamespaceSelector =
        document.getElementById("clustersNamespaceSelector");
    const clustersStatus = document.getElementById("clustersStatus");
    const clustersPodsTable = document.getElementById("clustersPodsTable");
    const clustersDeploymentsTable =
        document.getElementById("clustersDeploymentsTable");
    const clustersServicesTable =
        document.getElementById("clustersServicesTable");
    const queryPage = document.getElementById("queryPage");
    const queryForm = document.getElementById("queryForm");
    const queryInput = document.getElementById("queryInput");
    const querySubmitButton = document.getElementById("querySubmitButton");
    const queryStatus = document.getElementById("queryStatus");
    const queryAnswerPanel = document.getElementById("queryAnswerPanel");
    const queryAnswer = document.getElementById("queryAnswer");
    const queryRoute = document.getElementById("queryRoute");
    const querySourcesSection = document.getElementById("querySourcesSection");
    const querySources = document.getElementById("querySources");
    const queryError = document.getElementById("queryError");
    async function submitQuery(question) {
        const message = question.trim();

        if (!message || querySubmitButton.disabled) {
            return;
        }

        const reqClusterId = getActiveClusterId();
        const reqClusterSeq = getActiveClusterSeq();
        const reqSeq = ++mainChatRequestSeq;
        const isCurrentQuery = () => (
            reqSeq === mainChatRequestSeq &&
            reqClusterSeq === getActiveClusterSeq() &&
            reqClusterId === getActiveClusterId()
        );

        queryInput.value = message;
        queryAnswerPanel.classList.remove("hidden");
        queryAnswer.textContent = "";
        queryRoute.textContent = "";
        querySources.replaceChildren();
        querySourcesSection.classList.add("hidden");
        queryError.textContent = "";
        queryError.classList.add("hidden");

        queryStatus.textContent = "Kube-InsightAI is thinking...";
        querySubmitButton.disabled = true;
        queryInput.disabled = true;
        querySubmitButton.textContent = "Processing...";

        try {
            const response = await window.KubeAuth.apiFetch("/api/chat", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    message,
                    cluster_id: reqClusterId
                })
            });

            if (!isCurrentQuery()) {
                return;
            }

            const data = await response.json();

            if (!isCurrentQuery()) {
                return;
            }

            if (!response.ok) {
                throw new Error(
                    data.detail ||
                    data.error_message ||
                    data.error ||
                    "The AI request failed."
                );
            }

            if (!data.response) {
                throw new Error("The AI returned an empty response.");
            }

            // Display the answer as plain text for safe rendering.
            queryAnswer.textContent = data.response;

            if (data.route) {
                queryRoute.textContent = `Route: ${data.route}`;
            }

            if (Array.isArray(data.sources) && data.sources.length > 0) {
                data.sources.forEach(source => {
                    const item = document.createElement("li");
                    item.textContent = source;
                    querySources.appendChild(item);
                });

                querySourcesSection.classList.remove("hidden");
            }

            const invRoot = document.getElementById("investigationExperienceRoot");
            if (invRoot && window.KubeInvestigationView) {
                window.KubeInvestigationView.renderInvestigationExperience(invRoot, data, {
                    clusterId: reqClusterId,
                    renderAnswer: false
                });
            }

            if (data.error || data.error_message) {
                queryError.textContent =
                    data.error_message || data.error;
                queryError.classList.remove("hidden");
            }

            queryStatus.textContent = "Response received";

        } catch (error) {
            if (!isCurrentQuery()) {
                return;
            }

            console.error("Query request failed:", error);

            queryError.textContent = error.message ||
                "Unable to contact Kube-InsightAI.";

            queryError.classList.remove("hidden");
            queryStatus.textContent = "Request failed";

        } finally {
            if (reqSeq === mainChatRequestSeq) {
                querySubmitButton.disabled = false;
                queryInput.disabled = false;
                querySubmitButton.textContent = "✦ Ask AI";
                queryInput.focus();
            }
        }
    }
    queryForm.addEventListener("submit", event => {
        event.preventDefault();
        submitQuery(queryInput.value);
    });

    // Suggested questions automatically submit to the AI.
    document.querySelectorAll(".query-suggestion").forEach(button => {
        button.addEventListener("click", () => {
            if (querySubmitButton.disabled) {
                return;
            }

            submitQuery(button.dataset.query || "");
        });
    });

    // Return to the Dashboard.
    document.getElementById("backFromQuery").addEventListener(
        "click",
        showOverview
    );

    const assistantForm = document.getElementById("assistantForm");
    const assistantInput = document.getElementById("assistantInput");
    const assistantSendButton = document.getElementById("assistantSendButton");
    const assistantMessages = document.getElementById("assistantMessages");

    // AI Assistant — Open (popup vs. full-page) and Close
    function openAssistantPopup() {
        if (!assistantPanel) return;
        assistantPanel.classList.remove("fullpage");
        assistantPanel.classList.add("open");
        document.body.classList.remove("assistant-fullpage-open");
    }

    function openAssistantFullPage() {
        if (!assistantPanel) return;
        assistantPanel.classList.add("open", "fullpage");
        document.body.classList.add("assistant-fullpage-open");
    }

    function closeAssistantPanel() {
        if (!assistantPanel) return;
        assistantPanel.classList.remove("open", "fullpage");
        document.body.classList.remove("assistant-fullpage-open");
    }

    if (assistantLauncher && assistantPanel) {
        assistantLauncher.addEventListener("click", openAssistantPopup);
    }

    if (closeAssistant && assistantPanel) {
        closeAssistant.addEventListener("click", closeAssistantPanel);
    }

    const API_URL = "/api/chat";

    // Unified sidebar navigation
    document.querySelectorAll(".page-tab[data-page], .page-tab[data-tab]").forEach(item => {
        item.addEventListener("click", event => {
            event.preventDefault();

            const page = item.dataset.page;
            const tab = item.dataset.tab;

            // Prevent standard users from opening remediation.
            if (tab === "remediation" && !canManageRemediations()) {
                document.querySelectorAll(".page-tab").forEach(nav => {
                    nav.classList.remove("active");
                });

                document.querySelector(
                    '.page-tab[data-page="overview"]'
                )?.classList.add("active");

                configureRemediationAccess();
                showOverview();
                return;
            }

            // Clear previous active navigation item.
            document.querySelectorAll(".page-tab").forEach(nav => {
                nav.classList.remove("active");
            });

            item.classList.add("active");

            // Exit full-page AI Assistant when switching to another tab.
            if (page !== "ai-assistant") {
                closeAssistantPanel();
            }

            // Workspace, System and AI Intelligence navigation.
            if (page === "overview") {
                showOverview();
            } else if (page === "clusters") {
                showClusters();
            } else if (page === "query") {
                showQuery();
            } else if (page === "settings") {
                showSettings();
            } else if (page === "llm-config") {
                showLLMConfig();
            } else if (page === "incidents") {
                showIncidents();
            } else if (page === "rag-config") {
                showRagConfig();
            } else if (page === "ai-assistant") {
                openAssistantFullPage();
            }

            // Monitoring navigation.
            else if (tab === "logs") {
                showLogs();
            } else if (tab === "recommendations") {
                showRecommendations();
            } else if (tab === "history") {
                showHistory();
            } else if (tab === "remediation") {
                showRemediations();
            }
        });
    });

    // Monitoring navigation
    document.querySelectorAll(".page-tab[data-tab]").forEach(tab => {
        tab.addEventListener("click", () => {

            // Prevent standard users from opening remediation.
            if (
                tab.dataset.tab === "remediation" &&
                !canManageRemediations()
            ) {
                document.querySelectorAll(".nav-item, .page-tab").forEach(nav => {
                    nav.classList.remove("active");
                });

                document.querySelector('.nav-item[data-page="overview"]')
                    ?.classList.add("active");

                configureRemediationAccess();
                showOverview();
                return;
            }

            document.querySelectorAll(".nav-item, .page-tab").forEach(nav => {
                nav.classList.remove("active");
            });

            tab.classList.add("active");

            if (tab.dataset.tab === "logs") {
                showLogs();
            } else if (tab.dataset.tab === "recommendations") {
                showRecommendations();
            } else if (tab.dataset.tab === "history") {
                showHistory();
            } else if (tab.dataset.tab === "remediation") {
                showRemediations();
            } else {
                showPlaceholder(
                    tab.textContent.replace(/[^\w\s]/g, "").trim()
                );
            }
        });
    });

    // Load namespaces for Logs Explorer
    async function loadLogsNamespaces() {
        const logsNamespace = document.getElementById("logsNamespace");

        if (!logsNamespace) return;

        logsNamespace.innerHTML =
            '<option value="">Loading namespaces...</option>';
        const reqSeq = getActiveClusterSeq();

        try {
            const response = await window.KubeAuth.apiFetch(
                withClusterQuery("/api/cluster/namespaces")
            );
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                throw new Error("Failed to load namespaces.");
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;
            const namespaces = data.namespaces || [];

            logsNamespace.replaceChildren();

            if (namespaces.length === 0) {
                logsNamespace.add(
                    new Option("No namespaces found", "")
                );
                return;
            }

            namespaces.forEach(namespace => {
                logsNamespace.add(
                    new Option(namespace.name, namespace.name)
                );
            });

            const preferredNamespace = namespaces.find(
                namespace => namespace.name === "kube-insightaiv2"
            );

            logsNamespace.value = preferredNamespace
                ? preferredNamespace.name
                : namespaces[0].name;

            logsNamespace.dispatchEvent(
                new Event("change", { bubbles: true })
            );

        } catch (error) {
            if (reqSeq !== getActiveClusterSeq()) return;
            console.error(
                "Failed to load Logs namespaces:",
                error
            );

            logsNamespace.replaceChildren(
                new Option("Unable to load namespaces", "")
            );
        }
    }

    async function loadLogsPods() {
        if (!logsNamespace || !logsPod || !logsContainer) return;

        const namespace = logsNamespace.value;

        logsPod.replaceChildren(
            new Option(
                namespace ? "Loading pods..." : "Select a namespace first",
                ""
            )
        );
        logsPod.disabled = true;

        logsContainer.replaceChildren(
            new Option("Select a pod first", "")
        );
        logsContainer.disabled = true;

        if (!namespace) return;
        const reqSeq = getActiveClusterSeq();

        try {
            const response = await window.KubeAuth.apiFetch(
                withClusterQuery(`/api/cluster/overview?namespace=${encodeURIComponent(namespace)}`)
            );
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                throw new Error("Failed to load pods.");
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;
            const pods = data.pods || [];

            logsPod.replaceChildren();

            if (pods.some(pod => pod.error)) {
                throw new Error(pods.find(pod => pod.error).error);
            }

            if (pods.length === 0) {
                logsPod.add(new Option("No pods found", ""));
                return;
            }

            logsPod.add(new Option("Select a pod", ""));

            pods.forEach(pod => {
                logsPod.add(new Option(pod.name, pod.name));
            });

            logsPod.disabled = false;

        } catch (error) {
            if (reqSeq !== getActiveClusterSeq()) return;
            console.error("Failed to load Logs pods:", error);
            logsPod.replaceChildren(
                new Option("Unable to load pods", "")
            );
        }
    }

    function loadLogsContainers() {
        if (!logsPod || !logsContainer) return;

        const namespace = logsNamespace.value;
        const podName = logsPod.value;

        logsContainer.replaceChildren(
            new Option(
                podName ? "Loading containers..." : "Select a pod first",
                ""
            )
        );
        logsContainer.disabled = true;

        if (!namespace || !podName) return;

        // The existing overview response includes container names.
        // Fetch it again for the selected namespace to find this pod.
        window.KubeAuth.apiFetch(
            withClusterQuery(`/api/cluster/overview?namespace=${encodeURIComponent(namespace)}`)
        )
            .then(async response => {
                if (!response.ok) {
                    throw new Error("Failed to load container details.");
                }

                const data = await response.json();
                const pod = (data.pods || []).find(
                    item => item.name === podName
                );

                logsContainer.replaceChildren();

                const containers = pod?.containers || [];

                if (containers.length === 0) {
                    logsContainer.add(
                        new Option("No container details available", "")
                    );
                    return;
                }

                logsContainer.add(new Option("Select a container", ""));

                containers.forEach(container => {
                    logsContainer.add(
                        new Option(container.name, container.name)
                    );
                });

                logsContainer.disabled = false;
            })
            .catch(error => {
                console.error("Failed to load Logs containers:", error);
                logsContainer.replaceChildren(
                    new Option("Unable to load containers", "")
                );
            });
    }

    // Update dependent selectors when selections change.
    logsNamespace.addEventListener("change", loadLogsPods);
    logsPod.addEventListener("change", loadLogsContainers);

    // Load Kubernetes namespaces
    async function loadNamespaces() {
        if (!namespaceSelector) return;
        const reqSeq = getActiveClusterSeq();

        try {
            namespaceSelector.innerHTML = `<option value="">Loading...</option>`;

            const response = await window.KubeAuth.apiFetch(withClusterQuery("/api/cluster/namespaces"));
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                throw new Error("Failed to load namespaces.");
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;

            namespaceSelector.innerHTML = "";

            if (!data.namespaces || data.namespaces.length === 0) {
                namespaceSelector.innerHTML =
                    `<option value="">No namespaces found</option>`;
                return;
            }

            data.namespaces.forEach(namespace => {
                const option = document.createElement("option");

                option.value = namespace.name;
                option.textContent = namespace.name;

                namespaceSelector.appendChild(option);
            });

            const preferredNamespace = data.namespaces.find(
                namespace => namespace.name === "kube-insightaiv2"
            );

            if (preferredNamespace) {
                namespaceSelector.value = preferredNamespace.name;
            } else {
                namespaceSelector.selectedIndex = 0;
            }

            // Load overview for the selected namespace
            await loadClusterOverview();
            if (reqSeq !== getActiveClusterSeq()) return;
            await loadClusterMetrics();
            if (reqSeq !== getActiveClusterSeq()) return;
            await loadIngresses();

        } catch (error) {
            if (reqSeq !== getActiveClusterSeq()) return;
            console.error("Failed to load namespaces:", error);

            namespaceSelector.innerHTML =
                `<option value="">Unable to load</option>`;
        }
    }

    // Initialize the dashboard with live Kubernetes data.
    await loadNamespaces();
    loadLogsNamespaces();

    // Load live Kubernetes cluster overview
    async function loadClusterOverview() {
        if (!namespaceSelector || !namespaceSelector.value) {
            return;
        }

        const namespace = namespaceSelector.value;

        const reqSeq = getActiveClusterSeq();
        try {
            const response = await window.KubeAuth.apiFetch(
                withClusterQuery(`/api/cluster/overview?namespace=${encodeURIComponent(namespace)}`)
            );
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                throw new Error("Failed to load cluster overview.");
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;

            console.log("Live cluster overview:", data);

            updatePods(data.pods || []);
            updateDeployments(data.deployments || []);
            updateServices(data.services || []);
            updateEvents(data.events || []);

        } catch (error) {
            console.error("Failed to load cluster overview:", error);
        }
    }

    async function loadClusterMetrics() {
        const reqSeq = getActiveClusterSeq();
        try {
            const response = await window.KubeAuth.apiFetch(
                withClusterQuery("/api/cluster/metrics")
            );
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                throw new Error("Failed to load cluster metrics.");
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;

            console.log("Live cluster metrics:", data);

            const totalNodes = data.nodes?.total ?? 0;
            const readyNodes = data.nodes?.ready ?? 0;
            const notReadyNodes = data.nodes?.not_ready ?? 0;

            const cpuCapacity = data.resources?.cpu?.capacity ?? "0";
            const memoryAllocatable =
                data.resources?.memory?.allocatable ?? "0Ki";

            const cpuUsagePercent =
                data.resources?.cpu?.usage_percent;
            const memoryUsagePercent =
                data.resources?.memory?.usage_percent;

            const clustersNodesReadyElement =
                document.getElementById("clustersNodesReady");
            const readyNodesElement =
                document.getElementById("readyNodes");
            const notReadyNodesElement =
                document.getElementById("notReadyNodes");
            const cpuCapacityElement =
                document.getElementById("cpuCapacity");
            const memoryAllocatableElement =
                document.getElementById("memoryAllocatable");
            const cpuUsageElement =
                document.getElementById("cpuUsage");
            const memoryUsageElement =
                document.getElementById("memoryUsage");

            if (clustersNodesReadyElement) {
                clustersNodesReadyElement.textContent =
                    `${readyNodes} / ${totalNodes}`;
            }

            if (readyNodesElement) {
                readyNodesElement.textContent = `${readyNodes} ready`;
            }

            if (notReadyNodesElement) {
                notReadyNodesElement.textContent =
                    `${notReadyNodes} down`;
            }

            if (cpuCapacityElement) {
                cpuCapacityElement.textContent = `${cpuCapacity} cores`;
            }

            if (memoryAllocatableElement) {
                const memoryKi = parseInt(
                    String(memoryAllocatable).replace("Ki", ""),
                    10
                );

                const memoryGiB = memoryKi / (1024 * 1024);

                memoryAllocatableElement.textContent =
                    `${memoryGiB.toFixed(2)} GiB`;
            }

            if (cpuUsageElement) {
                cpuUsageElement.textContent =
                    Number.isFinite(Number(cpuUsagePercent))
                        ? `${Number(cpuUsagePercent).toFixed(1)}%`
                        : "N/A";
            }

            if (memoryUsageElement) {
                memoryUsageElement.textContent =
                    Number.isFinite(Number(memoryUsagePercent))
                        ? `${Number(memoryUsagePercent).toFixed(1)}%`
                        : "N/A";
            }

            updateHealthStatus(readyNodes, totalNodes);

        } catch (error) {
            console.error(
                "Failed to load cluster metrics:",
                error
            );
        }
    }

    async function loadIngresses() {
        if (!namespaceSelector || !namespaceSelector.value) return;
        const reqSeq = getActiveClusterSeq();
        try {
            const response = await window.KubeAuth.apiFetch(
                withClusterQuery(`/api/cluster/ingresses?namespace=${encodeURIComponent(namespaceSelector.value)}`)
            );
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                throw new Error("Failed to load Kubernetes ingresses.");
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;

            console.log("Live Kubernetes ingresses:", data);

            updateIngresses(data.ingresses || []);

        } catch (error) {
            console.error("Failed to load Kubernetes ingresses:", error);
        }
    }

    function updateIngresses(ingresses) {
        const total = ingresses.length;

        /*
         * An Ingress is considered active when it has
         * a load balancer address assigned.
         */
        const active = ingresses.filter(ingress =>
            Array.isArray(ingress.addresses) &&
            ingress.addresses.length > 0
        ).length;

        const percentage = total > 0
            ? Math.round((active / total) * 100)
            : 0;

        const activeElement =
            document.getElementById("ingressesHealthy");

        const totalElement =
            document.getElementById("ingressesTotal");

        const percentageElement =
            document.getElementById("ingressesPercentage");

        const progressElement =
            document.getElementById("ingressesProgress");

        const listElement =
            document.getElementById("ingressesList");

        if (activeElement) {
            activeElement.textContent = active;
        }

        if (totalElement) {
            totalElement.textContent = total;
        }

        if (percentageElement) {
            percentageElement.textContent = `${percentage}%`;
        }

        if (progressElement) {
            progressElement.style.width = `${percentage}%`;
        }

        if (listElement) {
            listElement.innerHTML = ingresses.length
                ? ingresses.map(ingress => {
                    const isActive =
                        Array.isArray(ingress.addresses) &&
                        ingress.addresses.length > 0;

                    const status = isActive
                        ? "Active"
                        : "Pending";

                    return `
                        <div class="${isActive ? "" : "unhealthy"}">
                            <span class="status-dot"></span>
                            <span>${ingress.name}</span>
                            <b>${status}</b>
                        </div>
                    `;
                }).join("")
                : `
                    <div>
                        <span>No Ingress resources found</span>
                    </div>
                `;
        }
    }

    function updateHealthStatus(readyNodes, totalNodes) {
        const healthScoreElement = document.getElementById("healthScore");
        const healthLabel = document.getElementById("healthLabel");
        const healthRing = document.querySelector("#dashboardView .health-ring");

        if (!healthScoreElement || !healthLabel) {
            return;
        }

        if (totalNodes === 0) {
            healthScoreElement.textContent = "0";
            healthLabel.textContent = "Unavailable";

            if (healthRing) {
                healthRing.style.setProperty(
                    "background",
                    "conic-gradient(#e7edf7 0deg 360deg)",
                    "important"
                );
            }
            return;
        }

        // Calculate health from the percentage of Ready nodes.
        const score = Math.max(0, Math.min(100,
            Math.round((readyNodes / totalNodes) * 100)
        ));

        healthScoreElement.textContent = score;

        if (score === 100) {
            healthLabel.textContent = "Healthy";
        } else if (score >= 50) {
            healthLabel.textContent = "Degraded";
        } else {
            healthLabel.textContent = "Critical";
        }

        // Update the health ring according to the score.
        if (healthRing) {
            const progress = (score / 100) * 360;

            const ringBackground = score === 100
                ? "conic-gradient(from 0deg, #3678f6 0deg, #8065ed 130deg, #b18af5 360deg)"
                : `conic-gradient(
                    from 0deg,
                    #3678f6 0deg,
                    #8065ed ${progress * 0.5}deg,
                    #b18af5 ${progress}deg,
                    #e7edf7 ${progress}deg 360deg
                )`;

            healthRing.style.setProperty("background", ringBackground, "important");
        }
    }

    function updatePods(pods) {
        const total = pods.length;

        const healthy = pods.filter(
            pod => pod.status === "Running"
        ).length;

        const percentage = total > 0
            ? Math.round((healthy / total) * 100)
            : 0;

        const healthyElement = document.getElementById("podsHealthy");
        const totalElement = document.getElementById("podsTotal");
        const percentageElement = document.getElementById("podsPercentage");
        const progressElement = document.getElementById("podsProgress");
        const listElement = document.getElementById("podsList");

        if (healthyElement) {
            healthyElement.textContent = healthy;
        }

        if (totalElement) {
            totalElement.textContent = total;
        }

        if (percentageElement) {
            percentageElement.textContent = `${percentage}%`;
        }

        if (progressElement) {
            progressElement.style.width = `${percentage}%`;
        }

        if (listElement) {
            listElement.innerHTML = pods.length
                ? pods.map(pod => {
                    const isRunning = pod.status === "Running";

                    return `
                        <div class="${isRunning ? "" : "unhealthy"}">
                            <span class="status-dot"></span>
                            <span>${pod.name}</span>
                            <b>${pod.status}</b>
                        </div>
                    `;
                }).join("")
                : `<div><span>No pods found</span></div>`;
        }
    }

    function updateDeployments(deployments) {
        const total = deployments.length;

        const healthy = deployments.filter(deployment =>
            deployment.ready_replicas === deployment.desired_replicas &&
            deployment.available_replicas === deployment.desired_replicas
        ).length;

        const percentage = total > 0
            ? Math.round((healthy / total) * 100)
            : 0;

        const healthyElement = document.getElementById("deploymentsHealthy");
        const totalElement = document.getElementById("deploymentsTotal");
        const percentageElement = document.getElementById("deploymentsPercentage");
        const progressElement = document.getElementById("deploymentsProgress");
        const listElement = document.getElementById("deploymentsList");

        if (healthyElement) {
            healthyElement.textContent = healthy;
        }

        if (totalElement) {
            totalElement.textContent = total;
        }

        if (percentageElement) {
            percentageElement.textContent = `${percentage}%`;
        }

        if (progressElement) {
            progressElement.style.width = `${percentage}%`;
        }

        if (listElement) {
            listElement.innerHTML = deployments.length
                ? deployments.map(deployment => {
                    const healthyDeployment =
                        deployment.ready_replicas === deployment.desired_replicas &&
                        deployment.available_replicas === deployment.desired_replicas;

                    return `
                        <div class="${healthyDeployment ? "" : "unhealthy"}">
                            <span class="status-dot"></span>
                            <span>${deployment.name}</span>
                            <b>
                                ${deployment.ready_replicas}/${deployment.desired_replicas}
                            </b>
                        </div>
                    `;
                }).join("")
                : `<div><span>No deployments found</span></div>`;
        }
    }

    function updateServices(services) {
        const total = services.length;

        /*
         * Kubernetes Services do not have a ready/healthy status
         * like Pods or Deployments.
         *
         * For this dashboard card, percentage represents
         * successfully returned Service objects.
         */
        const healthy = services.filter(
            service => !service.error
        ).length;

        const percentage = total > 0
            ? Math.round((healthy / total) * 100)
            : 0;

        const healthyElement = document.getElementById("servicesHealthy");
        const totalElement = document.getElementById("servicesTotal");
        const percentageElement = document.getElementById("servicesPercentage");
        const progressElement = document.getElementById("servicesProgress");
        const listElement = document.getElementById("servicesList");

        if (healthyElement) {
            healthyElement.textContent = healthy;
        }

        if (totalElement) {
            totalElement.textContent = total;
        }

        if (percentageElement) {
            percentageElement.textContent = `${percentage}%`;
        }

        if (progressElement) {
            progressElement.style.width = `${percentage}%`;
        }

        if (listElement) {
            listElement.innerHTML = services.length
                ? services.map(service => `
                    <div>
                        <span class="status-dot"></span>
                        <span>${service.name}</span>
                        <b>${service.type}</b>
                    </div>
                `).join("")
                : `<div><span>No services found</span></div>`;
        }
    }

    function updateEvents(events) {
        const listElement = document.getElementById("activityList");

        if (!listElement) {
            return;
        }

        if (!events.length) {
            listElement.innerHTML = `
                <div class="activity-item">
                    <div>
                        <strong>No recent Kubernetes events</strong>
                        <p>No events were returned for this namespace.</p>
                    </div>
                </div>
            `;

            return;
        }

        const recentEvents = [...events]
            .sort((a, b) => {
                const dateA = new Date(
                    a.last_timestamp || a.first_timestamp || 0
                );

                const dateB = new Date(
                    b.last_timestamp || b.first_timestamp || 0
                );

                return dateB - dateA;
            })
            .slice(0, 5);

        listElement.innerHTML = recentEvents.map(event => {
            const eventType = event.type || "Normal";

            let iconClass = "success";
            let icon = "✓";

            if (eventType === "Warning") {
                iconClass = "warning";
                icon = "△";
            }

            return `
                <div class="activity-item">
                    <span class="activity-icon ${iconClass}">
                        ${icon}
                    </span>

                    <div>
                        <strong>${event.reason || "Kubernetes Event"}</strong>

                        <p>
                            ${event.message || "No event message available."}
                        </p>

                        <small>
                            ${event.object_kind || "Object"}:
                            ${event.object || "Unknown"}
                        </small>
                    </div>
                </div>
            `;
        }).join("");
    }

    function escapeRecommendationHTML(value) {
        return String(value ?? "").replace(/[&<>"']/g, character => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        })[character]);
    }

    async function loadRecommendations() {
        const list = document.getElementById("recommendationsList");
        const status = document.getElementById("recommendationsStatus");
        const total = document.getElementById("recommendationTotal");
        const critical = document.getElementById("recommendationCritical");
        const warning = document.getElementById("recommendationWarning");

        if (!list || !status) {
            console.error("Recommendations HTML elements were not found.");
            return;
        }

        status.textContent = "Loading recommendations...";
        list.innerHTML = "";
        const reqSeq = getActiveClusterSeq();

        try {
            const response = await window.KubeAuth.apiFetch(
                withClusterQuery("/api/recommendations")
            );
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                throw new Error(`API request failed: HTTP ${response.status}`);
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;
            const recommendations = data.recommendations || [];

            console.log("[Health Debug] API summary:", data.summary);

            total.textContent = data.summary?.total ?? recommendations.length;
            critical.textContent = data.summary?.critical ?? 0;
            warning.textContent = data.summary?.warning ?? 0;

            // Update Cluster Health alert counters
            const clusterCritical = document.getElementById("criticalAlerts");
            const clusterWarning = document.getElementById("warningAlerts");

            if (clusterCritical) {
                clusterCritical.textContent = data.summary?.critical ?? 0;
            }

            if (clusterWarning) {
                clusterWarning.textContent = data.summary?.warning ?? 0;
            }

            console.log("[Health Debug] Updated values:", {
                critical: clusterCritical?.textContent,
                warning: clusterWarning?.textContent
            });

            const severityFilter =
                document.getElementById("recommendationSeverity").value;
            const namespaceFilter =
                document.getElementById("recommendationNamespace").value;

            const namespaces = [
                ...new Set(
                    recommendations
                        .map(item => item.resource?.namespace)
                        .filter(Boolean)
                )
            ].sort();

            const namespaceSelect =
                document.getElementById("recommendationNamespace");

            const previousNamespace = namespaceSelect.value;

            namespaceSelect.replaceChildren(
                new Option("All namespaces", "all"),
                ...namespaces.map(ns => new Option(ns, ns))
            );

            if (namespaces.includes(previousNamespace)) {
                namespaceSelect.value = previousNamespace;
            }

            const filtered = recommendations.filter(item => {
                const severityMatches =
                    severityFilter === "all" ||
                    item.severity === severityFilter;

                const namespaceMatches =
                    namespaceSelect.value === "all" ||
                    item.resource?.namespace === namespaceSelect.value;

                return severityMatches && namespaceMatches;
            });

            if (!filtered.length) {
                list.textContent = "No recommendations match these filters.";
                status.textContent = "No matching recommendations.";
                return;
            }

            list.innerHTML = filtered.map((item, index) => {
                const resource = item.resource || {};
                const severity = item.severity || "warning";
                const evidence = (item.evidence || [])
                    .map(text => `<li>${escapeRecommendationHTML(text)}</li>`)
                    .join("");

                const causes = (item.likely_causes || [])
                    .map(text => `<li>${escapeRecommendationHTML(text)}</li>`)
                    .join("");

                const actions = (item.recommended_actions || [])
                    .map(text => `<li>${escapeRecommendationHTML(text)}</li>`)
                    .join("");

                const commands = (item.commands || [])
                    .map(command => `
                        <div class="recommendation-command">
                            <code>${escapeRecommendationHTML(command)}</code>
                            <button type="button"
                                    class="copy-recommendation-command"
                                    data-command="${escapeRecommendationHTML(command)}">
                                Copy
                            </button>
                        </div>
                    `).join("");

                return `
                    <article class="panel recommendation-card">
                        <div class="panel-header">
                            <div>
                                <strong>${escapeRecommendationHTML(
                                    resource.name || "Unknown resource"
                                )}</strong>
                                <p>${escapeRecommendationHTML(
                                    resource.namespace || "Unknown namespace"
                                )} · ${escapeRecommendationHTML(
                                    resource.kind || "Resource"
                                )}</p>
                            </div>
                            <span class="recommendation-severity">
                                ${escapeRecommendationHTML(severity.toUpperCase())}
                            </span>
                        </div>

                        <p>${escapeRecommendationHTML(item.observation)}</p>

                        <details>
                            <summary>Evidence, causes and remediation</summary>
                            <h4>Evidence</h4>
                            <ul>${evidence || "<li>No evidence provided.</li>"}</ul>

                            <h4>Likely causes</h4>
                            <ul>${causes || "<li>No causes provided.</li>"}</ul>

                            <h4>Recommended actions</h4>
                            <ul>${actions || "<li>No actions provided.</li>"}</ul>

                            <h4>Troubleshooting commands</h4>
                            ${commands || "<p>No commands provided.</p>"}
                        </details>

                        <p><small>Read-only recommendations. Changes require approval.</small></p>
                    </article>
                `;
            }).join("");

            status.textContent =
                `Showing ${filtered.length} of ${recommendations.length} recommendations.`;

        } catch (error) {
            console.error("Failed to load recommendations:", error);
            status.textContent =
                "Unable to load recommendations. Check the API and browser console.";
            list.textContent = error.message;
        }
    }

    // Overview
    function showOverview() {
        loadRecommendations();

        dashboardView.classList.remove("hidden");
        secondaryView.classList.add("hidden");

        clustersPage.classList.add("hidden");
        logsPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        recommendationsPage.classList.add("hidden");
        historyPage.classList.add("hidden");
        remediationPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");
    }

    function showLogs() {
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");
        clustersPage.classList.add("hidden");
        logsPage.classList.remove("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        recommendationsPage.classList.add("hidden");
        historyPage.classList.add("hidden");
        remediationPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");
    }
    
    function showHistory() {
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");

        clustersPage.classList.add("hidden");
        logsPage.classList.add("hidden");
        recommendationsPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        settingsPage.classList.add("hidden");
  
        historyPage.classList.remove("hidden");

        secondaryTitle.textContent = "Investigation History";
        remediationPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");

        loadInvestigationHistory();
    }
    
    // ==========================================
    // SETTINGS & ACCESS MANAGEMENT (PEARL V2)
    // ==========================================

    let cachedAdminClusters = [];
    let cachedAdminUsers = [];
    let activeDrawerUserId = null;
    let activeDrawerTab = "access";
    let samDeleteArmed = false;

    const samSearchInput = document.getElementById("samSearchInput");
    const samRoleFilter = document.getElementById("samRoleFilter");
    const samStatusFilter = document.getElementById("samStatusFilter");
    const samUsersView = document.getElementById("samUsersView");
    const samAuditView = document.getElementById("samAuditView");
    const samAuditTableBody = document.getElementById("samAuditTableBody");
    const samAuditStatus = document.getElementById("samAuditStatus");
    const samRefreshAuditBtn = document.getElementById("samRefreshAuditBtn");
    const samOverlay = document.getElementById("samOverlay");
    const samUserDrawer = document.getElementById("samUserDrawer");
    const samDrawerAvatar = document.getElementById("samDrawerAvatar");
    const samDrawerTitle = document.getElementById("samDrawerTitle");
    const samDrawerSubtitle = document.getElementById("samDrawerSubtitle");
    const samDrawerStatus = document.getElementById("samDrawerStatus");
    const samDrawerRoleSelect = document.getElementById("samDrawerRoleSelect");
    const samDrawerActiveToggle = document.getElementById("samDrawerActiveToggle");
    const samDrawerStatusHint = document.getElementById("samDrawerStatusHint");
    const samDrawerBindingsList = document.getElementById("samDrawerBindingsList");
    const samResetPw1 = document.getElementById("samResetPw1");
    const samResetPw2 = document.getElementById("samResetPw2");
    const samDeleteUserBtn = document.getElementById("samDeleteUserBtn");
    const samDeleteConfirmRow = document.getElementById("samDeleteConfirmRow");
    const samSaveDrawerBtn = document.getElementById("samSaveDrawerBtn");
    const samCancelDrawerBtn = document.getElementById("samCancelDrawerBtn");
    const samCloseDrawerBtn = document.getElementById("samCloseDrawerBtn");
    const samCloseModalBtn = document.getElementById("samCloseModalBtn");
    const samToast = document.getElementById("samToast");

    function showSamToast(message) {
        if (!samToast) return;
        samToast.textContent = message;
        samToast.classList.add("show");
        clearTimeout(showSamToast._timer);
        showSamToast._timer = setTimeout(() => samToast.classList.remove("show"), 2600);
    }

    function setSamInlineStatus(el, message, kind) {
        if (!el) return;
        el.textContent = message || "";
        el.classList.remove("error", "success");
        if (kind) el.classList.add(kind);
    }

    function samInitials(username) {
        const clean = String(username || "U").trim();
        return clean.slice(0, 2).toUpperCase();
    }

    function samRoleLabel(role) {
        if (role === "admin") return "Admin";
        if (role === "approver") return "Approver";
        return "Standard User";
    }

    function samRoleClass(role) {
        if (role === "admin") return "admin";
        if (role === "approver") return "approver";
        return "user";
    }

    async function loadAdminClusters() {
        try {
            const response = await window.KubeAuth.apiFetch("/api/admin/clusters");
            if (!response.ok) return cachedAdminClusters;
            const clusters = await response.json();
            cachedAdminClusters = Array.isArray(clusters) ? clusters : [];
        } catch (err) {
            console.warn("Unable to load admin cluster list:", err);
        }
        return cachedAdminClusters;
    }

    function renderClusterBindingCheckboxes(containerEl, clusters, existingBindings) {
        if (!containerEl) return;
        containerEl.replaceChildren();
        if (!clusters || clusters.length === 0) {
            const empty = document.createElement("span");
            empty.className = "kvi-sam-empty-inline";
            empty.textContent = "No active clusters available.";
            containerEl.appendChild(empty);
            return;
        }
        const existingMap = new Map();
        (existingBindings || []).forEach(b => {
            existingMap.set(String(b.cluster_id), b.role || "user");
        });

        clusters.forEach(cluster => {
            const cid = String(cluster.id);
            const checked = existingMap.has(cid);
            const row = document.createElement("div");
            row.className = "kvi-sam-binding-row" + (checked ? " checked" : "");

            const label = document.createElement("label");
            label.className = "kvi-sam-binding-left";

            const checkbox = document.createElement("input");
            checkbox.type = "checkbox";
            checkbox.dataset.clusterId = cid;
            checkbox.checked = checked;

            const textWrap = document.createElement("span");
            textWrap.textContent = cluster.name || cid;

            const envSpan = document.createElement("span");
            envSpan.className = "kvi-sam-binding-env";
            envSpan.textContent = cluster.connection_method === "local"
                ? "in-cluster · primary"
                : `${cluster.connection_method || "remote"} · ${cluster.status || "active"}`;
            textWrap.appendChild(envSpan);

            label.append(checkbox, textWrap);

            const roleSelect = document.createElement("select");
            roleSelect.className = "kvi-sam-binding-role";
            roleSelect.dataset.clusterId = cid;
            roleSelect.disabled = !checked;
            [
                { value: "user", text: "User" },
                { value: "approver", text: "Approver" },
                { value: "admin", text: "Admin" },
            ].forEach(opt => {
                const o = document.createElement("option");
                o.value = opt.value;
                o.textContent = opt.text;
                roleSelect.appendChild(o);
            });
            roleSelect.value = existingMap.get(cid) || "user";

            checkbox.addEventListener("change", () => {
                roleSelect.disabled = !checkbox.checked;
                row.classList.toggle("checked", checkbox.checked);
            });

            row.append(label, roleSelect);
            containerEl.appendChild(row);
        });
    }

    function readClusterBindingSelections(containerEl) {
        if (!containerEl) return [];
        const bindings = [];
        containerEl.querySelectorAll("input[type='checkbox'][data-cluster-id]").forEach(cb => {
            if (!cb.checked) return;
            const cid = cb.dataset.clusterId;
            const sel = containerEl.querySelector(`select[data-cluster-id="${cid}"]`);
            bindings.push({
                cluster_id: cid,
                role: sel ? sel.value : "user",
            });
        });
        return bindings;
    }

    function renderSamKpis() {
        const total = cachedAdminUsers.length;
        const admins = cachedAdminUsers.filter(u => u.role === "admin").length;
        const approvers = cachedAdminUsers.filter(u => u.role === "approver").length;
        const bindings = cachedAdminUsers.reduce(
            (sum, u) => sum + ((u.cluster_bindings || []).length),
            0
        );
        const setText = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = String(val);
        };
        setText("samTabUserCount", total);
        setText("samKpiTotal", total);
        setText("samKpiAdmins", admins);
        setText("samKpiApprovers", approvers);
        setText("samKpiBindings", bindings);
    }

    function renderUsersTable() {
        if (!usersTableBody) return;
        usersTableBody.replaceChildren();

        const currentUser = window.KubeAuth.getUser();
        const q = (samSearchInput?.value || "").trim().toLowerCase();
        const roleFilter = samRoleFilter?.value || "";
        const statusFilter = samStatusFilter?.value || "";

        const filtered = cachedAdminUsers.filter(u => {
            if (roleFilter && u.role !== roleFilter) return false;
            if (statusFilter === "active" && !u.is_active) return false;
            if (statusFilter === "disabled" && u.is_active) return false;
            if (q) {
                const clusterNames = (u.cluster_bindings || [])
                    .map(b => b.cluster_name || b.cluster_id || "")
                    .join(" ")
                    .toLowerCase();
                if (!String(u.username || "").toLowerCase().includes(q) && !clusterNames.includes(q)) {
                    return false;
                }
            }
            return true;
        });

        if (!filtered.length) {
            const row = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 5;
            td.className = "kvi-sam-empty";
            td.textContent = cachedAdminUsers.length
                ? "No users match your current filters."
                : "No registered users found.";
            row.appendChild(td);
            usersTableBody.appendChild(row);
            return;
        }

        filtered.forEach(user => {
            const row = document.createElement("tr");
            const rClass = samRoleClass(user.role);

            // User cell
            const userTd = document.createElement("td");
            const userCell = document.createElement("div");
            userCell.className = "kvi-sam-user-cell";
            const avatar = document.createElement("div");
            avatar.className = `kvi-sam-avatar ${rClass}`;
            avatar.textContent = samInitials(user.username);
            const info = document.createElement("div");
            const nameLine = document.createElement("div");
            nameLine.className = "kvi-sam-user-name";
            nameLine.textContent = user.username;
            if (currentUser && String(currentUser.id) === String(user.id)) {
                const you = document.createElement("span");
                you.className = "kvi-sam-you-tag";
                you.textContent = "You";
                nameLine.appendChild(you);
            }
            const sub = document.createElement("div");
            sub.className = "kvi-sam-user-sub";
            sub.textContent = `ID #${user.id}`;
            info.append(nameLine, sub);
            userCell.append(avatar, info);
            userTd.appendChild(userCell);

            // Role cell
            const roleTd = document.createElement("td");
            const rolePill = document.createElement("span");
            rolePill.className = `kvi-sam-pill kvi-sam-pill-role-${rClass}`;
            rolePill.textContent = samRoleLabel(user.role);
            roleTd.appendChild(rolePill);

            // Cluster access cell
            const clusterTd = document.createElement("td");
            const chips = document.createElement("div");
            chips.className = "kvi-sam-chips";
            const bindings = user.cluster_bindings || [];
            if (!bindings.length) {
                const none = document.createElement("span");
                none.className = "kvi-sam-none";
                none.textContent = "No clusters assigned";
                chips.appendChild(none);
            } else {
                bindings.forEach(b => {
                    const chip = document.createElement("span");
                    chip.className = "kvi-sam-chip";
                    chip.append(document.createTextNode(b.cluster_name || b.cluster_id));
                    const roleBadge = document.createElement("span");
                    roleBadge.className = "kvi-sam-chip-role";
                    roleBadge.textContent = b.role || "user";
                    chip.appendChild(roleBadge);
                    chips.appendChild(chip);
                });
            }
            clusterTd.appendChild(chips);

            // Status cell
            const statusTd = document.createElement("td");
            const statusPill = document.createElement("span");
            statusPill.className = `kvi-sam-pill ${user.is_active ? "kvi-sam-pill-active" : "kvi-sam-pill-disabled"}`;
            const dot = document.createElement("span");
            dot.className = "kvi-sam-dot";
            statusPill.append(dot, document.createTextNode(user.is_active ? "Active" : "Disabled"));
            statusTd.appendChild(statusPill);

            // Action cell
            const actionTd = document.createElement("td");
            const manageBtn = document.createElement("button");
            manageBtn.type = "button";
            manageBtn.className = "kvi-sam-btn-ghost-sm";
            manageBtn.textContent = "Manage";
            manageBtn.addEventListener("click", () => openSamDrawer(user));
            actionTd.appendChild(manageBtn);

            row.append(userTd, roleTd, clusterTd, statusTd, actionTd);
            usersTableBody.appendChild(row);
        });
    }

    function setSamDrawerTab(tab) {
        activeDrawerTab = tab;
        samDeleteArmed = false;
        if (samDeleteUserBtn) samDeleteUserBtn.textContent = "Delete Account";
        setSamInlineStatus(samDrawerStatus, "", "");
        document.querySelectorAll("[data-sam-drawer-tab]").forEach(btn => {
            btn.classList.toggle("active", btn.dataset.samDrawerTab === tab);
        });
        document.querySelectorAll("[data-sam-drawer-pane]").forEach(pane => {
            pane.classList.toggle("hidden", pane.dataset.samDrawerPane !== tab);
        });
        if (samSaveDrawerBtn) {
            samSaveDrawerBtn.textContent = tab === "security" ? "Update Password" : "Save Changes";
            samSaveDrawerBtn.classList.toggle("hidden", tab === "danger");
        }
    }

    function closeSamOverlays() {
        if (samOverlay) samOverlay.classList.remove("open");
        if (samUserDrawer) {
            samUserDrawer.classList.remove("open");
            samUserDrawer.setAttribute("aria-hidden", "true");
        }
        if (addUserPanel) addUserPanel.classList.add("hidden");
        activeDrawerUserId = null;
        samDeleteArmed = false;
    }

    function openSamDrawer(user) {
        if (!samUserDrawer || !user) return;
        activeDrawerUserId = user.id;
        const rClass = samRoleClass(user.role);
        if (samDrawerAvatar) {
            samDrawerAvatar.className = `kvi-sam-avatar ${rClass}`;
            samDrawerAvatar.textContent = samInitials(user.username);
        }
        if (samDrawerTitle) samDrawerTitle.textContent = user.username;
        if (samDrawerSubtitle) {
            samDrawerSubtitle.textContent = `${samRoleLabel(user.role)} · ${user.is_active ? "Active account" : "Disabled account"}`;
        }
        if (samDrawerRoleSelect) samDrawerRoleSelect.value = user.role || "user";
        if (samDrawerActiveToggle) samDrawerActiveToggle.checked = Boolean(user.is_active);
        if (samDrawerStatusHint) {
            samDrawerStatusHint.textContent = user.is_active
                ? "User can sign in and access assigned clusters."
                : "Sign-in is blocked while disabled.";
        }
        if (samResetPw1) samResetPw1.value = "";
        if (samResetPw2) samResetPw2.value = "";
        setSamDrawerTab("access");
        if (samOverlay) samOverlay.classList.add("open");
        samUserDrawer.classList.add("open");
        samUserDrawer.setAttribute("aria-hidden", "false");

        loadAdminClusters().then(clusters => {
            renderClusterBindingCheckboxes(
                samDrawerBindingsList,
                clusters,
                user.cluster_bindings || []
            );
        });
    }

    async function loadRegisteredUsers() {
        if (usersStatus) usersStatus.textContent = "Loading registered users...";
        try {
            const response = await window.KubeAuth.apiFetch("/api/admin/users");
            if (!response.ok) {
                throw new Error(
                    response.status === 403
                        ? "Administrator access required."
                        : `Failed to load users (HTTP ${response.status}).`
                );
            }
            const users = await response.json();
            cachedAdminUsers = Array.isArray(users) ? users : [];
            if (usersStatus) usersStatus.textContent = "";
            renderSamKpis();
            renderUsersTable();
        } catch (error) {
            console.error("Failed to load registered users:", error);
            if (usersStatus) {
                usersStatus.textContent = error.message || "Unable to load registered users.";
            }
            if (usersTableBody) usersTableBody.replaceChildren();
        }
    }

    async function loadSamAuditLogs() {
        if (!samAuditTableBody) return;
        if (samAuditStatus) samAuditStatus.textContent = "Loading access logs...";
        samAuditTableBody.replaceChildren();
        try {
            const response = await window.KubeAuth.apiFetch("/api/admin/audit?limit=50");
            if (!response.ok) {
                throw new Error(
                    response.status === 403
                        ? "Admin or Approver access required to view access logs."
                        : `Failed to load audit logs (HTTP ${response.status}).`
                );
            }
            const payload = await response.json();
            const items = Array.isArray(payload.items) ? payload.items : [];
            if (samAuditStatus) samAuditStatus.textContent = "";
            if (!items.length) {
                const row = document.createElement("tr");
                const td = document.createElement("td");
                td.colSpan = 4;
                td.className = "kvi-sam-empty";
                td.textContent = "No audit events recorded yet.";
                row.appendChild(td);
                samAuditTableBody.appendChild(row);
                return;
            }
            items.forEach(ev => {
                const row = document.createElement("tr");
                const tsTd = document.createElement("td");
                tsTd.textContent = ev.created_at
                    ? new Date(ev.created_at).toLocaleString()
                    : "-";
                const actorTd = document.createElement("td");
                const strong = document.createElement("strong");
                strong.textContent = ev.actor || "system";
                actorTd.appendChild(strong);
                const eventTd = document.createElement("td");
                const badge = document.createElement("span");
                badge.className = "kvi-sam-audit-event";
                badge.textContent = ev.event_type || "event";
                eventTd.appendChild(badge);
                const detTd = document.createElement("td");
                detTd.className = "kvi-sam-audit-details";
                detTd.textContent = ev.details ? JSON.stringify(ev.details) : "-";
                row.append(tsTd, actorTd, eventTd, detTd);
                samAuditTableBody.appendChild(row);
            });
        } catch (error) {
            if (samAuditStatus) {
                samAuditStatus.textContent = error.message || "Unable to load access logs.";
            }
        }
    }

    // Sub-tabs (Users & Roles / Access Logs)
    document.querySelectorAll("[data-sam-tab]").forEach(btn => {
        btn.addEventListener("click", () => {
            const tab = btn.dataset.samTab;
            document.querySelectorAll("[data-sam-tab]").forEach(b => {
                const active = b.dataset.samTab === tab;
                b.classList.toggle("active", active);
                b.setAttribute("aria-selected", active ? "true" : "false");
            });
            if (samUsersView) samUsersView.classList.toggle("hidden", tab !== "users");
            if (samAuditView) samAuditView.classList.toggle("hidden", tab !== "audit");
            if (tab === "audit") loadSamAuditLogs();
        });
    });

    if (samRefreshAuditBtn) {
        samRefreshAuditBtn.addEventListener("click", loadSamAuditLogs);
    }

    // Search & filter listeners
    [samSearchInput, samRoleFilter, samStatusFilter].forEach(el => {
        if (!el) return;
        el.addEventListener("input", renderUsersTable);
        el.addEventListener("change", renderUsersTable);
    });

    // Drawer tabs & close controls
    document.querySelectorAll("[data-sam-drawer-tab]").forEach(btn => {
        btn.addEventListener("click", () => setSamDrawerTab(btn.dataset.samDrawerTab));
    });
    if (samDrawerActiveToggle && samDrawerStatusHint) {
        samDrawerActiveToggle.addEventListener("change", () => {
            samDrawerStatusHint.textContent = samDrawerActiveToggle.checked
                ? "User can sign in and access assigned clusters."
                : "Sign-in is blocked while disabled.";
        });
    }
    [samOverlay, samCloseDrawerBtn, samCancelDrawerBtn, samCloseModalBtn, cancelAddUserButton].forEach(el => {
        if (el) el.addEventListener("click", closeSamOverlays);
    });

    // Save Drawer Changes (Access or Security)
    if (samSaveDrawerBtn) {
        samSaveDrawerBtn.addEventListener("click", async () => {
            const user = cachedAdminUsers.find(u => u.id === activeDrawerUserId);
            if (!user) return;
            setSamInlineStatus(samDrawerStatus, "", "");
            samSaveDrawerBtn.disabled = true;

            try {
                if (activeDrawerTab === "access") {
                    const newRole = samDrawerRoleSelect.value;
                    const newActive = Boolean(samDrawerActiveToggle.checked);
                    const bindings = readClusterBindingSelections(samDrawerBindingsList);

                    if (newRole !== user.role) {
                        const rRes = await window.KubeAuth.apiFetch(
                            `/api/admin/users/${user.id}/role`,
                            {
                                method: "PATCH",
                                headers: { "Content-Type": "application/json" },
                                body: JSON.stringify({ role: newRole }),
                            }
                        );
                        const rData = await rRes.json().catch(() => ({}));
                        if (!rRes.ok) {
                            throw new Error(typeof rData.detail === "string" ? rData.detail : `Role update failed (HTTP ${rRes.status}).`);
                        }
                    }

                    if (newActive !== Boolean(user.is_active)) {
                        const sRes = await window.KubeAuth.apiFetch(
                            `/api/admin/users/${user.id}/status`,
                            {
                                method: "PATCH",
                                headers: { "Content-Type": "application/json" },
                                body: JSON.stringify({ is_active: newActive }),
                            }
                        );
                        const sData = await sRes.json().catch(() => ({}));
                        if (!sRes.ok) {
                            throw new Error(typeof sData.detail === "string" ? sData.detail : `Status update failed (HTTP ${sRes.status}).`);
                        }
                    }

                    const cRes = await window.KubeAuth.apiFetch(
                        `/api/admin/users/${user.id}/clusters`,
                        {
                            method: "PUT",
                            headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({ bindings }),
                        }
                    );
                    const cData = await cRes.json().catch(() => ({}));
                    if (!cRes.ok) {
                        throw new Error(typeof cData.detail === "string" ? cData.detail : `Cluster access update failed (HTTP ${cRes.status}).`);
                    }

                    await loadRegisteredUsers();
                    closeSamOverlays();
                    showSamToast(`Updated access for ${user.username}.`);
                } else if (activeDrawerTab === "security") {
                    const pw1 = samResetPw1.value;
                    const pw2 = samResetPw2.value;
                    if (pw1 !== pw2) {
                        throw new Error("Passwords do not match.");
                    }
                    if (pw1.length < 12 || pw1.length > 128) {
                        throw new Error("Password must be between 12 and 128 characters.");
                    }
                    const pRes = await window.KubeAuth.apiFetch(
                        `/api/admin/users/${user.id}/password`,
                        {
                            method: "PUT",
                            headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({ new_password: pw1 }),
                        }
                    );
                    const pData = await pRes.json().catch(() => ({}));
                    if (!pRes.ok) {
                        throw new Error(typeof pData.detail === "string" ? pData.detail : `Password update failed (HTTP ${pRes.status}).`);
                    }
                    closeSamOverlays();
                    showSamToast(pData.message || `Password updated for ${user.username}.`);
                }
            } catch (error) {
                setSamInlineStatus(samDrawerStatus, error.message || "Update failed.", "error");
            } finally {
                samSaveDrawerBtn.disabled = false;
            }
        });
    }

    // Delete User (two-click confirm inside Danger Zone)
    if (samDeleteUserBtn) {
        samDeleteUserBtn.addEventListener("click", async () => {
            const user = cachedAdminUsers.find(u => u.id === activeDrawerUserId);
            if (!user) return;
            if (!samDeleteArmed) {
                samDeleteArmed = true;
                samDeleteUserBtn.textContent = `Confirm delete "${user.username}"`;
                setSamInlineStatus(
                    samDrawerStatus,
                    `Click again to permanently delete "${user.username}".`,
                    "error"
                );
                return;
            }
            samDeleteUserBtn.disabled = true;
            try {
                const res = await window.KubeAuth.apiFetch(`/api/admin/users/${user.id}`, {
                    method: "DELETE",
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) {
                    throw new Error(typeof data.detail === "string" ? data.detail : `Delete failed (HTTP ${res.status}).`);
                }
                await loadRegisteredUsers();
                closeSamOverlays();
                showSamToast(`Deleted user ${user.username}.`);
            } catch (error) {
                samDeleteArmed = false;
                samDeleteUserBtn.textContent = "Delete Account";
                setSamInlineStatus(samDrawerStatus, error.message || "Unable to delete user.", "error");
            } finally {
                samDeleteUserBtn.disabled = false;
            }
        });
    }

    // Add User Modal
    if (addUserButton && addUserForm && addUserPanel) {
        addUserButton.addEventListener("click", () => {
            addUserForm.reset();
            setSamInlineStatus(addUserStatus, "", "");
            if (samOverlay) samOverlay.classList.add("open");
            addUserPanel.classList.remove("hidden");
            const addClustersList = document.getElementById("newUserClustersList");
            loadAdminClusters().then(clusters => {
                renderClusterBindingCheckboxes(addClustersList, clusters, []);
            });
            const uInput = document.getElementById("newUsername");
            if (uInput) uInput.focus();
        });

        addUserForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            const saveButton = document.getElementById("saveUserButton");
            const username = document.getElementById("newUsername").value.trim();
            const password = document.getElementById("newUserPassword").value;
            const role = document.getElementById("newUserRole").value;

            if (password.length < 12 || password.length > 128) {
                setSamInlineStatus(addUserStatus, "Password must be between 12 and 128 characters.", "error");
                return;
            }

            saveButton.disabled = true;
            setSamInlineStatus(addUserStatus, "Creating user...", "");

            try {
                const response = await window.KubeAuth.apiFetch("/api/admin/users", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        username,
                        password,
                        role,
                        cluster_bindings: readClusterBindingSelections(
                            document.getElementById("newUserClustersList")
                        ),
                    }),
                });
                const result = await response.json().catch(() => ({}));
                if (!response.ok) {
                    throw new Error(
                        typeof result.detail === "string"
                            ? result.detail
                            : `Failed to create user (HTTP ${response.status}).`
                    );
                }
                addUserForm.reset();
                await loadRegisteredUsers();
                closeSamOverlays();
                showSamToast(`Created user ${result.username}.`);
            } catch (error) {
                setSamInlineStatus(addUserStatus, error.message || "Unable to create user.", "error");
            } finally {
                saveButton.disabled = false;
            }
        });
    }

    function showSettings() {
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");

        clustersPage.classList.add("hidden");
        logsPage.classList.add("hidden");
        recommendationsPage.classList.add("hidden");
        historyPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");
        settingsPage.classList.remove("hidden");
        secondaryTitle.textContent = "Settings";
        remediationPage.classList.add("hidden");

        closeSamOverlays();

        const user = window.KubeAuth.getUser();
        const isAdmin = user?.role === "admin";
        if (addUserButton) addUserButton.classList.toggle("hidden", !isAdmin);

        if (isAdmin) {
            loadRegisteredUsers();
        } else {
            cachedAdminUsers = [];
            renderSamKpis();
            if (usersTableBody) usersTableBody.replaceChildren();
            if (usersStatus) {
                usersStatus.textContent = "Administrator access is required to manage users.";
            }
        }
    }

    // ==========================================
    // MASTER LLM CONFIGURATION
    // ==========================================

    function configureLLMConfigAccess() {
        const user = window.KubeAuth.getUser();
        const isAdmin = user?.role === "admin";

        llmConfigNavItem?.classList.toggle("hidden", !isAdmin);

        if (!isAdmin) {
            llmConfigPage?.classList.add("hidden");
        }

        return isAdmin;
    }

    function configureRagConfigAccess() {
        const user = window.KubeAuth.getUser();
        const isAdmin = user?.role === "admin";
        ragConfigNavBtn?.classList.toggle("hidden", !isAdmin);
        if (!isAdmin) {
            ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");
        }
        return isAdmin;
    }

    function showIncidents() {
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");

        clustersPage.classList.add("hidden");
        logsPage.classList.add("hidden");
        recommendationsPage.classList.add("hidden");
        historyPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        settingsPage.classList.add("hidden");
        remediationPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");

        incidentsPage?.classList.remove("hidden");
        secondaryTitle.textContent = "Incident Intelligence";

        if (incidentsContainer && window.KubeIncidentsPanel && typeof window.KubeIncidentsPanel.loadIncidentsPage === "function") {
            window.KubeIncidentsPanel.loadIncidentsPage(incidentsContainer);
        }
    }

    function showRagConfig() {
        if (!configureRagConfigAccess()) {
            showOverview();
            return;
        }
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");

        clustersPage.classList.add("hidden");
        logsPage.classList.add("hidden");
        recommendationsPage.classList.add("hidden");
        historyPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        settingsPage.classList.add("hidden");
        remediationPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");

        incidentsPage?.classList.add("hidden");
        ragConfigPage?.classList.remove("hidden");
        secondaryTitle.textContent = "RAG Knowledge";

        if (ragAdminContainer) {
            ragAdminContainer.hidden = false;
            if (window.KubeRAGPanel && typeof window.KubeRAGPanel.renderAdminRagPage === "function") {
                window.KubeRAGPanel.renderAdminRagPage(ragAdminContainer);
            }
        }
    }

    function showLLMConfig() {
        if (!configureLLMConfigAccess()) {
            showOverview();
            return;
        }

        // Cancel pending RAG requests when switching to LLM Configuration.
        window.KubeRAGPanel?.cancelAdminRagRender?.();

        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");

        clustersPage.classList.add("hidden");
        logsPage.classList.add("hidden");
        recommendationsPage.classList.add("hidden");
        historyPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        settingsPage.classList.add("hidden");
        remediationPage.classList.add("hidden");
        incidentsPage?.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");

        llmConfigPage.classList.remove("hidden");
        secondaryTitle.textContent = "LLM Configuration";

        loadLLMConfig();
    }

    function setLLMConfigMessage(message, isError = false) {
        const element = document.getElementById("llmConfigMessage");

        if (!element) return;

        element.textContent = message;
        element.classList.toggle("error", isError);
    }

    function renderActiveLLMConfig(config) {
        document.getElementById("activeLlmProvider").textContent =
            config.provider || "Not configured";

        document.getElementById("activeLlmModel").textContent =
            config.model || "Not configured";

        document.getElementById("activeLlmBaseUrl").textContent =
            config.base_url || "Default provider endpoint";

        document.getElementById("activeLlmTemperature").textContent =
            config.temperature ?? "-";

        document.getElementById("activeLlmUpdated").textContent =
            config.updated_at
                ? new Date(config.updated_at).toLocaleString()
                : "-";

        document.getElementById("llmConfigStatus").textContent =
            config.configured === false
                ? "Not configured"
                : "Configuration saved";
    }

    async function loadLLMConfig() {
        if (!configureLLMConfigAccess()) return;

        setLLMConfigMessage("Loading LLM configuration...");

        try {
            const response = await window.KubeAuth.apiFetch(
                "/api/llm/config"
            );

            const data = await response.json().catch(() => ({}));

            if (!response.ok) {
                throw new Error(
                    data.detail || `Unable to load configuration (HTTP ${response.status}).`
                );
            }

            const config = data.config || data;

            document.getElementById("llmProvider").value =
                config.provider || "";

            document.getElementById("llmModel").value =
                config.model || "";

            // Never populate or display the saved API token.
            document.getElementById("llmApiToken").value = "";

            document.getElementById("llmBaseUrl").value =
                config.base_url || "";

            document.getElementById("llmAuthHeader").value =
                config.auth_header || "Authorization: Bearer";

            const temperature = Number(config.temperature ?? 0.1);

            document.getElementById("llmTemperature").value =
                temperature;

            document.getElementById("llmTemperatureValue").textContent =
                temperature.toFixed(1);

            renderActiveLLMConfig(config);

            setLLMConfigMessage(
                config.configured === false
                    ? "No active LLM configuration found."
                    : "Configuration loaded successfully."
            );

        } catch (error) {
            console.error("Failed to load LLM configuration:", error);
            setLLMConfigMessage(error.message, true);
        }
    }

    // Update temperature display.
    document.getElementById("llmTemperature")
        ?.addEventListener("input", event => {
            document.getElementById("llmTemperatureValue").textContent =
                Number(event.target.value).toFixed(1);
        });

    // Test the currently saved LLM connection.
    document.getElementById("testLlmConnectionBtn")
        ?.addEventListener("click", async () => {
            if (!configureLLMConfigAccess()) return;

            const button = document.getElementById("testLlmConnectionBtn");

            button.disabled = true;
            button.textContent = "Testing...";
            setLLMConfigMessage("Testing the active LLM connection...");

            try {
                const response = await window.KubeAuth.apiFetch(
                    "/api/llm/test",
                    { method: "POST" }
                );

                const result = await response.json().catch(() => ({}));

                if (!response.ok) {
                    throw new Error(
                        result.detail ||
                        `Connection test failed (HTTP ${response.status}).`
                    );
                }

                setLLMConfigMessage(
                    result.message || "LLM connection successful."
                );

            } catch (error) {
                console.error("LLM connection test failed:", error);
                setLLMConfigMessage(error.message, true);

            } finally {
                button.disabled = false;
                button.textContent = "Test Connection";
            }
        });

    // Edit Master LLM configuration (focus form while preserving existing key if blank).
    document.getElementById("editLlmConfigBtn")
        ?.addEventListener("click", () => {
            if (!configureLLMConfigAccess()) return;
            const providerInput = document.getElementById("llmProvider");
            const tokenInput = document.getElementById("llmApiToken");
            if (tokenInput) tokenInput.value = "";
            if (providerInput) {
                providerInput.scrollIntoView({ behavior: "smooth", block: "center" });
                providerInput.focus();
            }
            setLLMConfigMessage(
                "Editing active configuration. Leave API token blank to keep the saved key, then click Save Configuration."
            );
        });

    // Delete the active Master LLM configuration.
    document.getElementById("deleteLlmConfigBtn")
        ?.addEventListener("click", async () => {
            if (!configureLLMConfigAccess()) return;
            if (!window.confirm("Delete the active Master LLM configuration?")) return;

            const button = document.getElementById("deleteLlmConfigBtn");
            button.disabled = true;
            button.textContent = "Deleting...";
            setLLMConfigMessage("Deleting Master LLM configuration...");

            try {
                const response = await window.KubeAuth.apiFetch(
                    "/api/llm/config",
                    { method: "DELETE" }
                );
                const result = await response.json().catch(() => ({}));
                if (!response.ok) {
                    throw new Error(
                        result.detail || `Delete failed (HTTP ${response.status}).`
                    );
                }
                const form = document.getElementById("llmConfigForm");
                if (form) form.reset();
                const tempValue = document.getElementById("llmTemperatureValue");
                if (tempValue) tempValue.textContent = "0.1";
                renderActiveLLMConfig({ configured: false });
                setLLMConfigMessage(
                    result.message || "Master LLM configuration deleted successfully."
                );
            } catch (error) {
                console.error("LLM config delete failed:", error);
                setLLMConfigMessage(error.message, true);
            } finally {
                button.disabled = false;
                button.textContent = "Delete Configuration";
            }
        });

    // Save Master LLM configuration.
    document.getElementById("llmConfigForm")
        ?.addEventListener("submit", async event => {
            event.preventDefault();

            if (!configureLLMConfigAccess()) return;

            const saveButton = document.getElementById("saveLlmConfigBtn");

            const payload = {
                provider: document.getElementById("llmProvider").value,
                model: document.getElementById("llmModel").value.trim(),
                base_url: document.getElementById("llmBaseUrl").value.trim(),
                auth_header: document.getElementById("llmAuthHeader").value.trim(),
                temperature: Number(
                    document.getElementById("llmTemperature").value
                )
            };

            const apiToken =
                document.getElementById("llmApiToken").value;

            // Only send a token when the administrator enters a new one.
            if (apiToken) {
                payload.api_token = apiToken;
            }

            if (!payload.provider || !payload.model) {
                setLLMConfigMessage(
                    "Provider and model name are required.",
                    true
                );
                return;
            }

            saveButton.disabled = true;
            saveButton.textContent = "Saving...";
            setLLMConfigMessage("Saving LLM configuration...");

            try {
                const response = await window.KubeAuth.apiFetch(
                    "/api/llm/config",
                    {
                        method: "PUT",
                        headers: {
                            "Content-Type": "application/json"
                        },
                        body: JSON.stringify(payload)
                    }
                );

                const result = await response.json().catch(() => ({}));

                if (!response.ok) {
                    throw new Error(
                        result.detail ||
                        `Failed to save configuration (HTTP ${response.status}).`
                    );
                }

                document.getElementById("llmApiToken").value = "";

                const config = result.config || result;

                renderActiveLLMConfig({
                    ...payload,
                    ...config
                });

                setLLMConfigMessage(
                    result.message || "LLM configuration saved successfully."
                );

            } catch (error) {
                console.error("Failed to save LLM configuration:", error);
                setLLMConfigMessage(error.message, true);

            } finally {
                saveButton.disabled = false;
                saveButton.textContent = "Save Configuration";
            }
        });

    // Configure administrator-only navigation.
    configureLLMConfigAccess();
    configureRagConfigAccess();


    function renderHistory() {
        if (!historyList || !historySearch) return;

        const searchTerm = historySearch.value.trim().toLowerCase();

        const filteredHistory = investigationHistory.filter(item => {
            return (
                (item.question || "").toLowerCase().includes(searchTerm) ||
                (item.response || "").toLowerCase().includes(searchTerm) ||
                (item.route || "").toLowerCase().includes(searchTerm) ||
                (item.namespace || "").toLowerCase().includes(searchTerm)
            );
        });

        historyList.replaceChildren();

        if (filteredHistory.length === 0) {
            const emptyMessage = document.createElement("p");

            emptyMessage.textContent = investigationHistory.length
                ? "No investigations match your search."
                : "No investigation history found yet.";

            historyList.appendChild(emptyMessage);
            return;
        }

        filteredHistory.forEach(item => {
            const card = document.createElement("article");
            card.className = "history-card";

            const question = document.createElement("h3");
            question.className = "history-question";
            question.textContent = item.question || "Untitled investigation";

            const timestamp = document.createElement("p");
            timestamp.className = "history-timestamp";

            const date = item.timestamp ? new Date(item.timestamp) : null;

            timestamp.textContent = date && !Number.isNaN(date.getTime())
                ? date.toLocaleString()
                : "Date unavailable";

            const metadata = document.createElement("p");
            metadata.className = "history-metadata";

            const details = [];

            if (item.route) details.push(`Route: ${item.route}`);
            if (item.namespace) details.push(`Namespace: ${item.namespace}`);

            metadata.textContent = details.join(" • ");

            const answer = document.createElement("p");
            answer.className = "history-response";
            answer.textContent = item.response || "No response recorded.";

            const toggleButton = document.createElement("button");
            toggleButton.type = "button";
            toggleButton.className = "history-toggle";
            toggleButton.textContent = "View response";

            const answerContainer = document.createElement("div");
            answerContainer.className = "history-answer hidden";
            answerContainer.appendChild(answer);

            if (Array.isArray(item.sources) && item.sources.length > 0) {
                const sourcesHeading = document.createElement("h4");
                sourcesHeading.textContent = "Sources";

                const sourcesList = document.createElement("ul");

                item.sources.forEach(source => {
                    const li = document.createElement("li");
                    li.textContent = typeof source === "string"
                        ? source
                        : JSON.stringify(source);

                    sourcesList.appendChild(li);
                });

                answerContainer.append(sourcesHeading, sourcesList);
            }

            toggleButton.addEventListener("click", () => {
                const isHidden = answerContainer.classList.toggle("hidden");

                toggleButton.textContent = isHidden
                    ? "View response"
                    : "Hide response";
            });

            card.append(
                question,
                timestamp,
                metadata,
                toggleButton,
                answerContainer
            );

            historyList.appendChild(card);
        });
    }

    async function loadInvestigationHistory() {
        if (!historyList || !historyStatus) return;

        if (refreshHistoryButton) {
            refreshHistoryButton.disabled = true;
            refreshHistoryButton.textContent = "Loading...";
        }

        historyStatus.textContent = "Loading investigation history...";
        const reqSeq = getActiveClusterSeq();

        try {
            const response = await window.KubeAuth.apiFetch(withClusterQuery("/api/history"));
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                let message = "Unable to load investigation history.";

                try {
                    const errorData = await response.json();
                    if (reqSeq !== getActiveClusterSeq()) return;
                    message = errorData.detail || message;
                } catch {
                    // Keep the default error message.
                }

                throw new Error(message);
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!Array.isArray(data.history)) {
                throw new Error("Unexpected response from the History API.");
            }

            investigationHistory = data.history;

            historyStatus.textContent =
                `${investigationHistory.length} investigation(s) loaded.`;

            renderHistory();

        } catch (error) {
            if (reqSeq !== getActiveClusterSeq()) return;
            console.error("Failed to load investigation history:", error);

            historyStatus.textContent =
                error.message || "Unable to load investigation history.";

            historyList.replaceChildren();

            const errorMessage = document.createElement("p");
            errorMessage.textContent =
                "Please check your session and try refreshing.";

            historyList.appendChild(errorMessage);

        } finally {
            if (reqSeq === getActiveClusterSeq() && refreshHistoryButton) {
                refreshHistoryButton.disabled = false;
                refreshHistoryButton.textContent = "↻ Refresh";
            }
        }
    }
    if (refreshHistoryButton) {
        refreshHistoryButton.addEventListener(
            "click",
            loadInvestigationHistory
        );
    }

    if (historySearch) {
        historySearch.addEventListener("input", renderHistory);
    }

    function showRecommendations() {
        historyPage.classList.add("hidden");
        remediationPage.classList.add("hidden");

        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");

        clustersPage.classList.add("hidden");
        logsPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");

        recommendationsPage.classList.remove("hidden");
        settingsPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");

        loadRecommendations();
    }
    
    document.getElementById("refreshRecommendations")
        .addEventListener("click", loadRecommendations);

    document.getElementById("recommendationSeverity")
        .addEventListener("change", loadRecommendations);

    document.getElementById("recommendationNamespace")
        .addEventListener("change", loadRecommendations);

    document.getElementById("recommendationsList")
        .addEventListener("click", async event => {
            const button = event.target.closest(
                ".copy-recommendation-command"
            );

            if (!button) return;

            try {
                await navigator.clipboard.writeText(
                    button.dataset.command
                );
                button.textContent = "Copied!";
                setTimeout(() => {
                    button.textContent = "Copy";
                }, 1500);
            } catch (error) {
                console.error("Could not copy command:", error);
            }
        });

    function showClusters() {
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");
        clustersPage.classList.remove("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.add("hidden");
        settingsPage.classList.add("hidden");
        remediationPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");

        loadClustersPage();
    }
    
    function showQuery() {
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");
        clustersPage.classList.add("hidden");
        placeholderPage.classList.add("hidden");
        queryPage.classList.remove("hidden");
        settingsPage.classList.add("hidden");
        remediationPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");
    }

    function showPlaceholder(title) {
        dashboardView.classList.add("hidden");
        secondaryView.classList.remove("hidden");
        clustersPage.classList.add("hidden");
        placeholderPage.classList.remove("hidden");
        logsPage.classList.add("hidden");
        llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");
        settingsPage.classList.add("hidden");

        secondaryTitle.textContent = title;
    }

    backToOverview.addEventListener("click", showOverview);

    document.getElementById("backToOverviewPlaceholder")
        .addEventListener("click", showOverview);

    backToOverview.addEventListener("click", showOverview);

    // Refresh live dashboard data
    refreshButton.addEventListener("click", async () => {
        refreshButton.style.transform = "rotate(360deg)";
        refreshButton.disabled = true;

        try {
            await loadClusterOverview();
            await loadClusterMetrics();
            await loadIngresses();

            refreshButton.title =
                "Last refreshed: " +
                new Date().toLocaleTimeString();

        } catch (error) {
            console.error("Dashboard refresh failed:", error);
        } finally {
            setTimeout(() => {
                refreshButton.style.transform = "";
                refreshButton.disabled = false;
            }, 500);
        }
    });

    // Logs Explorer: time-range controls
    const logsFrom = document.getElementById("logsFrom");
    const logsTo = document.getElementById("logsTo");
    const logsRangeStatus = document.getElementById("logsRangeStatus");
    const logsRangeButtons = document.querySelectorAll(
        "#logsPage .logs-range-button"
    );

    function formatDateTimeLocal(date) {
        const pad = value => String(value).padStart(2, "0");

        return (
            `${date.getFullYear()}-${pad(date.getMonth() + 1)}-` +
            `${pad(date.getDate())}T${pad(date.getHours())}:` +
            `${pad(date.getMinutes())}:${pad(date.getSeconds())}`
        );
    }

    function setLogsTimeRange(range, updateStatus = true) {
        const durations = {
            "5m": 5,
            "15m": 15,
            "30m": 30,
            "1h": 60,
            "3h": 180,
            "6h": 360,
            "12h": 720,
            "24h": 1440
        };

        const minutes = durations[range];

        if (!minutes || !logsFrom || !logsTo) {
            return;
        }

        const end = new Date();
        const start = new Date(end.getTime() - minutes * 60 * 1000);

        logsFrom.value = formatDateTimeLocal(start);
        logsTo.value = formatDateTimeLocal(end);

        logsRangeButtons.forEach(button => {
            const active = button.dataset.range === range;

            button.classList.toggle("active", active);
            button.setAttribute("aria-pressed", String(active));
        });

        if (updateStatus && logsRangeStatus) {
            logsRangeStatus.textContent =
                `Selected range: last ${range}. Apply the range to query logs.`;
        }
    }

    // Quick-range buttons
    logsRangeButtons.forEach(button => {
        button.setAttribute(
            "aria-pressed",
            String(button.classList.contains("active"))
        );

        button.addEventListener("click", () => {
            setLogsTimeRange(button.dataset.range);
        });
    });

    // Initialize the default range to the last hour.
    setLogsTimeRange("1h");

    function updateLogsRefreshStatus(status, refreshedAt = false) {
        const liveStatus = document.getElementById("logsLiveStatus");
        const lastRefreshed = document.getElementById("logsLastRefreshed");

        if (liveStatus) {
            liveStatus.textContent = status;
        }

        if (refreshedAt && lastRefreshed) {
            lastRefreshed.textContent =
                `Last refreshed: ${new Date().toLocaleString()}`;
        }
    }
    // ==========================================
    // LOGS EXPLORER: FETCH, FILTER, AND DISPLAY
    // ==========================================
    const logsRefreshButton = document.getElementById("logsRefreshButton");
    const logsApplyRange = document.getElementById("logsApplyRange");
    const logsTableBody = document.getElementById("logsTableBody");
    const logsTableContainer = document.getElementById("logsTableContainer");
    const logsEntryCount = document.getElementById("logsEntryCount");
    const logsLoading = document.getElementById("logsLoading");
    const logsError = document.getElementById("logsError");
    const logsEmpty = document.getElementById("logsEmpty");
    const logsSearch = document.getElementById("logsSearch");
    const logsLevel = document.getElementById("logsLevel");
    const logsDownloadButton = document.getElementById("logsDownloadButton");
    const logsAutoRefresh = document.getElementById("logsAutoRefresh");
    const logsRefreshInterval = document.getElementById("logsRefreshInterval");

    let fetchedLogEntries = [];
    let logsAutoRefreshTimer = null;
    let logsRequestInProgress = false;

    function setLogsMessage(element, message, visible) {
        if (!element) return;
        element.textContent = message;
        element.classList.toggle("hidden", !visible);
    }

    function parseLogEntries(rawLogs) {
        const text = String(rawLogs || "");
        const marker = "\nLogs:";
        const markerIndex = text.indexOf(marker);

        // Remove the MCP tool's metadata header when present.
        const body = markerIndex >= 0
            ? text.slice(markerIndex + marker.length)
            : text;

        return body
            .split(/\r?\n/)
            .filter(line => line.trim().length > 0)
            .map(line => {
                const match = line.match(
                    /^(\d{4}-\d{2}-\d{2}T\S+)\s+(.*)$/
                );

                const timestamp = match ? match[1] : "";
                const message = match ? match[2] : line;
                const levelMatch = message.match(
                    /\b(CRITICAL|FATAL|ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b/i
                );

                let level = levelMatch
                    ? levelMatch[1].toUpperCase()
                    : "OTHER";

                if (level === "WARNING") level = "WARN";

                return { timestamp, level, message };
            });
    }

    function renderLogs() {
        if (!logsTableBody) return;

        const searchTerm = (logsSearch?.value || "").trim().toLowerCase();
        const selectedLevel = (logsLevel?.value || "all").toLowerCase();

        const filteredLogs = fetchedLogEntries.filter(entry => {
            const matchesSearch =
                !searchTerm ||
                `${entry.timestamp} ${entry.level} ${entry.message}`
                    .toLowerCase()
                    .includes(searchTerm);

            const matchesLevel =
                selectedLevel === "all" ||
                entry.level.toLowerCase() === selectedLevel;

            return matchesSearch && matchesLevel;
        });

        logsTableBody.replaceChildren();

        filteredLogs.forEach(entry => {
            const row = document.createElement("tr");

            const timestampCell = document.createElement("td");
            timestampCell.textContent = entry.timestamp || "—";

            const levelCell = document.createElement("td");
            levelCell.textContent = entry.level;
            levelCell.className = `log-level-${entry.level.toLowerCase()}`;

            const messageCell = document.createElement("td");
            messageCell.textContent = entry.message;

            row.append(timestampCell, levelCell, messageCell);
            logsTableBody.appendChild(row);
        });

        if (logsEntryCount) {
            logsEntryCount.textContent =
                `${filteredLogs.length} of ${fetchedLogEntries.length} log entries`;
        }

        logsTableContainer?.classList.toggle(
            "hidden",
            filteredLogs.length === 0
        );

        setLogsMessage(
            logsEmpty,
            fetchedLogEntries.length === 0
                ? "No log entries returned for this pod and time range."
                : "No logs match the current search or level filter.",
            filteredLogs.length === 0
        );
    }

    async function loadLogs() {
        if (logsRequestInProgress) return;

        const namespace = logsNamespace?.value;
        const podName = logsPod?.value;

        if (!namespace || !podName) {
            fetchedLogEntries = [];
            renderLogs();
            setLogsMessage(
                logsError,
                "Select a namespace and pod before loading logs.",
                true
            );
            return;
        }

        const startValue = logsFrom?.value;
        const endValue = logsTo?.value;

        if (!startValue || !endValue) {
            setLogsMessage(
                logsError,
                "Select both the start and end times.",
                true
            );
            return;
        }

        const startDate = new Date(startValue);
        const endDate = new Date(endValue);

        if (
            Number.isNaN(startDate.getTime()) ||
            Number.isNaN(endDate.getTime()) ||
            startDate > endDate
        ) {
            setLogsMessage(
                logsError,
                "Enter a valid time range where From is earlier than To.",
                true
            );
            return;
        }

        const params = new URLSearchParams({
            pod_name: podName,
            namespace,
            start_time: startDate.toISOString(),
            end_time: endDate.toISOString()
        });

        if (logsContainer?.value) {
            params.set("container", logsContainer.value);
        }

        const reqSeq = getActiveClusterSeq();
        logsRequestInProgress = true;
        if (logsRefreshButton) logsRefreshButton.disabled = true;
        updateLogsRefreshStatus("Refreshing");

        setLogsMessage(logsError, "", false);
        setLogsMessage(logsEmpty, "", false);
        setLogsMessage(logsLoading, "Loading Kubernetes logs...", true);

        try {
            const response = await window.KubeAuth.apiFetch(
                withClusterQuery(`/api/cluster/logs?${params.toString()}`)
            );
            if (reqSeq !== getActiveClusterSeq()) return;

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({}));
                if (reqSeq !== getActiveClusterSeq()) return;
                throw new Error(
                    errorData.detail || `Log request failed (${response.status}).`
                );
            }

            const data = await response.json();
            if (reqSeq !== getActiveClusterSeq()) return;
            fetchedLogEntries = parseLogEntries(data.logs);

            renderLogs();
            updateLogsRefreshStatus("Live", true);

            if (logsRangeStatus) {
                logsRangeStatus.textContent =
                    `Loaded ${fetchedLogEntries.length} log entries for ${podName}.`;
            }
        } catch (error) {
            if (reqSeq !== getActiveClusterSeq()) return;
            console.error("Failed to load Kubernetes logs:", error);
            updateLogsRefreshStatus("Refresh failed");
            setLogsMessage(
                logsError,
                error.message || "Unable to load Kubernetes logs.",
                true
            );
        } finally {
            logsRequestInProgress = false;
            if (logsRefreshButton) logsRefreshButton.disabled = false;
            setLogsMessage(logsLoading, "", false);
        }
    }

    // Refresh and apply selected time range.
    logsRefreshButton?.addEventListener("click", loadLogs);
    logsApplyRange?.addEventListener("click", loadLogs);

    // Re-render locally when search or level filters change.
    logsSearch?.addEventListener("input", renderLogs);
    logsLevel?.addEventListener("change", renderLogs);

    // Clear stale entries when the selected pod or namespace changes.
    function clearDisplayedLogs() {
        fetchedLogEntries = [];
        if (logsTableBody) logsTableBody.replaceChildren();
        if (logsEntryCount) logsEntryCount.textContent = "No logs loaded";

        logsTableContainer?.classList.add("hidden");
        setLogsMessage(logsError, "", false);
        setLogsMessage(logsLoading, "", false);
        setLogsMessage(
            logsEmpty,
            "Select a namespace and pod, then apply a time range to load logs.",
            true
        );
    }

    logsNamespace?.addEventListener("change", clearDisplayedLogs);
    logsPod?.addEventListener("change", clearDisplayedLogs);
    logsContainer?.addEventListener("change", clearDisplayedLogs);

    // Automatically refresh at the selected interval.
    function configureLogsAutoRefresh() {
        if (logsAutoRefreshTimer !== null) {
            clearInterval(logsAutoRefreshTimer);
            logsAutoRefreshTimer = null;
        }

        if (logsAutoRefresh?.checked) {
            const seconds = Math.max(
                5,
                Number(logsRefreshInterval?.value || 10)
            );

            logsAutoRefreshTimer = setInterval(loadLogs, seconds * 1000);
        }
    }

    logsAutoRefresh?.addEventListener("change", configureLogsAutoRefresh);
    logsRefreshInterval?.addEventListener("change", configureLogsAutoRefresh);

    // Download the currently filtered entries.
    logsDownloadButton?.addEventListener("click", () => {
        const searchTerm = (logsSearch?.value || "").trim().toLowerCase();
        const selectedLevel = (logsLevel?.value || "all").toLowerCase();

        const entries = fetchedLogEntries.filter(entry => {
            const matchesSearch =
                !searchTerm ||
                `${entry.timestamp} ${entry.level} ${entry.message}`
                    .toLowerCase()
                    .includes(searchTerm);

            const matchesLevel =
                selectedLevel === "all" ||
                entry.level.toLowerCase() === selectedLevel;

            return matchesSearch && matchesLevel;
        });

        if (entries.length === 0) {
            setLogsMessage(
                logsError,
                "There are no log entries to download.",
                true
            );
            return;
        }

        const content = entries.map(entry =>
            `${entry.timestamp || "—"} [${entry.level}] ${entry.message}`
        ).join("\n");

        const blob = new Blob([content], {
            type: "text/plain;charset=utf-8"
        });

        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "kube-insightai-pod-logs.txt";
        link.click();
        URL.revokeObjectURL(url);
    });

        // ==========================================
        // AI ASSISTANT INTEGRATION
        // ==========================================
        function appendAssistantMessage(sender, text) {
                const message = document.createElement("div");

                message.className =
                        sender === "user"
                                ? "assistant-message assistant-user-message"
                                : "assistant-message assistant-bot-message";

                if (sender === "user") {
                        // Display user messages as plain text
                        message.textContent = text;
                } else {
                        // Render AI responses as sanitized Markdown
                        if (typeof marked !== "undefined" && typeof DOMPurify !== "undefined") {
                                message.innerHTML = DOMPurify.sanitize(marked.parse(text));
                        } else {
                                // Fallback if the libraries are unavailable
                                message.textContent = text;
                                console.warn("Markdown libraries are not available.");
                        }

                        // Copy button
                        const copyButton = document.createElement("button");

                        copyButton.className = "assistant-copy-button";
                        copyButton.type = "button";
                        copyButton.innerHTML = "📋 Copy";

                        copyButton.addEventListener("click", async () => {
                                try {
                                        if (navigator.clipboard && window.isSecureContext) {
                                                await navigator.clipboard.writeText(text);
                                        } else {
                                                const textArea = document.createElement("textarea");

                                                textArea.value = text;
                                                textArea.style.position = "fixed";
                                                textArea.style.left = "-9999px";
                                                textArea.style.top = "0";

                                                document.body.appendChild(textArea);

                                                textArea.focus();
                                                textArea.select();

                                                const copied = document.execCommand("copy");

                                                document.body.removeChild(textArea);

                                                if (!copied) {
                                                        throw new Error("Fallback copy command failed");
                                                }
                                        }

                                        copyButton.innerHTML = "✓ Copied";

                                        setTimeout(() => {
                                                copyButton.innerHTML = "📋 Copy";
                                        }, 2000);

                                } catch (error) {
                                        console.error("Failed to copy response:", error);
                                        copyButton.innerHTML = "⚠ Copy failed";

                                        setTimeout(() => {
                                                copyButton.innerHTML = "📋 Copy";
                                        }, 2000);
                                }
                        });
                        message.appendChild(copyButton);
                }

                assistantMessages.appendChild(message);
                assistantMessages.scrollTop = assistantMessages.scrollHeight;
        }

        function showTypingIndicator() {
                const typingMessage = document.createElement("div");

                typingMessage.id = "typingIndicator";
                typingMessage.className = "assistant-message assistant-bot-message";
                typingMessage.textContent = "Kube-InsightAI is thinking...";

                assistantMessages.appendChild(typingMessage);
                assistantMessages.scrollTop = assistantMessages.scrollHeight;
        }

        function removeTypingIndicator() {
                const typingIndicator = document.getElementById("typingIndicator");

                if (typingIndicator) {
                        typingIndicator.remove();
                }
        }

        async function fetchBotReply(userMessage, requestContext = {}) {
                const reqClusterId = requestContext.clusterId || getActiveClusterId();
                const reqClusterSeq = requestContext.clusterSeq ?? getActiveClusterSeq();
                const reqSeq = requestContext.requestSeq ?? assistantSidebarRequestSeq;
                const isCurrentSidebarReply = () => (
                        reqSeq === assistantSidebarRequestSeq &&
                        reqClusterSeq === getActiveClusterSeq() &&
                        reqClusterId === getActiveClusterId()
                );

                try {
                        const response = await window.KubeAuth.apiFetch(API_URL, {
                                method: "POST",
                                headers: {
                                        "Content-Type": "application/json"
                                },
                                body: JSON.stringify({
                                        message: userMessage,
                                        cluster_id: reqClusterId
                                })
                        });

                        if (!isCurrentSidebarReply()) {
                                return { stale: true };
                        }

                        if (!response.ok) {
                                let errorMessage = "Backend request failed.";

                                try {
                                        const errorData = await response.json();
                                        if (!isCurrentSidebarReply()) {
                                                return { stale: true };
                                        }

                                        errorMessage =
                                                errorData.detail ||
                                                errorData.error ||
                                                errorMessage;
                                } catch {
                                        if (!isCurrentSidebarReply()) {
                                                return { stale: true };
                                        }
                                        // Ignore JSON parsing errors
                                }

                                throw new Error(errorMessage);
                        }

                        const data = await response.json();

                        if (!isCurrentSidebarReply()) {
                                return { stale: true };
                        }

                        if (!data.response) {
                                throw new Error("Backend returned an empty response.");
                        }

                        return data;

                } catch (error) {
                        if (!isCurrentSidebarReply()) {
                                return { stale: true };
                        }
                        console.error("Kube-InsightAI API Error:", error);
                        return { response: `Error: ${error.message}`, error: error.message };
                }
        }

        // Assistant form submission
        assistantForm.addEventListener("submit", async event => {
                event.preventDefault();

                const message = assistantInput.value.trim();

                if (!message || assistantSendButton.disabled) {
                        return;
                }

                const reqClusterId = getActiveClusterId();
                const reqClusterSeq = getActiveClusterSeq();
                const reqSeq = ++assistantSidebarRequestSeq;
                const isCurrentSidebarSubmit = () => (
                        reqSeq === assistantSidebarRequestSeq &&
                        reqClusterSeq === getActiveClusterSeq() &&
                        reqClusterId === getActiveClusterId()
                );

                appendAssistantMessage("user", message);

                assistantInput.value = "";
                assistantInput.disabled = true;
                assistantSendButton.disabled = true;

                showTypingIndicator();

                const botPayload = await fetchBotReply(message, {
                        clusterId: reqClusterId,
                        clusterSeq: reqClusterSeq,
                        requestSeq: reqSeq
                });

                if (!isCurrentSidebarSubmit() || (botPayload && botPayload.stale)) {
                        return;
                }

                removeTypingIndicator();
                const botText = (botPayload && typeof botPayload === "object")
                        ? (botPayload.response || "No response received.")
                        : String(botPayload || "");
                appendAssistantMessage("bot", botText);
                if (
                        botPayload &&
                        typeof botPayload === "object" &&
                        window.KubeInvestigationView &&
                        (botPayload.timeline || botPayload.evidence_explorer || botPayload.explainable_rca || botPayload.investigation_trace)
                ) {
                        const det = document.createElement("details");
                        det.className = "inv-details";
                        const sum = document.createElement("summary");
                        sum.textContent = "View investigation timeline, evidence & RCA";
                        const mount = document.createElement("div");
                        det.appendChild(sum);
                        det.appendChild(mount);
                        window.KubeInvestigationView.renderInvestigationExperience(mount, botPayload, {
                                clusterId: reqClusterId,
                                renderAnswer: false
                        });
                        if (assistantMessages) {
                                assistantMessages.appendChild(det);
                        }
                }

                if (reqSeq === assistantSidebarRequestSeq) {
                        assistantInput.disabled = false;
                        assistantSendButton.disabled = false;
                        assistantInput.focus();
                }
        });

        // Quick actions → real AI assistant
        document.querySelectorAll("[data-assistant-query]").forEach(button => {
                button.addEventListener("click", async () => {
                        const query = button.dataset.assistantQuery;

                        openAssistantPopup();
                        assistantInput.value = query;

                        // Automatically submit the quick action
                        assistantForm.requestSubmit();
                });
        });

        // Load Kubernetes namespaces
        async function loadClustersNamespaces(requestContext = {}) {
            if (!clustersNamespaceSelector) return false;

            const reqClusterId = requestContext.clusterId || getActiveClusterId();
            const reqClusterSeq = requestContext.clusterSeq ?? getActiveClusterSeq();
            const reqSeq = ++clustersNamespacesRequestSeq;
            const isCurrentNamespacesRequest = () => (
                reqSeq === clustersNamespacesRequestSeq &&
                reqClusterSeq === getActiveClusterSeq() &&
                reqClusterId === getActiveClusterId()
            );

            try {
                clustersNamespaceSelector.innerHTML =
                    `<option value="">Loading namespaces...</option>`;

                const response = await window.KubeAuth.apiFetch(
                    withClusterQuery("/api/cluster/namespaces", reqClusterId)
                );

                if (!isCurrentNamespacesRequest()) {
                    return false;
                }

                if (!response.ok) {
                    throw new Error("Failed to load namespaces.");
                }

                const data = await response.json();

                if (!isCurrentNamespacesRequest()) {
                    return false;
                }

                const namespaces = data.namespaces || [];

                clustersNamespaceSelector.innerHTML = "";

                if (namespaces.length === 0) {
                    clustersNamespaceSelector.innerHTML =
                        `<option value="">No namespaces found</option>`;
                    return true;
                }

                namespaces.forEach(namespace => {
                    const option = document.createElement("option");
                    option.value = namespace.name;
                    option.textContent = namespace.name;
                    clustersNamespaceSelector.appendChild(option);
                });

                // Prefer the namespace already used by the dashboard.
                const preferredNamespace = namespaceSelector?.value;

                if (
                    preferredNamespace &&
                    namespaces.some(ns => ns.name === preferredNamespace)
                ) {
                    clustersNamespaceSelector.value = preferredNamespace;
                } else {
                    clustersNamespaceSelector.value = namespaces[0].name;
                }

                return true;

            } catch (error) {
                if (!isCurrentNamespacesRequest()) {
                    return false;
                }

                console.error("Failed to load Clusters namespaces:", error);

                clustersNamespaceSelector.innerHTML =
                    `<option value="">Failed to load namespaces</option>`;

                clustersStatus.textContent =
                    "Unable to load namespaces. Check the API and try again.";

                return false;
            }
        }
        
        // render Clusters Pods
        function renderClustersPods(pods) {
            if (!pods.length || pods.every(p => p.error)) {
                clustersPodsTable.innerHTML =
                    `<tr><td colspan="4">No pods found.</td></tr>`;
                return;
            }

            clustersPodsTable.innerHTML = pods.map(pod => {
                const restarts = (pod.containers || []).reduce(
                    (total, container) => total + (container.restart_count || 0),
                    0
                );

                const ready = `${pod.ready_containers || 0}/${pod.total_containers || 0}`;

                return `
                    <tr>
                        <td>${escapeHTML(pod.name || "Unknown")}</td>
                        <td>${escapeHTML(pod.status || "Unknown")}</td>
                        <td>${ready}</td>
                        <td>${restarts}</td>
                    </tr>
                `;
            }).join("");
        }

        function renderClustersDeployments(deployments) {
            if (!deployments.length || deployments.every(d => d.error)) {
                clustersDeploymentsTable.innerHTML =
                    `<tr><td colspan="3">No deployments found.</td></tr>`;
                return;
            }

            clustersDeploymentsTable.innerHTML = deployments.map(deployment => `
                <tr>
                    <td>${escapeHTML(deployment.name || "Unknown")}</td>
                    <td>${deployment.ready_replicas ?? 0}</td>
                    <td>${deployment.desired_replicas ?? 0}</td>
                </tr>
            `).join("");
        }

        function renderClustersServices(services) {
            if (!services.length || services.every(s => s.error)) {
                clustersServicesTable.innerHTML =
                    `<tr><td colspan="3">No services found.</td></tr>`;
                return;
            }

            clustersServicesTable.innerHTML = services.map(service => `
                <tr>
                    <td>${escapeHTML(service.name || "Unknown")}</td>
                    <td>${escapeHTML(service.type || "Unknown")}</td>
                    <td>${escapeHTML(service.cluster_ip || "None")}</td>
                </tr>
            `).join("");
        }

        function escapeHTML(value) {
            return String(value).replace(/[&<>"']/g, character => ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#39;"
            })[character]);
        }

        async function loadClustersPage() {
            const reqClusterId = getActiveClusterId();
            const reqClusterSeq = getActiveClusterSeq();
            const reqSeq = ++clustersPageRequestSeq;
            let namespaceSnapshot = clustersNamespaceSelector ? (clustersNamespaceSelector.value || "") : "";
            const isCurrentClustersPage = () => (
                reqSeq === clustersPageRequestSeq &&
                reqClusterSeq === getActiveClusterSeq() &&
                reqClusterId === getActiveClusterId()
            );

            clustersStatus.textContent = "Loading Kubernetes resources...";

            clustersPodsTable.innerHTML =
                `<tr><td colspan="4">Loading pods...</td></tr>`;

            clustersDeploymentsTable.innerHTML =
                `<tr><td colspan="3">Loading deployments...</td></tr>`;

            clustersServicesTable.innerHTML =
                `<tr><td colspan="3">Loading services...</td></tr>`;

            try {
                // Load namespaces before retrieving resources.
                if (!clustersNamespaceSelector.options.length ||
                    !namespaceSnapshot) {
                    const nsLoaded = await loadClustersNamespaces({
                        clusterId: reqClusterId,
                        clusterSeq: reqClusterSeq
                    });

                    if (!isCurrentClustersPage()) {
                        return;
                    }

                    if (!nsLoaded) {
                        return;
                    }

                    namespaceSnapshot = clustersNamespaceSelector.value || "";
                }

                if (!namespaceSnapshot) {
                    throw new Error("No namespace is selected.");
                }

                const response = await window.KubeAuth.apiFetch(
                    withClusterQuery(
                        `/api/cluster/overview?namespace=${encodeURIComponent(namespaceSnapshot)}`,
                        reqClusterId
                    )
                );

                if (!isCurrentClustersPage()) {
                    return;
                }

                if (!response.ok) {
                    throw new Error("Failed to retrieve cluster resources.");
                }

                const data = await response.json();

                if (!isCurrentClustersPage()) {
                    return;
                }

                if (data.detail) {
                    throw new Error(data.detail);
                }

                const pods = data.pods || [];
                const deployments = data.deployments || [];
                const services = data.services || [];

                // Update summary counts.
                document.getElementById("clustersPodCount").textContent =
                    pods.filter(item => !item.error).length;

                document.getElementById("clustersDeploymentCount").textContent =
                    deployments.filter(item => !item.error).length;

                document.getElementById("clustersServiceCount").textContent =
                    services.filter(item => !item.error).length;

                // Render resource tables.
                renderClustersPods(pods);
                renderClustersDeployments(deployments);
                renderClustersServices(services);

                clustersStatus.textContent =
                    `Showing resources in namespace: ${namespaceSnapshot}`;

            } catch (error) {
                if (!isCurrentClustersPage()) {
                    return;
                }

                console.error("Failed to load Clusters page:", error);

                clustersStatus.textContent =
                    `Failed to load resources: ${error.message}`;

                clustersPodsTable.innerHTML =
                    `<tr><td colspan="4">Unable to load pods.</td></tr>`;

                clustersDeploymentsTable.innerHTML =
                    `<tr><td colspan="3">Unable to load deployments.</td></tr>`;

                clustersServicesTable.innerHTML =
                    `<tr><td colspan="3">Unable to load services.</td></tr>`;
            }
        }

        clustersNamespaceSelector.addEventListener("change", () => {
            loadClustersPage();
        });

        document.getElementById("refreshClusters").addEventListener("click", () => {
            loadClustersPage();
        });

    
function canManageRemediations() {
    const user = window.KubeAuth.getUser();
    const role = String(user?.role || "").toLowerCase();

    return role === "admin" || role === "approver";
}

function configureRemediationAccess() {
    const allowed = canManageRemediations();

    const tab = document.getElementById("remediationTab");
    const page = document.getElementById("remediationPage");

    tab?.classList.toggle("hidden", !allowed);

    if (!allowed) {
        page?.classList.add("hidden");
    }

    return allowed;
}

async function showRemediations() {
    if (!configureRemediationAccess()) {
        showOverview();
        return;
    }

    dashboardView.classList.add("hidden");
    secondaryView.classList.remove("hidden");

    clustersPage.classList.add("hidden");
    logsPage.classList.add("hidden");
    recommendationsPage.classList.add("hidden");
    placeholderPage.classList.add("hidden");
    queryPage.classList.add("hidden");
    settingsPage.classList.add("hidden");
    historyPage.classList.add("hidden");
    llmConfigPage.classList.add("hidden");
        ragConfigPage?.classList.add("hidden");
        incidentsPage?.classList.add("hidden");

    remediationPage.classList.remove("hidden");

    secondaryTitle.textContent = "Remediation Approvals";

    await loadRemediations();
}

async function loadRemediations() {
    const status = document.getElementById("remediationStatus");
    const list = document.getElementById("remediationList");

    if (!canManageRemediations()) {
        configureRemediationAccess();
        return;
    }

    status.textContent = "Loading remediation proposals...";
    list.replaceChildren();

    try {
        const response = await window.KubeAuth.apiFetch(
            "/api/remediation/proposals"
        );

        if (!response.ok) {
            throw new Error(`Request failed: HTTP ${response.status}`);
        }

        const proposals = await response.json();

        if (!Array.isArray(proposals) || proposals.length === 0) {
            status.textContent = "No remediation proposals found.";
            return;
        }

        status.textContent = `${proposals.length} proposal(s) found.`;

        proposals.forEach(proposal => {
            list.appendChild(createRemediationCard(proposal));
        });

    } catch (error) {
        console.error("Failed to load remediation proposals:", error);
        status.textContent =
            "Unable to load remediation proposals. Please refresh.";
    }
}

    const PHASE4_REMEDIATION_ACTIONS = new Set([
        "restart_deployment",
        "scale_deployment",
        "rollback_deployment",
        "patch_deployment"
    ]);

    function makeRemediationPill(label, variant) {
        const pill = document.createElement("span");
        pill.className = `rem-pill rem-pill--${variant}`;
        pill.textContent = label;
        return pill;
    }

    function createRemediationCard(proposal) {
        const card = document.createElement("div");
        card.className = "panel remediation-card rem-card-v2";

        const headerRow = document.createElement("div");
        headerRow.className = "rem-card-header";

        const heading = document.createElement("h3");
        heading.textContent = proposal.parent_proposal_id
            ? `Proposal #${proposal.id} (Rollback for #${proposal.parent_proposal_id})`
            : `Proposal #${proposal.id}`;

        const pills = document.createElement("div");
        pills.className = "rem-pill-group";
        const riskLevel = String(proposal.risk_level || (PHASE4_REMEDIATION_ACTIONS.has(proposal.action) ? "medium" : "critical")).toLowerCase();
        pills.appendChild(makeRemediationPill(`Risk: ${riskLevel}`, riskLevel));
        const proposalStatus = String(proposal.status || "").toLowerCase();
        pills.appendChild(makeRemediationPill(proposalStatus || "unknown", proposalStatus.replace(/[^a-z0-9_]/g, "-")));
        if (proposal.verification_status) {
            const vStatus = String(proposal.verification_status).toLowerCase();
            pills.appendChild(makeRemediationPill(`Verify: ${vStatus}`, vStatus.replace(/[^a-z0-9_]/g, "-")));
        }
        headerRow.append(heading, pills);

        const details = document.createElement("p");
        details.textContent =
            `Action: ${proposal.action} | Cluster: ${proposal.cluster_id || "local"} | Namespace: ${proposal.namespace || "N/A"}`;

        const resource = document.createElement("p");
        resource.textContent =
            `Resource: ${proposal.resource_kind || "Deployment"} / ${proposal.resource_name || proposal.deployment || "N/A"}`;

        const reason = document.createElement("p");
        reason.textContent = `Reason: ${proposal.reason || "Not provided"}`;

        const requester = document.createElement("p");
        requester.textContent =
            `Requested by: ${proposal.requested_by || "Unknown"} | Execution: ${proposal.execution_status || "not_started"}`;

        const approvals = document.createElement("p");
        approvals.className = "rem-meta-line";
        const stageParts = [];
        stageParts.push(`Approvals: ${proposal.approvals_count || 0}`);
        if (proposal.first_approved_by) stageParts.push(`1st: ${proposal.first_approved_by}`);
        if (proposal.second_approved_by) stageParts.push(`2nd: ${proposal.second_approved_by}`);
        if (proposal.expires_at) stageParts.push(`Expires: ${proposal.expires_at}`);
        approvals.textContent = stageParts.join(" | ");

        card.append(headerRow, details, resource, reason, requester, approvals);

        if (proposal.action_params && Object.keys(proposal.action_params).length > 0) {
            const paramsBox = document.createElement("pre");
            paramsBox.className = "rem-code-box";
            paramsBox.textContent = JSON.stringify(proposal.action_params, null, 2);
            card.appendChild(paramsBox);
        }

        if (proposal.approval_binding_hash) {
            const hashLine = document.createElement("p");
            hashLine.className = "rem-meta-line rem-hash";
            hashLine.textContent = `Approval binding SHA-256: ${String(proposal.approval_binding_hash).slice(0, 16)}…`;
            card.appendChild(hashLine);
        }

        if (proposal.verification_evidence) {
            const evBox = document.createElement("div");
            evBox.className = "rem-evidence-box";
            const ev = proposal.verification_evidence;
            const evTitle = document.createElement("p");
            evTitle.className = "rem-evidence-title";
            evTitle.textContent = `Post-Action Verification (${ev.outcome || proposal.verification_status || "unknown"}) — ${ev.attempts || 0} attempt(s), ${ev.elapsed_seconds || 0}s`;
            const evReason = document.createElement("p");
            evReason.textContent = ev.reason || "No verification summary recorded.";
            evBox.append(evTitle, evReason);
            card.appendChild(evBox);
        }

        const actions = document.createElement("div");
        actions.className = "remediation-actions";
        const execStatus = String(proposal.execution_status || "").toLowerCase();

        if (proposalStatus === "proposed" || proposalStatus === "pending_approval") {
            actions.append(
                createRemediationButton("Approve (Stage 1)", "approve", proposal.id),
                createRemediationButton("Reject", "reject", proposal.id)
            );
        } else if (proposalStatus === "awaiting_second_approval") {
            actions.append(
                createRemediationButton("Approve (Stage 2)", "approve", proposal.id),
                createRemediationButton("Reject", "reject", proposal.id)
            );
        } else if (proposalStatus === "approved" && execStatus === "not_started") {
            actions.append(
                createRemediationButton("Execute", "execute", proposal.id, proposal.action)
            );
        }

        if (
            PHASE4_REMEDIATION_ACTIONS.has(proposal.action) &&
            (execStatus === "succeeded" || execStatus === "failed" || proposal.verification_status === "verification_failed")
        ) {
            actions.append(
                createRemediationButton("Propose Rollback", "propose-rollback", proposal.id, proposal.action)
            );
        }

        actions.append(
            createRemediationButton("Audit History", "history", proposal.id, proposal.action)
        );

        card.appendChild(actions);

        const historySlot = document.createElement("div");
        historySlot.className = "rem-history-slot hidden";
        historySlot.id = `rem-history-${proposal.id}`;
        card.appendChild(historySlot);

        return card;
    }

    function createRemediationButton(label, action, proposalId, proposalActionName = "") {
        const button = document.createElement("button");

        button.type = "button";
        button.className = "primary-button";
        button.textContent = label;
        button.dataset.remediationAction = action;
        button.dataset.proposalId = proposalId;
        button.dataset.proposalActionName = proposalActionName;

        return button;
    }

    async function loadRemediationAuditHistory(proposalId) {
        const slot = document.getElementById(`rem-history-${proposalId}`);
        if (!slot) return;
        if (!slot.classList.contains("hidden")) {
            slot.classList.add("hidden");
            return;
        }
        slot.classList.remove("hidden");
        slot.textContent = "Loading audit history…";
        try {
            const response = await window.KubeAuth.apiFetch(
                `/api/remediation/proposals/${proposalId}/history`
            );
            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(data.detail || `HTTP ${response.status}`);
            }
            slot.textContent = "";
            const title = document.createElement("p");
            title.className = "rem-evidence-title";
            title.textContent = `Audit Trail (${(data.decisions || []).length} decisions, ${(data.audit_events || []).length} events)`;
            slot.appendChild(title);
            (data.audit_events || []).slice(0, 12).forEach((ev) => {
                const row = document.createElement("p");
                row.className = "rem-audit-row";
                row.textContent = `${ev.created_at} — ${ev.event_type} by ${ev.actor || "system"}`;
                slot.appendChild(row);
            });
        } catch (err) {
            slot.textContent = `Unable to load audit history: ${err.message}`;
        }
    }

    async function handleRemediationAction(action, proposalId, proposalActionName = "") {
        if (!canManageRemediations()) {
            configureRemediationAccess();
            return;
        }

        if (action === "history") {
            await loadRemediationAuditHistory(proposalId);
            return;
        }

        let endpoint;
        let body = {};

        if (action === "approve") {
            endpoint = `/api/remediation/proposals/${proposalId}/approve`;

            if (!window.confirm(
                `Approve remediation proposal #${proposalId}?\n\nAll Phase 4 actions require two distinct same-cluster approvals before execution.`
            )) {
                return;
            }

        } else if (action === "reject") {
            endpoint = `/api/remediation/proposals/${proposalId}/reject`;

            if (!window.confirm(
                `Reject remediation proposal #${proposalId}?`
            )) {
                return;
            }

        } else if (action === "execute") {
            endpoint = `/api/remediation/proposals/${proposalId}/execute`;
            const isPhase4 = PHASE4_REMEDIATION_ACTIONS.has(proposalActionName);
            const warn = isPhase4
                ? "This executes a human-approved Deployment change and runs bounded post-action verification. Automatic rollback is disabled."
                : "This action can delete Kubernetes resources and cannot be undone.";

            if (!window.confirm(
                `Execute remediation proposal #${proposalId}?\n\n${warn}`
            )) {
                return;
            }

            body = { confirmed: true };

        } else if (action === "propose-rollback") {
            const reason = window.prompt(
                `Enter reason for proposing a separate human-approved rollback for proposal #${proposalId}:`
            );
            if (!reason || reason.trim().length < 5) {
                return;
            }
            const targetRevision = window.prompt(
                "Optional target revision number (leave blank to use recorded pre-state revision):"
            );
            endpoint = `/api/remediation/proposals/${proposalId}/rollback-proposal`;
            body = { reason: reason.trim() };
            if (targetRevision && targetRevision.trim()) {
                body.target_revision = targetRevision.trim();
            }

        } else {
            return;
        }

        try {
            const response = await window.KubeAuth.apiFetch(endpoint, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(body)
            });

            const result = await response.json().catch(() => ({}));

            if (!response.ok) {
                const detail = typeof result.detail === "object"
                    ? (result.detail.message || JSON.stringify(result.detail))
                    : (result.detail || `Request failed: HTTP ${response.status}`);
                throw new Error(detail);
            }

            const status = document.getElementById("remediationStatus");

            status.textContent =
                result.message ||
                `Proposal #${proposalId}: ${action} request completed.`;

            await loadRemediations();

        } catch (error) {
            console.error(`Remediation ${action} failed:`, error);

            document.getElementById("remediationStatus").textContent =
                `Unable to ${action} proposal #${proposalId}: ${error.message}`;
        }
    }


    document.getElementById("remediationList")?.addEventListener(
        "click",
        async (event) => {
            const button = event.target.closest(
                "[data-remediation-action]"
            );

            if (!button) return;

            const action = button.dataset.remediationAction;
            const proposalId = button.dataset.proposalId;
            const proposalActionName = button.dataset.proposalActionName || "";

            button.disabled = action !== "history";

            try {
                await handleRemediationAction(action, proposalId, proposalActionName);
            } finally {
                if (action === "history") button.disabled = false;
            }
        }
    );

    document.getElementById("refreshRemediations")
        ?.addEventListener("click", loadRemediations);

    let incidentMemoryAbortController = null;
    let incidentMemoryContextSeq = 0;

    function invalidateIncidentMemoryContext(options) {
        const opts = options || {};
        incidentMemoryContextSeq += 1;
        if (incidentMemoryAbortController) {
            incidentMemoryAbortController.abort();
            incidentMemoryAbortController = null;
        }
        if (!window.KubeInvestigationView) return;
        if (opts.clearCurrentInvestigation && typeof window.KubeInvestigationView.clearInvestigationState === "function") {
            window.KubeInvestigationView.clearInvestigationState();
        } else if (typeof window.KubeInvestigationView.clearHistoricalIncidentState === "function") {
            window.KubeInvestigationView.clearHistoricalIncidentState();
        }
    }

    if (namespaceSelector) {
        namespaceSelector.addEventListener("change", () => {
            invalidateIncidentMemoryContext({ clearCurrentInvestigation: false });
        });
    }

    window.addEventListener("kube:cluster-changed", () => {
        activeClusterSeq += 1;
        mainChatRequestSeq += 1;
        assistantSidebarRequestSeq += 1;
        clustersNamespacesRequestSeq += 1;
        clustersPageRequestSeq += 1;
        if (querySubmitButton) {
            querySubmitButton.disabled = false;
            querySubmitButton.textContent = "✦ Ask AI";
        }
        if (queryInput) queryInput.disabled = false;
        if (typeof removeTypingIndicator === "function") removeTypingIndicator();
        if (assistantInput) assistantInput.disabled = false;
        if (assistantSendButton) assistantSendButton.disabled = false;
        invalidateIncidentMemoryContext({ clearCurrentInvestigation: true });
        logsRequestInProgress = false;
        if (logsRefreshButton) logsRefreshButton.disabled = false;
        if (!window.KubeAuth || !window.KubeAuth.getToken()) return;

        // Clear stale pods/deployments/services/events/ingresses immediately on switch.
        if (typeof updatePods === "function") updatePods([]);
        if (typeof updateDeployments === "function") updateDeployments([]);
        if (typeof updateServices === "function") updateServices([]);
        if (typeof updateEvents === "function") updateEvents([]);
        if (typeof updateIngresses === "function") updateIngresses([]);

        // Refresh non-namespace-dependent cluster views right away.
        if (typeof loadClusterMetrics === "function") loadClusterMetrics();
        if (typeof loadRecommendations === "function") loadRecommendations();
        if (typeof loadInvestigationHistory === "function") loadInvestigationHistory();
        if (typeof loadLogsNamespaces === "function") loadLogsNamespaces();

        // Reload namespace-scoped views only if the selector already has a valid namespace;
        // multi-cluster.js clears and repopulates #namespaceSelector asynchronously.
        if (namespaceSelector && namespaceSelector.value) {
            if (typeof loadClusterOverview === "function") loadClusterOverview();
            if (typeof loadIngresses === "function") loadIngresses();
        }
    });

});