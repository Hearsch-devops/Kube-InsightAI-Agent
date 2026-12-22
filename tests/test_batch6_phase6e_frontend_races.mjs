import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

function createDeferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeElement(id = "") {
  const listeners = new Map();
  const children = [];
  const classSet = new Set();
  const el = {
    id,
    value: "",
    textContent: "",
    innerHTML: "",
    disabled: false,
    focused: false,
    dataset: {},
    classList: {
      add: (...cls) => cls.forEach((c) => classSet.add(c)),
      remove: (...cls) => cls.forEach((c) => classSet.delete(c)),
      contains: (c) => classSet.has(c),
      toggle: (c, force) => {
        if (force === undefined) {
          if (classSet.has(c)) classSet.delete(c);
          else classSet.add(c);
        } else if (force) classSet.add(c);
        else classSet.delete(c);
      },
    },
    children,
    options: [],
    appendChild(child) {
      children.push(child);
      if (child.tagName === "OPTION") {
        this.options.push(child);
      }
      return child;
    },
    replaceChildren(...items) {
      children.length = 0;
      this.options.length = 0;
      children.push(...items);
    },
    remove() {
      this.removed = true;
    },
    focus() {
      this.focused = true;
    },
    addEventListener(type, handler) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(handler);
    },
    dispatchEvent(event) {
      const list = listeners.get(event.type) || [];
      for (const h of list) h(event);
    },
    requestSubmit() {
      this.dispatchEvent({ type: "submit", preventDefault() {} });
    },
    querySelectorAll() {
      return [];
    },
  };
  Object.defineProperty(el, "innerHTML", {
    get() {
      return this._innerHTML || "";
    },
    set(val) {
      this._innerHTML = val;
      if (val === "") {
        this.children.length = 0;
        this.options.length = 0;
        this.value = "";
      } else if (val.includes("<option")) {
        this.options = [{ value: "", textContent: val }];
        this.value = "";
      }
    },
  });
  return el;
}

function createHarness(apiFetchImpl) {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };

  let activeClusterId = "cluster-a";
  const windowListeners = new Map();
  const renderCalls = [];
  const appendedMessages = [];

  const document = {
    addEventListener() {},
    getElementById: (id) => getEl(id),
    createElement: (tag) => {
      const el = makeElement();
      el.tagName = tag.toUpperCase();
      return el;
    },
    querySelectorAll: () => [],
  };

  const windowObj = {
    location: { origin: "http://localhost" },
    addEventListener(type, handler) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(handler);
    },
    dispatchEvent(event) {
      const list = windowListeners.get(event.type) || [];
      for (const h of list) h(event);
    },
    KubeMultiCluster: {
      getActiveClusterId: () => activeClusterId,
    },
    KubeAuth: {
      getToken: () => "test-token",
      getUser: () => ({ role: "admin", username: "admin" }),
      apiFetch: apiFetchImpl,
    },
    KubeInvestigationView: {
      renderInvestigationExperience(root, payload, opts) {
        renderCalls.push({ rootId: root.id, payload, opts });
      },
    },
  };

  const src = fs.readFileSync(
    path.join(process.cwd(), "frontend/dashboard/dashboard.js"),
    "utf8"
  );

  // Extract the exact Phase 6E sequence-guarded sections from dashboard.js
  // and run them inside an isolated VM context against deterministic mocks.
  const extract = (startMarker, endMarker) => {
    const start = src.indexOf(startMarker);
    assert.ok(start >= 0, `Missing marker: ${startMarker}`);
    const end = src.indexOf(endMarker, start);
    assert.ok(end > start, `Missing end marker: ${endMarker}`);
    return src.slice(start, end);
  };

  const seqBlock = extract(
    "    function getActiveClusterId()",
    "    const logsNamespace ="
  );
  const submitBlock = extract(
    "    async function submitQuery(question)",
    "    queryForm.addEventListener("
  );
  const sidebarBlock = extract(
    "        async function fetchBotReply(userMessage",
    "        // Quick actions"
  );
  const nsBlock = extract(
    "        // Load Kubernetes namespaces",
    "        // render Clusters Pods"
  );
  const pageBlock = extract(
    "        async function loadClustersPage()",
    "        clustersNamespaceSelector.addEventListener("
  );
  const listenerBlock = extract(
    '    window.addEventListener("kube:cluster-changed"',
    "        if (!window.KubeAuth || !window.KubeAuth.getToken()) return;"
  ) + "    });";

  let typingRemoved = 0;
  let typingShown = 0;

  const sandbox = {
    window: windowObj,
    document,
    URL,
    console: { error() {}, log() {}, warn() {} },
    API_URL: "/api/chat",
    queryInput: getEl("queryInput"),
    queryAnswerPanel: getEl("queryAnswerPanel"),
    queryAnswer: getEl("queryAnswer"),
    queryRoute: getEl("queryRoute"),
    querySources: getEl("querySources"),
    querySourcesSection: getEl("querySourcesSection"),
    queryError: getEl("queryError"),
    queryStatus: getEl("queryStatus"),
    querySubmitButton: getEl("querySubmitButton"),
    assistantForm: getEl("assistantForm"),
    assistantInput: getEl("assistantInput"),
    assistantSendButton: getEl("assistantSendButton"),
    assistantMessages: getEl("assistantMessages"),
    namespaceSelector: getEl("namespaceSelector"),
    clustersNamespaceSelector: getEl("clustersNamespaceSelector"),
    clustersStatus: getEl("clustersStatus"),
    clustersPodsTable: getEl("clustersPodsTable"),
    clustersDeploymentsTable: getEl("clustersDeploymentsTable"),
    clustersServicesTable: getEl("clustersServicesTable"),
    logsRefreshButton: getEl("logsRefreshButton"),
    logsRequestInProgress: false,
    invalidateIncidentMemoryContext() {},
    appendAssistantMessage(sender, text) {
      appendedMessages.push({ sender, text });
    },
    showTypingIndicator() {
      typingShown += 1;
    },
    removeTypingIndicator() {
      typingRemoved += 1;
    },
    renderClustersPods(pods) {
      getEl("clustersPodsTable").innerHTML = JSON.stringify(pods);
    },
    renderClustersDeployments(deployments) {
      getEl("clustersDeploymentsTable").innerHTML = JSON.stringify(deployments);
    },
    renderClustersServices(services) {
      getEl("clustersServicesTable").innerHTML = JSON.stringify(services);
    },
  };

  vm.createContext(sandbox);
  vm.runInContext(
    `${seqBlock}\n${submitBlock}\n${sidebarBlock}\n${nsBlock}\n${pageBlock}\n${listenerBlock}\n` +
      `this.__api = { submitQuery, fetchBotReply, loadClustersNamespaces, loadClustersPage, withClusterQuery };`,
    sandbox
  );

  return {
    api: sandbox.__api,
    getEl,
    renderCalls,
    appendedMessages,
    getTypingCounts: () => ({ shown: typingShown, removed: typingRemoved }),
    switchCluster(nextId) {
      activeClusterId = nextId;
      windowObj.dispatchEvent({ type: "kube:cluster-changed" });
    },
  };
}

test("main chat submitQuery discards stale response after cluster switch", async () => {
  const dA = createDeferred();
  const dB = createDeferred();
  const seenBodies = [];

  const harness = createHarness(async (_url, opts) => {
    const body = JSON.parse(opts.body);
    seenBodies.push(body);
    return body.cluster_id === "cluster-a" ? dA.promise : dB.promise;
  });

  const pA = harness.api.submitQuery("why is pod-a crashing?");
  harness.switchCluster("cluster-b");
  const pB = harness.api.submitQuery("why is pod-b crashing?");

  dB.resolve({
    ok: true,
    json: async () => ({ response: "Answer B", route: "rca", sources: ["kb-b"] }),
  });
  await pB;

  dA.resolve({
    ok: true,
    json: async () => ({ response: "Answer A", route: "rca", sources: ["kb-a"] }),
  });
  await pA;

  assert.equal(harness.getEl("queryAnswer").textContent, "Answer B");
  assert.equal(harness.getEl("queryStatus").textContent, "Response received");
  assert.equal(harness.renderCalls.length, 1);
  assert.equal(harness.renderCalls[0].opts.clusterId, "cluster-b");
  assert.deepEqual(
    seenBodies.map((b) => b.cluster_id),
    ["cluster-a", "cluster-b"]
  );
});

test("main chat stale error does not overwrite newer cluster UI", async () => {
  const dA = createDeferred();
  const harness = createHarness(() => dA.promise);

  const pA = harness.api.submitQuery("cluster a query");
  harness.switchCluster("cluster-b");
  harness.getEl("queryStatus").textContent = "Cluster B clean";
  harness.getEl("queryError").textContent = "";

  dA.reject(new Error("cluster-a timeout"));
  await pA;

  assert.equal(harness.getEl("queryStatus").textContent, "Cluster B clean");
  assert.equal(harness.getEl("queryError").textContent, "");
});

test("assistant sidebar discards stale response and preserves newer typing indicator", async () => {
  const dA = createDeferred();
  const dB = createDeferred();

  const harness = createHarness(async (_url, opts) => {
    const body = JSON.parse(opts.body);
    return body.cluster_id === "cluster-a" ? dA.promise : dB.promise;
  });

  const form = harness.getEl("assistantForm");
  const input = harness.getEl("assistantInput");

  input.value = "question A";
  form.requestSubmit();

  harness.switchCluster("cluster-b");
  const removedAfterSwitch = harness.getTypingCounts().removed;

  input.value = "question B";
  form.requestSubmit();

  dA.resolve({
    ok: true,
    json: async () => ({ response: "Reply A" }),
  });
  for (let i = 0; i < 8; i += 1) await Promise.resolve();

  // Stale A must NOT remove B's typing indicator or append Reply A
  assert.equal(harness.getTypingCounts().removed, removedAfterSwitch);
  assert.equal(
    harness.appendedMessages.some((m) => m.text === "Reply A"),
    false
  );
  assert.equal(harness.getEl("assistantSendButton").disabled, true);

  dB.resolve({
    ok: true,
    json: async () => ({ response: "Reply B" }),
  });
  for (let i = 0; i < 8; i += 1) await Promise.resolve();

  assert.equal(
    harness.appendedMessages.some((m) => m.text === "Reply B"),
    true
  );
  assert.equal(harness.getEl("assistantSendButton").disabled, false);
});

test("loadClustersNamespaces discards stale response after cluster switch", async () => {
  const dA = createDeferred();
  const dB = createDeferred();

  const harness = createHarness(async (url) => {
    return url.includes("cluster-a") ? dA.promise : dB.promise;
  });

  const pA = harness.api.loadClustersNamespaces();
  harness.switchCluster("cluster-b");
  const pB = harness.api.loadClustersNamespaces();

  dB.resolve({
    ok: true,
    json: async () => ({ namespaces: [{ name: "ns-b" }] }),
  });
  assert.equal(await pB, true);
  assert.equal(harness.getEl("clustersNamespaceSelector").value, "ns-b");

  dA.resolve({
    ok: true,
    json: async () => ({ namespaces: [{ name: "ns-a" }] }),
  });
  assert.equal(await pA, false);
  assert.equal(harness.getEl("clustersNamespaceSelector").value, "ns-b");
});

test("loadClustersNamespaces prevents older same-cluster response from overwriting newer", async () => {
  const d1 = createDeferred();
  const d2 = createDeferred();
  let call = 0;

  const harness = createHarness(async () => (++call === 1 ? d1.promise : d2.promise));

  const p1 = harness.api.loadClustersNamespaces();
  const p2 = harness.api.loadClustersNamespaces();

  d2.resolve({
    ok: true,
    json: async () => ({ namespaces: [{ name: "ns-new" }] }),
  });
  assert.equal(await p2, true);
  assert.equal(harness.getEl("clustersNamespaceSelector").value, "ns-new");

  d1.resolve({
    ok: true,
    json: async () => ({ namespaces: [{ name: "ns-old" }] }),
  });
  assert.equal(await p1, false);
  assert.equal(harness.getEl("clustersNamespaceSelector").value, "ns-new");
});

test("loadClustersPage discards stale namespace & overview loads across cluster switch", async () => {
  const nsA = createDeferred();
  const ovA = createDeferred();
  const nsB = createDeferred();
  const ovB = createDeferred();
  const requestedUrls = [];

  const harness = createHarness(async (url) => {
    requestedUrls.push(url);
    if (url.includes("/namespaces") && url.includes("cluster-a")) return nsA.promise;
    if (url.includes("/overview") && url.includes("cluster-a")) return ovA.promise;
    if (url.includes("/namespaces") && url.includes("cluster-b")) return nsB.promise;
    return ovB.promise;
  });

  // Start Cluster A page load while namespaces are pending
  const pA = harness.api.loadClustersPage();
  harness.switchCluster("cluster-b");
  const pB = harness.api.loadClustersPage();

  nsA.resolve({
    ok: true,
    json: async () => ({ namespaces: [{ name: "ns-a" }] }),
  });
  await pA;

  // Cluster A must NOT trigger an overview fetch after switching to B
  assert.equal(
    requestedUrls.some((u) => u.includes("/overview") && u.includes("cluster-a")),
    false
  );

  nsB.resolve({
    ok: true,
    json: async () => ({ namespaces: [{ name: "ns-b" }] }),
  });
  ovB.resolve({
    ok: true,
    json: async () => ({
      pods: [{ name: "pod-b" }],
      deployments: [{ name: "dep-b" }],
      services: [{ name: "svc-b" }],
    }),
  });
  await pB;

  assert.equal(harness.getEl("clustersPodCount").textContent, 1);
  assert.equal(
    harness.getEl("clustersStatus").textContent,
    "Showing resources in namespace: ns-b"
  );
  assert.equal(harness.getEl("clustersPodsTable").innerHTML.includes("pod-b"), true);
});

test("loadClustersPage prevents older same-cluster refresh from overwriting newer result", async () => {
  const d1 = createDeferred();
  const d2 = createDeferred();
  let call = 0;

  const harness = createHarness(async () => (++call === 1 ? d1.promise : d2.promise));
  const nsSel = harness.getEl("clustersNamespaceSelector");
  nsSel.options = [{ value: "prod", textContent: "prod" }];
  nsSel.value = "prod";

  const p1 = harness.api.loadClustersPage();
  const p2 = harness.api.loadClustersPage();

  d2.resolve({
    ok: true,
    json: async () => ({
      pods: [{ name: "pod-new-1" }, { name: "pod-new-2" }],
      deployments: [],
      services: [],
    }),
  });
  await p2;

  d1.resolve({
    ok: true,
    json: async () => ({
      pods: [{ name: "pod-old" }],
      deployments: [],
      services: [],
    }),
  });
  await p1;

  assert.equal(harness.getEl("clustersPodCount").textContent, 2);
  assert.equal(harness.getEl("clustersPodsTable").innerHTML.includes("pod-new-1"), true);
  assert.equal(harness.getEl("clustersPodsTable").innerHTML.includes("pod-old"), false);
});


test("assistant sidebar stale rejection does not append error or disturb newer request", async () => {
  const dA = createDeferred();
  const dB = createDeferred();

  const harness = createHarness(async (_url, opts) => {
    const body = JSON.parse(opts.body);
    return body.cluster_id === "cluster-a" ? dA.promise : dB.promise;
  });

  const form = harness.getEl("assistantForm");
  const input = harness.getEl("assistantInput");

  input.value = "question A";
  form.requestSubmit();

  harness.switchCluster("cluster-b");
  const removedAfterSwitch = harness.getTypingCounts().removed;

  input.value = "question B";
  form.requestSubmit();

  dA.reject(new Error("cluster-a failure"));
  for (let i = 0; i < 8; i += 1) await Promise.resolve();

  assert.equal(harness.getTypingCounts().removed, removedAfterSwitch);
  assert.equal(
    harness.appendedMessages.some((m) => m.text.includes("cluster-a failure")),
    false
  );
  assert.equal(harness.getEl("assistantSendButton").disabled, true);
  assert.equal(harness.getEl("assistantInput").disabled, true);

  dB.resolve({
    ok: true,
    json: async () => ({ response: "Reply B after A rejected" }),
  });
  for (let i = 0; i < 8; i += 1) await Promise.resolve();

  assert.equal(
    harness.appendedMessages.some((m) => m.text === "Reply B after A rejected"),
    true
  );
  assert.equal(harness.getEl("assistantSendButton").disabled, false);
  assert.equal(harness.getEl("assistantInput").disabled, false);
});

test("main chat delayed response.json() discards stale payload after cluster switch", async () => {
  const jsonA = createDeferred();
  const dB = createDeferred();

  const harness = createHarness(async (_url, opts) => {
    const body = JSON.parse(opts.body);
    if (body.cluster_id === "cluster-a") {
      return { ok: true, json: () => jsonA.promise };
    }
    return dB.promise;
  });

  const pA = harness.api.submitQuery("delayed json A");
  for (let i = 0; i < 4; i += 1) await Promise.resolve();

  // Switch while A's HTTP response arrived and json() is still pending
  harness.switchCluster("cluster-b");
  const pB = harness.api.submitQuery("cluster B query");

  dB.resolve({
    ok: true,
    json: async () => ({ response: "Answer B fresh", route: "mcp", sources: [] }),
  });
  await pB;

  jsonA.resolve({ response: "Answer A stale json", route: "mcp", sources: ["kb-a"] });
  await pA;

  assert.equal(harness.getEl("queryAnswer").textContent, "Answer B fresh");
  assert.equal(harness.getEl("queryStatus").textContent, "Response received");
});

test("assistant sidebar delayed response.json() discards stale payload after cluster switch", async () => {
  const jsonA = createDeferred();
  const dB = createDeferred();

  const harness = createHarness(async (_url, opts) => {
    const body = JSON.parse(opts.body);
    if (body.cluster_id === "cluster-a") {
      return { ok: true, json: () => jsonA.promise };
    }
    return dB.promise;
  });

  const form = harness.getEl("assistantForm");
  const input = harness.getEl("assistantInput");

  input.value = "sidebar delayed A";
  form.requestSubmit();
  for (let i = 0; i < 4; i += 1) await Promise.resolve();

  harness.switchCluster("cluster-b");
  const removedAfterSwitch = harness.getTypingCounts().removed;

  input.value = "sidebar B";
  form.requestSubmit();

  jsonA.resolve({ response: "Stale JSON A" });
  for (let i = 0; i < 8; i += 1) await Promise.resolve();

  assert.equal(harness.getTypingCounts().removed, removedAfterSwitch);
  assert.equal(
    harness.appendedMessages.some((m) => m.text === "Stale JSON A"),
    false
  );
  assert.equal(harness.getEl("assistantSendButton").disabled, true);

  dB.resolve({ ok: true, json: async () => ({ response: "Fresh B" }) });
  for (let i = 0; i < 8; i += 1) await Promise.resolve();

  assert.equal(
    harness.appendedMessages.some((m) => m.text === "Fresh B"),
    true
  );
  assert.equal(harness.getEl("assistantSendButton").disabled, false);
});

test("withClusterQuery enforces authoritative clusterIdOverride and preserves unrelated params", () => {
  const harness = createHarness(async () => ({ ok: true, json: async () => ({}) }));

  assert.equal(
    harness.api.withClusterQuery("/api/cluster/overview?namespace=prod", "cluster-a"),
    "/api/cluster/overview?namespace=prod&cluster_id=cluster-a"
  );
  assert.equal(
    harness.api.withClusterQuery("/api/cluster/overview?namespace=prod&cluster_id=cluster-a", "cluster-a"),
    "/api/cluster/overview?namespace=prod&cluster_id=cluster-a"
  );
  assert.equal(
    harness.api.withClusterQuery("/api/cluster/overview?namespace=prod&cluster_id=cluster-wrong&tail=50", "cluster-a"),
    "/api/cluster/overview?namespace=prod&cluster_id=cluster-a&tail=50"
  );

  // Captured override stays authoritative even after active cluster changes
  harness.switchCluster("cluster-b");
  assert.equal(
    harness.api.withClusterQuery("/api/cluster/namespaces?cluster_id=cluster-b", "cluster-a"),
    "/api/cluster/namespaces?cluster_id=cluster-a"
  );
});
