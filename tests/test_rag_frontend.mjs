import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const ROOT = process.cwd();
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");

function loadRagPanel(overrides = {}) {
  const listeners = {};
  const sandbox = {
    console,
    AbortController,
    URLSearchParams,
    encodeURIComponent,
    setTimeout,
    clearTimeout,
    KubeAuth: overrides.KubeAuth || {
      getUser: () => ({ role: "admin" }),
      apiFetch: async () => ({ ok: true, json: async () => ({}) }),
    },
    KubeMultiCluster: overrides.KubeMultiCluster || {
      getActiveClusterId: () => "cluster-a",
    },
    KUBE_RAG_UI_ENABLED: overrides.KUBE_RAG_UI_ENABLED !== false,
    addEventListener: (name, fn) => {
      listeners[name] = listeners[name] || [];
      listeners[name].push(fn);
    },
    dispatchEvent: (name, detail) => {
      (listeners[name] || []).forEach((fn) => fn({ detail }));
    },
    document: overrides.document || {
      getElementById: () => null,
    },
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(read("frontend/dashboard/rag-panel.js"), sandbox, {
    filename: "rag-panel.js",
  });
  return { sandbox, panel: sandbox.KubeRAGPanel, listeners };
}

function makeFakeContainer() {
  const elements = {};
  const ensure = (sel) => {
    if (!elements[sel]) {
      elements[sel] = {
        textContent: "",
        innerHTML: "",
        className: "",
        disabled: false,
        getAttribute: () => null,
        setAttribute: () => {},
        addEventListener: () => {},
      };
    }
    return elements[sel];
  };
  return {
    hidden: true,
    innerHTML: "",
    elements,
    querySelector: (sel) => ensure(sel),
    querySelectorAll: () => [],
  };
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log(`PASS ${passed}: ${name}`);
}

const html = read("frontend/dashboard/dashboard.html");
const dashJs = read("frontend/dashboard/dashboard.js");
const css = read("frontend/dashboard/rag-panel.css");

// 1. All 6 sections render immediately without ANY API response (pending Promise)
await test("Renders all 6 sections synchronously before API resolves", async () => {
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: () => new Promise(() => {}), // never resolves
    },
  });
  const el = makeFakeContainer();
  panel.renderAdminRagPage(el); // intentionally NOT awaited
  for (const section of [
    'data-rag-section="provisioning"',
    'data-rag-section="embedding-config"',
    'data-rag-section="ingestion"',
    'data-rag-section="documents"',
    'data-rag-section="diagnostics"',
    'data-rag-section="evaluation"',
  ]) {
    assert.ok(el.innerHTML.includes(section), `Missing section: ${section}`);
  }
});

// 2. Renders cleanly when backend returns 503
await test("Renders all 6 sections when backend returns HTTP 503", async () => {
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: async () => ({
        ok: false,
        status: 503,
        json: async () => ({ detail: "RAG schema is not provisioned" }),
      }),
    },
  });
  const el = makeFakeContainer();
  await panel.renderAdminRagPage(el);
  assert.ok(el.innerHTML.includes('data-rag-section="provisioning"'));
  assert.ok(el.innerHTML.includes('data-rag-section="evaluation"'));
  assert.ok(el.elements["#ragStatusNotice"].textContent.includes("20261223_0005 pending"));
});

// 3. Renders cleanly when backend returns 401
await test("Renders all 6 sections when backend returns HTTP 401 without blanking", async () => {
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: async () => ({
        ok: false,
        status: 401,
        json: async () => ({ detail: "Not authenticated" }),
      }),
    },
  });
  const el = makeFakeContainer();
  await panel.renderAdminRagPage(el);
  assert.ok(el.innerHTML.includes('data-rag-section="embedding-config"'));
  assert.ok(el.innerHTML.includes('data-rag-section="ingestion"'));
  assert.ok(el.elements["#ragStatusNotice"].textContent.includes("Authentication required"));
});

// 4. Provisioning status appears before async requests finish
await test("Provisioning baseline (0.8.7, Not provisioned, Pending, Not ready) appears immediately", () => {
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: () => new Promise(() => {}),
    },
  });
  const el = makeFakeContainer();
  panel.renderAdminRagPage(el);
  assert.ok(el.innerHTML.includes("Available (0.8.7)"));
  assert.ok(el.innerHTML.includes("Not provisioned"));
  assert.ok(el.innerHTML.includes("Pending (20261223_0005)"));
  assert.ok(el.innerHTML.includes("Not ready"));
});

// 5. Controls visible but disabled while migration pending
await test("Config, upload, reconcile, and diagnostic controls are visible but disabled while pending", () => {
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: () => new Promise(() => {}),
    },
  });
  const el = makeFakeContainer();
  panel.renderAdminRagPage(el);
  assert.ok(el.innerHTML.includes('id="ragEmbeddingConfigForm"'));
  assert.ok(el.innerHTML.includes('id="ragDocFile"'));
  assert.ok(el.innerHTML.includes('id="ragReconcileBtn"'));
  assert.ok(el.innerHTML.includes('id="ragDiagForm"'));
  const disabledMatches = el.innerHTML.match(/data-rag-control="true" disabled/g) || [];
  assert.ok(disabledMatches.length >= 10, `Expected >=10 disabled controls, got ${disabledMatches.length}`);
});

// 6. Network / thrown API error cannot blank the page
await test("Thrown network error preserves all 6 sections", async () => {
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: async () => {
        throw new Error("ECONNRESET");
      },
    },
  });
  const el = makeFakeContainer();
  await panel.renderAdminRagPage(el);
  assert.ok(el.innerHTML.includes('data-rag-section="documents"'));
  assert.ok(el.innerHTML.includes('data-rag-section="diagnostics"'));
  assert.ok(el.elements["#ragStatusNotice"].textContent.length > 0);
});

// 7. Navigation away and back re-renders cleanly
await test("Repeated navigation away and back re-renders cleanly with zero duplicates", async () => {
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: async () => ({ ok: false, status: 503, json: async () => ({}) }),
    },
  });
  const el = makeFakeContainer();
  await panel.renderAdminRagPage(el);
  await panel.renderAdminRagPage(el);
  assert.equal((el.innerHTML.match(/data-rag-section="provisioning"/g) || []).length, 1);
  assert.equal((el.innerHTML.match(/id="ragEmbeddingConfigForm"/g) || []).length, 1);
});

// 8. Repeated init() does not duplicate event handlers or imports
await test("dashboard.html imports rag-panel assets once and init() is idempotent", () => {
  assert.equal((html.match(/rag-panel\.css/g) || []).length, 1);
  assert.equal((html.match(/rag-panel\.js/g) || []).length, 1);
  assert.equal((html.match(/id="ragConfigNavBtn"/g) || []).length, 1);
  assert.equal((html.match(/id="ragConfigPage"/g) || []).length, 1);
  const { panel, listeners } = loadRagPanel();
  panel.init();
  panel.init();
  assert.equal((listeners["kube:cluster-changed"] || []).length, 1);
});

// 9. Cluster switching aborts requests, clears caches, discards stale responses
await test("Cluster switch aborts in-flight requests, clears caches, discards stale response", async () => {
  let activeCluster = "cluster-a";
  let resolveFetch;
  let aborted = false;
  const { panel, sandbox } = loadRagPanel({
    KubeMultiCluster: { getActiveClusterId: () => activeCluster },
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: (_url, opts) => {
        if (opts && opts.signal) {
          opts.signal.addEventListener("abort", () => {
            aborted = true;
          });
        }
        return new Promise((resolve) => {
          resolveFetch = resolve;
        });
      },
    },
  });
  panel.state.featureEnabled = true;
  panel.state.schemaProvisioned = true;
  panel.state.cachedResults = [{ title: "old" }];

  const p = panel.retrieveKnowledge("crashloop");
  activeCluster = "cluster-b";
  sandbox.dispatchEvent("kube:cluster-changed", { clusterId: "cluster-b" });

  assert.equal(aborted, true);
  assert.equal(panel.state.cachedResults.length, 0);

  resolveFetch({ ok: true, json: async () => ({ results: [{ title: "stale" }] }) });
  const res = await p;
  assert.equal(res.status, "stale_discarded");
  assert.equal(res.results.length, 0);
});

// 10. Existing dashboard navigation + non-admin Access Denied + responsive CSS
await test("Existing nav routes, non-admin Access Denied, credential redaction, and responsive CSS intact", async () => {
  for (const page of ["overview", "clusters", "query", "settings", "llm-config", "rag-config", "ai-assistant"]) {
    assert.ok(dashJs.includes(`page === "${page}"`), `Missing nav route for ${page}`);
  }
  let called = 0;
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "viewer" }),
      apiFetch: async () => {
        called += 1;
        throw new Error("should not call");
      },
    },
  });
  const el = makeFakeContainer();
  await panel.renderAdminRagPage(el);
  assert.equal(called, 0);
  assert.ok(el.innerHTML.includes("Access Denied"));
  assert.ok(read("frontend/dashboard/rag-panel.js").includes('type="password"'));
  assert.ok(css.includes("@media (max-width: 768px)"));
});

console.log(`\nALL ${passed}/10 RAG NON-BLANK RENDERING TESTS PASSED`);
