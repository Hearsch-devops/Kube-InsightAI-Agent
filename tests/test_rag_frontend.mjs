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
  const code = read("frontend/dashboard/rag-panel.js");
  vm.runInNewContext(code, sandbox, { filename: "rag-panel.js" });
  return { sandbox, panel: sandbox.KubeRAGPanel, listeners };
}

function makeFakeContainer() {
  return {
    hidden: true,
    innerHTML: "",
    querySelector: () => null,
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

await test("RAG tab is not hardcoded hidden and stays visible under AI INTELLIGENCE", () => {
  assert.ok(html.includes('id="ragConfigNavBtn"'));
  assert.ok(!html.includes('class="page-tab hidden" id="ragConfigNavBtn"'));
  assert.ok(dashJs.includes("function configureRagAccess()"));
  assert.ok(dashJs.includes('navBtn.classList.remove("hidden")'));
});

await test("Non-admin user sees explicit Access Denied panel with zero API calls", async () => {
  let fetchCount = 0;
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "viewer" }),
      apiFetch: async () => {
        fetchCount += 1;
        throw new Error("should not be called");
      },
    },
  });
  const el = makeFakeContainer();
  await panel.renderAdminRagPage(el);
  assert.equal(fetchCount, 0);
  assert.equal(el.hidden, false);
  assert.ok(el.innerHTML.includes("Access Denied"));
  assert.ok(el.innerHTML.includes("Administrator Role Required"));
});

await test("RAG tab button is registered inside AI INTELLIGENCE section", () => {
  const aiIdx = html.indexOf("AI INTELLIGENCE");
  const llmIdx = html.indexOf('data-page="llm-config"');
  const ragIdx = html.indexOf('data-page="rag-config"');
  const assistIdx = html.indexOf('data-page="ai-assistant"');
  assert.ok(aiIdx !== -1 && llmIdx > aiIdx && ragIdx > llmIdx && assistIdx > ragIdx);
});

await test("dashboard.js routes rag-config to showRAGConfig and hides ragConfigPage in other views", () => {
  assert.ok(dashJs.includes('} else if (page === "rag-config") {\n                showRAGConfig();'));
  assert.ok(dashJs.includes("function showRAGConfig()"));
  assert.ok(dashJs.includes("window.KubeRAGPanel.renderAdminRagPage(container)"));
  const hideCount = (dashJs.match(/ragConfigPage\?\.classList\.add\("hidden"\)/g) || []).length;
  assert.ok(hideCount >= 8, `Expected ragConfigPage hidden across views, got ${hideCount}`);
});

await test("dashboard.html imports rag-panel CSS/JS and RAG IDs exactly once; init is idempotent", () => {
  assert.equal((html.match(/rag-panel\.css/g) || []).length, 1);
  assert.equal((html.match(/rag-panel\.js/g) || []).length, 1);
  assert.equal((html.match(/id="ragConfigNavBtn"/g) || []).length, 1);
  assert.equal((html.match(/id="ragConfigPage"/g) || []).length, 1);
  assert.equal((html.match(/id="ragAdminContainer"/g) || []).length, 1);
  const { panel, listeners } = loadRagPanel();
  panel.init();
  panel.init();
  assert.equal((listeners["kube:cluster-changed"] || []).length, 1);
});

await test("Missing schema renders Available v0.8.7, Not provisioned, Pending, Not ready and disables forms", async () => {
  const calls = [];
  const { panel } = loadRagPanel({
    KubeAuth: {
      getUser: () => ({ role: "admin" }),
      apiFetch: async (url) => {
        calls.push(url);
        assert.equal(url, "/api/rag/health");
        return {
          ok: true,
          json: async () => ({
            backend: "pgvector",
            pgvector_rag_enabled: true,
            chat_config_authority: "llm_config",
            embedding_config_authority: "llm_provider_configs",
            alembic_revision: "20261216_0001",
            target_migration_revision: "20261223_0005",
            migration_status: "pending",
            operational_readiness: "not_ready",
            readiness_reason: "RAG schema is not provisioned (migration 20261223_0005 pending).",
            pgvector_extension: { installed: true, version: "0.8.7", status: "available" },
            schema_tables: {
              required: ["llm_provider_configs", "rag_documents", "rag_chunks"],
              present: [],
              missing: ["llm_provider_configs", "rag_documents", "rag_chunks"],
              provisioned: false,
            },
            evaluation_status: "not_run",
          }),
        };
      },
    },
  });
  const el = makeFakeContainer();
  await panel.renderAdminRagPage(el);
  assert.deepEqual(calls, ["/api/rag/health"]);
  assert.ok(el.innerHTML.includes("Available (v0.8.7)"));
  assert.ok(el.innerHTML.includes("Not provisioned"));
  assert.ok(el.innerHTML.includes("Pending (20261223_0005)"));
  assert.ok(el.innerHTML.includes("Not ready"));
  assert.ok(el.innerHTML.includes("20261216_0001"));
  assert.ok(el.innerHTML.includes("disabled"));
  assert.ok(el.innerHTML.includes("Schema Not Provisioned:"));
});

await test("Provisioned schema without default embedding config reports Not ready", () => {
  const { panel } = loadRagPanel();
  const disp = panel.buildProvisioningDisplay({
    pgvector_extension: { installed: true, version: "0.8.7", status: "available" },
    schema_tables: { provisioned: true, missing: [] },
    migration_status: "applied",
    operational_readiness: "not_ready",
    readiness_reason: "No enabled default embedding provider configured.",
    alembic_revision: "20261223_0005",
  });
  assert.equal(disp.schemaText, "Provisioned");
  assert.equal(disp.migrationText, "Applied");
  assert.equal(disp.readinessText, "Not ready");
});

await test("Sanitizes 401, 403, and 503 errors without exposing internals", () => {
  const { panel } = loadRagPanel();
  assert.ok(panel.sanitizeClientError({ status: 401 }).includes("Authentication required"));
  assert.ok(panel.sanitizeClientError({ status: 403 }).includes("not authorized"));
  assert.ok(panel.sanitizeClientError({ status: 503 }).includes("20261223_0005 pending"));
});

await test("Cluster change aborts in-flight requests, clears caches, and discards late response", async () => {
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
  panel.state.cachedResults = [{ title: "old" }];
  panel.state.cachedDocuments = [{ source_identifier: "old.md" }];

  const p = panel.retrieveKnowledge("crashloop");
  activeCluster = "cluster-b";
  sandbox.dispatchEvent("kube:cluster-changed", { clusterId: "cluster-b" });

  assert.equal(aborted, true);
  assert.equal(panel.state.cachedResults.length, 0);
  assert.equal(panel.state.cachedDocuments.length, 0);

  resolveFetch({
    ok: true,
    json: async () => ({ results: [{ title: "stale-cluster-a-doc" }] }),
  });
  const res = await p;
  assert.equal(res.status, "stale_discarded");
  assert.equal(res.results.length, 0);
  assert.equal(panel.state.cachedResults.length, 0);
});

await test("Credentials are redacted and HTML output escapes untrusted text", () => {
  const { panel } = loadRagPanel();
  const escaped = panel.escapeText('<script>alert("x")</script>');
  assert.ok(!escaped.includes("<script>"));
  assert.ok(escaped.includes("&lt;script&gt;"));
  assert.ok(read("frontend/dashboard/rag-panel.js").includes('type="password"'));
  assert.ok(!read("frontend/dashboard/rag-panel.js").includes("encrypted_api_key"));
});

await test("rag-panel.css includes responsive mobile breakpoint rules", () => {
  assert.ok(css.includes("@media (max-width: 768px)"));
  assert.ok(css.includes(".kvi-rag-status-grid"));
  assert.ok(css.includes(".kvi-rag-form-grid"));
});

await test("Existing sidebar navigation handlers remain intact in dashboard.js", () => {
  for (const page of ["overview", "clusters", "query", "settings", "llm-config", "ai-assistant"]) {
    assert.ok(dashJs.includes(`page === "${page}"`), `Missing nav route for ${page}`);
  }
});

console.log(`\nALL ${passed}/12 FRONTEND RAG TESTS PASSED`);
