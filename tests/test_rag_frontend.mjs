// Behavioral tests for frontend/dashboard/rag-panel.js (Node.js stdlib assert, zero external deps)
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const pkgRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const ragJs = fs.readFileSync(path.join(pkgRoot, "frontend/dashboard/rag-panel.js"), "utf8");
const ragCss = fs.readFileSync(path.join(pkgRoot, "frontend/dashboard/rag-panel.css"), "utf8");
const dashboardHtml = fs.readFileSync(path.join(pkgRoot, "frontend/dashboard/dashboard.html"), "utf8");

function createHarness({ role = "user", activeClusterId = "cluster-a", mockFetch }) {
  const listeners = {};
  const sandbox = {
    AbortController,
    URLSearchParams,
    console,
    KUBE_RAG_UI_ENABLED: true,
    addEventListener: (name, fn) => {
      listeners[name] = listeners[name] || [];
      listeners[name].push(fn);
    },
    dispatchEvent: (name, detail) => {
      (listeners[name] || []).forEach((fn) => fn({ detail }));
    },
    KubeAuth: {
      getUser: () => ({ username: "tester", role }),
      apiFetch: mockFetch,
    },
    KubeMultiCluster: {
      getActiveClusterId: () => activeClusterId,
    },
  };
  sandbox.window = sandbox;
  vm.runInNewContext(ragJs, sandbox, { filename: "rag-panel.js" });
  return {
    panel: sandbox.KubeRAGPanel,
    setCluster: (cid) => {
      activeClusterId = cid;
      sandbox.dispatchEvent("kube:cluster-changed", { clusterId: cid });
    },
    sandbox,
  };
}

let passed = 0;
async function test(name, fn) {
  await fn();
  console.log(`PASS: ${name}`);
  passed += 1;
}

await test("Feature flag disabled keeps retrieval unavailable", async () => {
  const { panel } = createHarness({
    mockFetch: async () => ({
      ok: true,
      json: async () => ({ backend: "chroma", pgvector_rag_enabled: false }),
    }),
  });
  await panel.loadRagHealth();
  assert.equal(panel.state.featureEnabled, false);
  const res = await panel.retrieveKnowledge("OOMKilled");
  assert.equal(res.status, "unavailable");
  assert.equal(res.results.length, 0);
});

await test("Citation rendering escapes HTML and shows Historical Ref + scope badges", async () => {
  const { panel } = createHarness({ mockFetch: async () => ({ ok: true, json: async () => ({}) }) });
  const html = panel.renderCitationsHtml([
    {
      label: "RAG-1",
      title: "<script>alert(1)</script> OOM Runbook",
      source_identifier: "runbooks/oom.md",
      scope: "incident",
      chunk_index: 0,
      content: "Check limits <b>now</b>",
      stale_warning: true,
    },
  ]);
  assert.ok(!html.includes("<script>"), "XSS payload must be escaped");
  assert.ok(html.includes("Historical Ref"));
  assert.ok(html.includes("incident"));
  assert.ok(html.includes("Stale"));
  assert.ok(html.includes("runbooks/oom.md"));
});

await test("Empty retrieval results render explicit empty state", async () => {
  const { panel } = createHarness({
    mockFetch: async (url) => {
      if (url === "/api/rag/health") {
        return { ok: true, json: async () => ({ backend: "pgvector", pgvector_rag_enabled: true }) };
      }
      return { ok: true, json: async () => ({ count: 0, results: [] }) };
    },
  });
  await panel.loadRagHealth();
  const res = await panel.retrieveKnowledge("nonexistent topic");
  assert.equal(res.status, "empty");
  const container = { innerHTML: "" };
  panel.renderAssistantCitations(container, res.results, res.status);
  assert.ok(container.innerHTML.includes("No relevant knowledge documents"));
});

await test("Unauthorized (403) cluster access returns safe message without fallback", async () => {
  const { panel } = createHarness({
    activeClusterId: "cluster-forbidden",
    mockFetch: async (url) => {
      if (url === "/api/rag/health") {
        return { ok: true, json: async () => ({ backend: "pgvector", pgvector_rag_enabled: true }) };
      }
      return { ok: false, status: 403, json: async () => ({ detail: "internal stack" }) };
    },
  });
  await panel.loadRagHealth();
  const res = await panel.retrieveKnowledge("CrashLoop");
  assert.equal(res.status, "error");
  assert.ok(res.error.includes("not authorized"));
  assert.ok(!res.error.includes("internal stack"));
});

await test("Cluster switch invalidates cached results and prevents stale cross-cluster display", async () => {
  const { panel, setCluster } = createHarness({
    activeClusterId: "cluster-a",
    mockFetch: async (url) => {
      if (url === "/api/rag/health") {
        return { ok: true, json: async () => ({ backend: "pgvector", pgvector_rag_enabled: true }) };
      }
      return {
        ok: true,
        json: async () => ({
          count: 1,
          results: [{ source_identifier: "incidents/a.md", scope: "incident", content: "Cluster A" }],
        }),
      };
    },
  });
  await panel.loadRagHealth();
  await panel.retrieveKnowledge("dns");
  assert.equal(panel.state.cachedResults.length, 1);

  setCluster("cluster-b");
  assert.equal(panel.state.activeClusterId, "cluster-b");
  assert.equal(panel.state.cachedResults.length, 0);
});

await test("Non-admin user cannot view admin RAG configuration page", async () => {
  const { panel } = createHarness({
    role: "user",
    mockFetch: async () => {
      throw new Error("Admin API must not be called for non-admin user");
    },
  });
  const container = { innerHTML: "" };
  await panel.renderAdminRagPage(container);
  assert.ok(container.innerHTML.includes("Administrator role required"));
});

await test("Admin page renders redacted key status and never leaks credentials", async () => {
  const { panel } = createHarness({
    role: "admin",
    mockFetch: async (url) => {
      if (url === "/api/rag/health") {
        return {
          ok: true,
          json: async () => ({
            backend: "pgvector",
            chat_config_authority: "llm_config",
            embedding_config_authority: "llm_provider_configs",
          }),
        };
      }
      if (url === "/api/rag/embedding-configs") {
        return {
          ok: true,
          json: async () => [
            {
              provider_name: "gemini-embed",
              embedding_model_id: "models/gemini-embedding-001",
              embedding_dimensions: 768,
              has_api_key: true,
              is_default: true,
            },
          ],
        };
      }
      return { ok: true, json: async () => [] };
    },
  });
  const container = { innerHTML: "" };
  await panel.renderAdminRagPage(container);
  assert.ok(container.innerHTML.includes("Configured (Encrypted)"));
  assert.ok(container.innerHTML.includes("llm_config"));
  assert.ok(!container.innerHTML.includes("encrypted_api_key"));
});

await test("Evidence split clearly separates Live vs Historical and CSS has mobile breakpoint", async () => {
  const { panel } = createHarness({ mockFetch: async () => ({ ok: true, json: async () => ({}) }) });
  const split = panel.renderEvidenceSplitHtml("Pod restarting (exit 137)", []);
  assert.ok(split.includes("Observed Current State"));
  assert.ok(split.includes("Reference Only"));
  assert.ok(ragCss.includes("@media (max-width: 768px)"));
  assert.ok(dashboardHtml.includes('href="rag-panel.css"'));
  assert.ok(dashboardHtml.includes('src="rag-panel.js"'));
  assert.ok(dashboardHtml.includes('id="ragConfigNavBtn"'));
  assert.ok(dashboardHtml.includes('id="assistantRagCitations"'));
});

console.log(`\nALL FRONTEND TESTS PASSED: ${passed}/8`);
