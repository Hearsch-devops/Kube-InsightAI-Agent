import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = process.cwd();
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");

const html = read("frontend/dashboard/dashboard.html");
const dockerfile = read("Dockerfile.frontend");
const dockerignore = read(".dockerignore");
const k8sFrontend = read("kubernetes-manifests/frontend.yaml");

const refs = [];
const linkRe = /<link[^>]+rel=["']stylesheet["'][^>]+href=["']([^"']+)["']/gi;
const scriptRe = /<script[^>]+src=["']([^"']+)["']/gi;
for (const re of [linkRe, scriptRe]) {
  let m;
  while ((m = re.exec(html)) !== null) {
    const ref = m[1].trim();
    if (!/^https?:\/\//i.test(ref)) {
      refs.push(ref);
    }
  }
}

for (const ref of refs) {
  const full = path.join(ROOT, "frontend/dashboard", ref);
  assert.ok(fs.existsSync(full), `Referenced frontend asset missing from repo: ${ref}`);
}
console.log(`PASS 1: All ${refs.length} referenced local assets exist in frontend/dashboard/`);

const seen = new Set();
for (const ref of refs) {
  assert.ok(!seen.has(ref), `Duplicate asset reference in dashboard.html: ${ref}`);
  seen.add(ref);
}
console.log("PASS 2: Zero duplicate CSS/JS imports in dashboard.html");

assert.ok(
  dockerfile.includes("COPY frontend/dashboard/ /usr/share/nginx/html/"),
  "Dockerfile.frontend must copy the full frontend/dashboard/ directory"
);
assert.ok(
  dockerfile.includes("mv /usr/share/nginx/html/dashboard.html /usr/share/nginx/html/index.html"),
  "Dockerfile.frontend must expose dashboard.html as index.html"
);
console.log("PASS 3: Dockerfile.frontend packages complete frontend/dashboard/ directory");

for (const bad of ["frontend", "*.css", "*.js", "*.html"]) {
  const lines = dockerignore.split(/\r?\n/).map((l) => l.trim());
  assert.ok(!lines.includes(bad), `.dockerignore excludes required frontend pattern: ${bad}`);
}
console.log("PASS 4: .dockerignore does not exclude frontend assets");

assert.ok(
  !k8sFrontend.includes("/usr/share/nginx/html"),
  "kubernetes-manifests/frontend.yaml must not mount a volume over /usr/share/nginx/html"
);
console.log("PASS 5: kubernetes-manifests/frontend.yaml has no obscuring volume mount");

console.log(`\nALL 5/5 FRONTEND PACKAGING TESTS PASSED (${refs.length} assets verified)`);
