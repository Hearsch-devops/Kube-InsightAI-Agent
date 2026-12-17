"""Static security, contract, and integration checks for Batch 5 frontend."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HTML_PATH = REPO_ROOT / "frontend" / "dashboard" / "dashboard.html"
JS_PATH = REPO_ROOT / "frontend" / "dashboard" / "multi-cluster.js"
CSS_PATH = REPO_ROOT / "frontend" / "dashboard" / "multi-cluster.css"


def test_preserves_existing_cluster_and_namespace_selectors_without_duplicates():
    html = HTML_PATH.read_text()
    assert html.count('id="clusterSelector"') == 1
    assert html.count('id="namespaceSelector"') == 1
    assert html.count('id="mcAddClusterBtn"') == 1
    assert "multi-cluster.css" in html
    assert "multi-cluster.js" in html


def test_uses_exact_batch2_to_batch4_endpoints_and_existing_auth():
    js = JS_PATH.read_text()
    assert "window.KubeAuth.apiFetch" in js
    assert "/api/clusters" in js
    assert "/api/clusters/register" in js
    assert "/enrollment-token" in js
    assert "/enrollment-status" in js
    assert "/revoke" in js


def test_enrollment_token_is_never_persisted_or_logged():
    js = JS_PATH.read_text()
    assert "localStorage." not in js and "localStorage[" not in js
    assert "console.log" not in js
    assert "console.info" not in js
    assert "console.debug" not in js
    # sessionStorage may only store non-sensitive activeClusterId
    assert "ACTIVE_CLUSTER_STORAGE_KEY" in js
    assert "state.transientEnrollment = null" in js


def test_html_escaping_and_local_cluster_revoke_protection():
    js = JS_PATH.read_text()
    assert "function escapeHtml(" in js
    assert "escapeHtml(cluster.name)" in js
    assert 'if (cluster.connection_method === "local") return;' in js
    assert "Read-only" in js


def test_pearl_white_tokens_and_responsive_styles_exist():
    css = CSS_PATH.read_text()
    assert "var(--panel" in css
    assert "var(--primary" in css
    assert "@media (max-width: 768px)" in css
