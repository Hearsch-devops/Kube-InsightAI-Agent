# Batch 6 mTLS Security Audit — Executive Summary

* **Run ID:** `20261221T111615Z`
* **Repository commit:** `939dafe62fe0c01aa30a8e7a22280954a7b7b5b1`
* **Branch:** `main`
* **Working-tree status:** `?? app/api/routes.py.batch5-prepatch.bak;?? frontend/dashboard/dashboard.html.batch5-preintegration-20261218-185502.bak;?? frontend/dashboard/dashboard.js.bak-20261219-072947;?? reports/;?? scripts/audit_batch6_mtls_security.sh`
* **Report directory:** `/home/ubuntu/kube-insight-ai-agentv-2/reports/batch6_mtls_security/20261221T111615Z`
* **Test execution status:** `DISCOVERY_ONLY_NOT_RUN`

## Six Audit Domain Statuses

* **AUTH-01 (Certificate subject identity):** `NEEDS_VERIFICATION`
* **AUTH-02 (Subject Alternative Name):** `PASS`
* **AUTH-03 (Gateway trust boundary):** `NEEDS_VERIFICATION`
* **AUTH-04 (Credential lifecycle):** `CONFIRMED`
* **AUTH-05 (Existing WebSocket session revocation):** `NEEDS_VERIFICATION`
* **AUTH-06 (Certificate profile enforcement):** `NEEDS_VERIFICATION`

## Read-Only Scope & Limitations

* **Completion != approval:** `audit_complete` in `audit_status.txt` indicates only that the script finished executing, **not** that production security approval was achieved.
* **Strict read-only default:** Default execution creates only its own collision-safe UTC timestamped directory under `reports/batch6_mtls_security/` and does not execute `pytest` or modify application source, tests, DB, certificates, configs, Kubernetes manifests, or prior report directories.
* **Opt-in test execution:** `--run-pytest` is explicitly opt-in and sits outside the strict read-only audit guarantee (caches, bytecode, fixtures, plugins, and indirect external/DB side effects may occur).
* **Redaction limitations:** `redact_stream` performs best-effort regex redaction only and does not guarantee comprehensive removal of all secrets or sensitive values.
* **Live enforcement unverified:** Live cluster `NetworkPolicy` enforcement and host `.git` metadata require direct host/cluster inspection.
