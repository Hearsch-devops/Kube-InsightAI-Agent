# Batch 5 — Multi-Cluster Frontend, Cluster Management & Active Cluster Switching

## Overview

Batch 5 adds multi-cluster management to the existing static HTML/JS/CSS dashboard without introducing a new frontend framework or altering the Pearl White / Light Spatial Liquid Glass design direction.

## New & Modified Files

- **New:**
  - `frontend/dashboard/multi-cluster.js` — cluster registry, Add Cluster flow, one-time enrollment modal, Cluster Details modal, token regeneration, revoke confirmation, `#clusterSelector` & `#namespaceSelector` integration, stale-response protection, and AI Assistant active-cluster badge.
  - `frontend/dashboard/multi-cluster.css` — additive Pearl White glass styling reusing `dashboard-pearl-v2.css` tokens with responsive breakpoints (`<= 768px`).
  - `tests/test_batch5_frontend.py` — static security, endpoint contract, and duplicate-control checks.
- **Modified:**
  - `frontend/dashboard/dashboard.html` — adds the Registered Clusters panel inside `#clustersPage`, Add Cluster / Enrollment / Details / Revoke modals, `#mcAssistantActiveCluster` indicator, and links `multi-cluster.css` + `multi-cluster.js`.

## Backend Endpoints Used

| Action | Endpoint |
| --- | --- |
| List clusters | `GET /api/clusters` |
| Register remote cluster (admin) | `POST /api/clusters/register` |
| Regenerate enrollment token (admin) | `POST /api/clusters/{cluster_id}/enrollment-token` |
| Enrollment status | `GET /api/clusters/{cluster_id}/enrollment-status` |
| Revoke cluster (admin) | `POST /api/clusters/{cluster_id}/revoke` |
| Active cluster namespaces | `GET /api/cluster/namespaces[?cluster_id=...]` |

All requests go through `window.KubeAuth.apiFetch`.

## Security Controls

- **One-time enrollment token:** Held exclusively in memory (`state.transientEnrollment`) while the enrollment modal is open and wiped immediately on close or `beforeunload`. Never stored in `localStorage`, `sessionStorage`, cookies, URLs, or console logs.
- **HTML escaping:** All backend-provided cluster names, descriptions, IDs, and timestamps are escaped through `escapeHtml()` before DOM insertion.
- **Local Cluster safety:** Local Cluster is marked `Default Local` and cannot be revoked through the UI.
- **Remote remediation:** Remote cluster cards display `Read-only`; remote remediation remains disabled.
- **No silent fallback:** Selecting a disconnected or degraded remote cluster clears previous namespaces and displays an error banner instead of showing Local Cluster data.

## Active Cluster & Namespace Switching

- Preserves the single existing topbar `#clusterSelector` and `#namespaceSelector` — no duplicate topbar controls were added.
- Switching clusters increments `activeClusterRequestSeq` so stale async responses from an earlier cluster cannot overwrite newer cluster state.
- Revoking the currently active cluster automatically switches back to Local Cluster with an explicit warning banner.

## Verification

```bash
pytest tests/test_batch5_frontend.py -v
```
