# Batch 6 mTLS Security Audit — Findings

*Run ID:* `20261221T111615Z`
*Repository:* `/home/ubuntu/kube-insight-ai-agentv-2` (branch: `main`, commit: `939dafe62fe0c01aa30a8e7a22280954a7b7b5b1`)

| Domain | Audit Status | Severity (if isolated) | Confidence | Basis |
| :--- | :--- | :--- | :--- | :--- |
| **AUTH-01** Certificate Subject Identity | `NEEDS_VERIFICATION` | Pending Verification | Static-Only (Limited CFG) | Statement-level CFG check of CN/OU `[0]` indexing; reports `NEEDS_VERIFICATION` for nested/ambiguous control flow (`certificate_validation.txt`). |
| **AUTH-02** Subject Alternative Name | `PASS` | Low / Info | Static-Only (Medium) | AST check of single URI SAN equality with terminating rejection branch (`certificate_validation.txt`). |
| **AUTH-03** Gateway Trust Boundary | `NEEDS_VERIFICATION` | Info / Ops | Medium | YAML `NetworkPolicy` discovery and field inspection only (not effective selector/port analysis); live cluster unverified (`gateway_security.txt`). |
| **AUTH-04** Credential Lifecycle | `CONFIRMED` | Provisional / Pending Verification (display defect only; not proven auth bypass) | Static-Only (Medium) | Strict `db.scalar(select(ClusterAgentCredential).where(...))` AST inspection with independent cluster, revocation, and expiry predicates (`credential_lifecycle.txt`). |
| **AUTH-05** Existing WebSocket Session Revocation | `NEEDS_VERIFICATION` | Pending Verification | Static-Only (Low) | Static repository reference/function inspection only, not a complete call-chain proof (`websocket_revocation.txt`). |
| **AUTH-06** Certificate Profile Enforcement | `NEEDS_VERIFICATION` | Pending Verification | Static-Only (Low) | Static AST presence/structural inspection only, not an executable security proof (`certificate_validation.txt`). |

*Status definitions:* `PASS` = verified by the implemented check; `CONFIRMED` = specific issue positively isolated; `NEEDS_VERIFICATION` = static evidence incomplete or ambiguous; `AUDIT_ERROR` = parser, grep, or execution failure prevented complete inspection.
