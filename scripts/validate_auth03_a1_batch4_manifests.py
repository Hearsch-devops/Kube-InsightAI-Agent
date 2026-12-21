#!/usr/bin/env python3
"""Read-only static security validator for ADR-AUTH-03-A1 Batch 4 Kubernetes manifests.

Requires only Python + PyYAML. Never contacts a live Kubernetes cluster.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

CA_PRIVATE_KEY_SECRET = "kube-insightai-ca-private-key"
SIGNER_NAMESPACE = "kube-insightai-ca-signer"
SIGNER_DEPLOYMENT = "kube-insightai-ca-signer"
AGENT_DEPLOYMENT = "kube-insightaiv2-agent"
EXECUTOR_DEPLOYMENT = "kube-insightaiv2-executor"
EXECUTOR_DB_SECRET = "kube-insightai-executor-db-credentials"


def load_all_docs(manifests_root: Path) -> list[tuple[Path, dict[str, Any]]]:
    docs: list[tuple[Path, dict[str, Any]]] = []
    for path in sorted(manifests_root.rglob("*.yaml")):
        raw = path.read_text(encoding="utf-8")
        for doc in yaml.safe_load_all(raw):
            if isinstance(doc, dict) and doc.get("kind"):
                docs.append((path, doc))
    return docs


def validate_manifests(manifests_root: Path) -> list[str]:
    errors: list[str] = []
    docs = load_all_docs(manifests_root)

    # 1. No PEM private key material committed in any manifest.
    for path in sorted(manifests_root.rglob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        if "PRIVATE KEY-----" in text:
            errors.append(f"{path}: contains embedded PEM private key material")

    signer_ns_found = False
    signer_deploy: dict[str, Any] | None = None
    agent_deploy: dict[str, Any] | None = None
    executor_deploy: dict[str, Any] | None = None
    network_policies: list[dict[str, Any]] = []

    for path, doc in docs:
        kind = doc.get("kind")
        meta = doc.get("metadata") or {}
        name = meta.get("name", "")
        ns = meta.get("namespace", "")

        if kind == "Namespace" and name == SIGNER_NAMESPACE:
            signer_ns_found = True

        if kind == "Deployment":
            if name == SIGNER_DEPLOYMENT and ns == SIGNER_NAMESPACE:
                signer_deploy = doc
            elif name == AGENT_DEPLOYMENT:
                agent_deploy = doc
            elif name == EXECUTOR_DEPLOYMENT:
                executor_deploy = doc

            # Only signer deployment may reference CA private key Secret or ca.key item.
            spec = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
            volumes = spec.get("volumes") or []
            for vol in volumes:
                secret_cfg = vol.get("secret") or {}
                sec_name = secret_cfg.get("secretName", "")
                items = secret_cfg.get("items") or []
                keys = [i.get("key") for i in items]
                if sec_name == CA_PRIVATE_KEY_SECRET and not (name == SIGNER_DEPLOYMENT and ns == SIGNER_NAMESPACE):
                    errors.append(f"{path}: non-signer Deployment {name} references {CA_PRIVATE_KEY_SECRET}")
                if "ca.key" in keys and not (name == SIGNER_DEPLOYMENT and ns == SIGNER_NAMESPACE):
                    errors.append(f"{path}: non-signer Deployment {name} mounts ca.key")

        # 2. RBAC invariants
        if kind == "ClusterRoleBinding":
            role_ref = doc.get("roleRef") or {}
            subjects = doc.get("subjects") or []
            if role_ref.get("name") == "cluster-admin":
                for subj in subjects:
                    errors.append(
                        f"{path}: forbidden cluster-admin binding {name} for {subj.get('kind')}/{subj.get('name')}"
                    )

        if kind in ("ClusterRole", "Role"):
            for rule in doc.get("rules") or []:
                api_groups = rule.get("apiGroups") or []
                resources = rule.get("resources") or []
                verbs = rule.get("verbs") or []
                if "*" in api_groups or "*" in resources or "*" in verbs:
                    errors.append(f"{path}: wildcard RBAC rule found in {kind}/{name}")
                if "secrets" in resources and name in {
                    "kube-insightai-app-admin",
                    "kube-insightai-read-only",
                    "kube-insightai-approval",
                    "kube-insightaiv2-executor",
                }:
                    errors.append(f"{path}: {kind}/{name} grants secrets access")

        if kind == "NetworkPolicy" and ns == SIGNER_NAMESPACE:
            network_policies.append(doc)

    if not signer_ns_found:
        errors.append(f"Missing Namespace/{SIGNER_NAMESPACE}")

    # 3. Signer Deployment hardening checks
    if signer_deploy is None:
        errors.append(f"Missing Deployment/{SIGNER_DEPLOYMENT} in {SIGNER_NAMESPACE}")
    else:
        pspec = signer_deploy["spec"]["template"]["spec"]
        if pspec.get("automountServiceAccountToken") is not False:
            errors.append("Signer pod must set automountServiceAccountToken: false")
        if pspec.get("hostNetwork") or pspec.get("hostPID") or pspec.get("hostIPC"):
            errors.append("Signer pod must not enable hostNetwork/hostPID/hostIPC")
        for vol in pspec.get("volumes") or []:
            if "hostPath" in vol:
                errors.append("Signer pod must not use hostPath volumes")
        pod_sc = pspec.get("securityContext") or {}
        if pod_sc.get("runAsNonRoot") is not True:
            errors.append("Signer pod must set runAsNonRoot: true")
        c = pspec["containers"][0]
        csc = c.get("securityContext") or {}
        if csc.get("allowPrivilegeEscalation") is not False:
            errors.append("Signer container must set allowPrivilegeEscalation: false")
        if csc.get("readOnlyRootFilesystem") is not True:
            errors.append("Signer container must set readOnlyRootFilesystem: true")
        if "ALL" not in ((csc.get("capabilities") or {}).get("drop") or []):
            errors.append("Signer container must drop ALL Linux capabilities")
        if not (c.get("resources") or {}).get("requests") or not (c.get("resources") or {}).get("limits"):
            errors.append("Signer container must define resource requests and limits")

    # 4. Central agent remote signer config & zero CA key env vars
    if agent_deploy is None:
        errors.append(f"Missing Deployment/{AGENT_DEPLOYMENT}")
    else:
        env = {e["name"]: e.get("value") for e in agent_deploy["spec"]["template"]["spec"]["containers"][0].get("env") or []}
        if "AGENT_CA_KEY_PATH" in env or "AGENT_CA_KEY_PASSPHRASE" in env:
            errors.append("Central agent must not define AGENT_CA_KEY_PATH or AGENT_CA_KEY_PASSPHRASE")
        if env.get("SIGNER_TRANSPORT_MODE") != "remote":
            errors.append("Central agent must set SIGNER_TRANSPORT_MODE=remote")
        for req_var in ("CA_SIGNER_URL", "CA_SIGNER_CLIENT_CERT_PATH", "CA_SIGNER_CLIENT_KEY_PATH", "CA_SIGNER_CA_CERT_PATH"):
            if not env.get(req_var):
                errors.append(f"Central agent missing required remote signer env var {req_var}")

    # 5. Executor dedicated DB secret
    if executor_deploy is None:
        errors.append(f"Missing Deployment/{EXECUTOR_DEPLOYMENT}")
    else:
        env_list = executor_deploy["spec"]["template"]["spec"]["containers"][0].get("env") or []
        for var in ("DB_USERNAME", "DB_PASSWORD"):
            matches = [e for e in env_list if e.get("name") == var]
            sec_ref = ((matches[0].get("valueFrom") or {}).get("secretKeyRef") or {}).get("name") if matches else None
            if sec_ref != EXECUTOR_DB_SECRET:
                errors.append(f"Executor {var} must reference {EXECUTOR_DB_SECRET} (got {sec_ref!r})")

    # 6. NetworkPolicy presence
    if len(network_policies) < 3:
        errors.append(f"Expected >= 3 NetworkPolicies in {SIGNER_NAMESPACE}, found {len(network_policies)}")

    return errors


def main() -> int:
    root = Path(__file__).resolve().parent.parent / "kubernetes-manifests"
    errors = validate_manifests(root)
    if errors:
        print("VALIDATION FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(f"VALIDATION PASSED: 0 errors across {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
