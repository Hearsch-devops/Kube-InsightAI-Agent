#!/usr/bin/env bash
set -Eeuo pipefail

# Kube-InsightAI V2.0 — Remote Agent Uninstaller (Batch 3)

AGENT_NAMESPACE="kube-insightai-agent"
CLUSTER_ROLE_NAME="kube-insightai-agent-readonly"
CLUSTER_ROLE_BINDING_NAME="kube-insightai-agent-readonly-binding"
AGENT_SERVICE_ACCOUNT="kube-insightai-agent"
SAVE_LOGS="${SAVE_LOGS:-false}"

if ! command -v kubectl >/dev/null 2>&1; then
  echo "ERROR: kubectl is required." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required for ownership verification." >&2
  exit 1
fi

ACTIVE_CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
if [[ -z "${ACTIVE_CONTEXT}" ]]; then
  echo "ERROR: No active Kubernetes context found." >&2
  exit 1
fi

verify_resource() {
  local kind="$1"
  local name="$2"
  local namespace="${3:-}"
  local resource_json

  if [[ -n "${namespace}" ]]; then
    resource_json="$(kubectl get "${kind}" "${name}" -n "${namespace}" \
      --ignore-not-found -o json)"
  else
    resource_json="$(kubectl get "${kind}" "${name}" \
      --ignore-not-found -o json)"
  fi

  if [[ -z "${resource_json}" ]]; then
    echo "  Not present: ${kind}/${name}"
    return 0
  fi

  if ! printf '%s' "${resource_json}" | python3 -c '
import json
import sys

kind = sys.argv[1]
obj = json.load(sys.stdin)
labels = obj.get("metadata", {}).get("labels", {})

expected = {
    "app.kubernetes.io/name": "kube-insightai-agent",
    "app.kubernetes.io/part-of": "kube-insightai",
}

for key, value in expected.items():
    if labels.get(key) != value:
        print(f"Ownership check failed: label {key!r} is not {value!r}.", file=sys.stderr)
        sys.exit(1)

if kind == "clusterrolebinding":
    role_ref = obj.get("roleRef", {})
    if (
        role_ref.get("apiGroup") != "rbac.authorization.k8s.io"
        or role_ref.get("kind") != "ClusterRole"
        or role_ref.get("name") != "kube-insightai-agent-readonly"
    ):
        print("Ownership check failed: unexpected ClusterRoleBinding roleRef.", file=sys.stderr)
        sys.exit(1)

    subjects = obj.get("subjects", [])
    expected_subject = {
        "kind": "ServiceAccount",
        "name": "kube-insightai-agent",
        "namespace": "kube-insightai-agent",
    }
    if len(subjects) != 1:
        print("Ownership check failed: expected exactly one ClusterRoleBinding subject.", file=sys.stderr)
        sys.exit(1)

    subject = subjects[0]
    for key, value in expected_subject.items():
        if subject.get(key) != value:
            print(
                f"Ownership check failed: unexpected subject field {key!r}.",
                file=sys.stderr,
            )
            sys.exit(1)
' "${kind}"; then
    echo "ERROR: Refusing to delete ${kind}/${name}; ownership could not be verified." >&2
    return 1
  fi

  echo "  Ownership verified: ${kind}/${name}"
}

echo "============================================================"
echo "Kube-InsightAI V2.0 Remote Agent Uninstaller"
echo "Active Kubernetes context : ${ACTIVE_CONTEXT}"
echo "Target namespace          : ${AGENT_NAMESPACE}"
echo "============================================================"

echo "WARNING: Namespace deletion removes ALL resources inside '${AGENT_NAMESPACE}'."
echo "Proceed only if this namespace is dedicated exclusively to the Kube-InsightAI agent."
read -r -p "Delete agent resources and the entire namespace from context '${ACTIVE_CONTEXT}'? (yes/no): " CONFIRM
if [[ "${CONFIRM}" != "yes" ]]; then
  echo "Uninstallation cancelled."
  exit 0
fi

echo
echo "Verifying resource ownership before making changes..."

# Complete all ownership checks before deleting any resource.
verify_resource clusterrole "${CLUSTER_ROLE_NAME}"
verify_resource clusterrolebinding "${CLUSTER_ROLE_BINDING_NAME}"
verify_resource namespace "${AGENT_NAMESPACE}"

if [[ "${SAVE_LOGS}" == "true" ]]; then
  LOG_FILE="kube-insightai-agent-logs-$(date +%Y%m%d%H%M%S).txt"
  echo "Saving agent diagnostic logs to ${LOG_FILE}..."
  kubectl logs -n "${AGENT_NAMESPACE}" \
    -l app.kubernetes.io/name=kube-insightai-agent \
    --tail=500 > "${LOG_FILE}" 2>&1 || true
fi

echo
echo "Removing verified ClusterRoleBinding..."
kubectl delete clusterrolebinding "${CLUSTER_ROLE_BINDING_NAME}" \
  --ignore-not-found=true

echo "Removing verified ClusterRole..."
kubectl delete clusterrole "${CLUSTER_ROLE_NAME}" \
  --ignore-not-found=true

echo "Removing verified agent namespace and its contents..."
kubectl delete namespace "${AGENT_NAMESPACE}" \
  --ignore-not-found=true

echo
echo "============================================================"
echo "DONE: Local remote agent resources have been removed."
echo
echo "IMPORTANT:"
echo "Local uninstallation does NOT revoke the cluster identity"
echo "in the central Kube-InsightAI platform."
echo
echo "Revoke it separately through the dashboard or:"
echo "POST /api/clusters/{cluster_id}/revoke"
echo "============================================================"
