#!/usr/bin/env bash
set -euo pipefail

# Kube-InsightAI V2.0 — Remote Agent Uninstaller (Batch 3)
# Removes only resources created by the remote agent installer.

AGENT_NAMESPACE="kube-insightai-agent"
CLUSTER_ROLE_NAME="kube-insightai-agent-readonly"
CLUSTER_ROLE_BINDING_NAME="kube-insightai-agent-readonly-binding"
SAVE_LOGS="${SAVE_LOGS:-false}"

if ! command -v kubectl >/dev/null 2>&1; then
  echo "ERROR: 'kubectl' is required." >&2
  exit 1
fi

ACTIVE_CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
if [[ -z "${ACTIVE_CONTEXT}" ]]; then
  echo "ERROR: No active Kubernetes context found in kubeconfig." >&2
  exit 1
fi

echo "============================================================"
echo "Kube-InsightAI V2.0 Remote Agent Uninstaller"
echo "Active Kubernetes context : ${ACTIVE_CONTEXT}"
echo "Target namespace          : ${AGENT_NAMESPACE}"
echo "ClusterRole               : ${CLUSTER_ROLE_NAME}"
echo "ClusterRoleBinding        : ${CLUSTER_ROLE_BINDING_NAME}"
echo "============================================================"

read -r -p "Remove Kube-InsightAI remote agent from context '${ACTIVE_CONTEXT}'? (yes/no): " CONFIRM
if [[ "${CONFIRM}" != "yes" ]]; then
  echo "Uninstallation cancelled by operator."
  exit 0
fi

if [[ "${SAVE_LOGS}" == "true" ]]; then
  LOG_FILE="kube-insightai-agent-logs-$(date +%Y%m%d%H%M%S).txt"
  echo "Saving agent diagnostic logs to ${LOG_FILE}..."
  kubectl logs -n "${AGENT_NAMESPACE}" -l app.kubernetes.io/name=kube-insightai-agent --tail=500 > "${LOG_FILE}" 2>&1 || true
fi

echo "Removing cluster-scoped RBAC created for the remote agent..."
kubectl delete clusterrolebinding "${CLUSTER_ROLE_BINDING_NAME}" --ignore-not-found=true
kubectl delete clusterrole "${CLUSTER_ROLE_NAME}" --ignore-not-found=true

echo "Removing dedicated namespace '${AGENT_NAMESPACE}' and its agent resources..."
kubectl delete namespace "${AGENT_NAMESPACE}" --ignore-not-found=true

echo "============================================================"
echo "DONE: Local remote agent resources have been removed."
echo "IMPORTANT: Local uninstallation does NOT revoke the cluster"
echo "in the central Kube-InsightAI platform. Revoke the cluster"
echo "separately via the Kube-InsightAI dashboard or"
echo "POST /api/clusters/{cluster_id}/revoke."
echo "============================================================"
