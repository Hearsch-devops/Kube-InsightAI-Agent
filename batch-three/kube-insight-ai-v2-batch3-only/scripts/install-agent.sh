#!/usr/bin/env bash
set -euo pipefail

# Kube-InsightAI V2.0 — Remote Agent Installer (Batch 3)
# Safe, idempotent installer that never prints tokens or passes them as CLI args.

AGENT_NAMESPACE="kube-insightai-agent"
AGENT_SERVICE_ACCOUNT="kube-insightai-agent"
IDENTITY_SECRET_NAME="kube-insightai-agent-identity"
CONFIGMAP_NAME="kube-insightai-agent-config"
DEPLOYMENT_NAME="kube-insightai-agent"
DEFAULT_IMAGE="kube-insightai-agent:1.0.0"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_DIR="${MANIFEST_DIR:-${REPO_ROOT}/kubernetes-manifests/remote-agent}"
AGENT_IMAGE="${KUBE_INSIGHTAI_AGENT_IMAGE:-${DEFAULT_IMAGE}}"
PLATFORM_URL="${KUBE_INSIGHTAI_API_URL:-}"
CLUSTER_ID="${KUBE_INSIGHTAI_CLUSTER_ID:-}"
AGENT_ID="${KUBE_INSIGHTAI_AGENT_ID:-}"
BOOTSTRAP_POD=""
TEMP_DIR=""

cleanup() {
  local exit_code=$?
  if [[ -n "${BOOTSTRAP_POD}" ]]; then
    kubectl delete pod "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" --ignore-not-found=true >/dev/null 2>&1 || true
  fi
  if [[ -n "${TEMP_DIR}" && -d "${TEMP_DIR}" ]]; then
    rm -rf "${TEMP_DIR}"
  fi
  return "${exit_code}"
}
trap cleanup EXIT INT TERM

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: Required tool '$1' is not installed or not in PATH." >&2
    exit 1
  fi
}

require_tool kubectl
require_tool curl

if ! [[ -d "${MANIFEST_DIR}" ]]; then
  echo "ERROR: Manifest directory not found: ${MANIFEST_DIR}" >&2
  exit 1
fi

ACTIVE_CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
if [[ -z "${ACTIVE_CONTEXT}" ]]; then
  echo "ERROR: No active Kubernetes context found in kubeconfig." >&2
  exit 1
fi

echo "============================================================"
echo "Kube-InsightAI V2.0 Remote Agent Installer"
echo "Active Kubernetes context : ${ACTIVE_CONTEXT}"
echo "Target namespace          : ${AGENT_NAMESPACE}"
echo "Agent image               : ${AGENT_IMAGE}"
kubectl cluster-info 2>/dev/null | head -n 3 || true
echo "============================================================"

read -r -p "Install the remote agent into context '${ACTIVE_CONTEXT}'? (yes/no): " CONFIRM
if [[ "${CONFIRM}" != "yes" ]]; then
  echo "Installation cancelled by operator."
  exit 0
fi

if [[ -z "${PLATFORM_URL}" ]]; then
  read -r -p "Central Kube-InsightAI HTTPS URL (e.g. https://platform.example.com): " PLATFORM_URL
fi
PLATFORM_URL="${PLATFORM_URL%/}"
if [[ ! "${PLATFORM_URL}" =~ ^https:// ]]; then
  echo "ERROR: Central platform URL must start with https://." >&2
  exit 1
fi

echo "Verifying connectivity to ${PLATFORM_URL}..."
if ! curl -fsS --max-time 10 -o /dev/null "${PLATFORM_URL}/health"; then
  echo "WARNING: Could not reach ${PLATFORM_URL}/health (continuing check failed or endpoint differs)." >&2
fi

if [[ -z "${CLUSTER_ID}" ]]; then
  read -r -p "Cluster ID (UUID from Kube-InsightAI): " CLUSTER_ID
fi
if [[ ! "${CLUSTER_ID}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
  echo "ERROR: Cluster ID must be a valid UUID." >&2
  exit 1
fi

if [[ -z "${AGENT_ID}" ]]; then
  if command -v uuidgen >/dev/null 2>&1; then
    AGENT_ID="$(uuidgen | tr '[:upper:]' '[:lower:]')"
  else
    AGENT_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
  fi
fi

# Prompt for the one-time enrollment token with echo disabled (never printed or logged).
read -r -s -p "One-time enrollment token (hidden input): " ENROLLMENT_TOKEN
echo ""
if [[ ${#ENROLLMENT_TOKEN} -lt 16 ]]; then
  echo "ERROR: Enrollment token is missing or too short." >&2
  exit 1
fi

echo "Applying dedicated namespace, ServiceAccount, restricted RBAC, and non-secret ConfigMap..."
kubectl apply -f "${MANIFEST_DIR}/namespace.yaml"
kubectl apply -f "${MANIFEST_DIR}/serviceaccount.yaml"
kubectl apply -f "${MANIFEST_DIR}/rbac.yaml"
kubectl apply -f "${MANIFEST_DIR}/configmap.yaml"

# Patch non-secret runtime identifiers into the ConfigMap (no tokens or secrets).
kubectl patch configmap "${CONFIGMAP_NAME}" -n "${AGENT_NAMESPACE}" --type merge -p \
  "{\"data\":{\"KUBE_INSIGHTAI_API_URL\":\"${PLATFORM_URL}\",\"KUBE_INSIGHTAI_CLUSTER_ID\":\"${CLUSTER_ID}\",\"KUBE_INSIGHTAI_AGENT_ID\":\"${AGENT_ID}\"}}"

TEMP_DIR="$(mktemp -d)"
chmod 700 "${TEMP_DIR}"
BOOTSTRAP_POD="kube-insightai-agent-enroll-$(date +%s)"

echo "Starting temporary in-cluster enrollment pod '${BOOTSTRAP_POD}'..."
cat <<EOF | kubectl apply -n "${AGENT_NAMESPACE}" -f - >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: ${BOOTSTRAP_POD}
  namespace: ${AGENT_NAMESPACE}
  labels:
    app.kubernetes.io/name: kube-insightai-agent-enroll
    app.kubernetes.io/part-of: kube-insightai
spec:
  serviceAccountName: ${AGENT_SERVICE_ACCOUNT}
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: enroll
      image: ${AGENT_IMAGE}
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep 300"]
      securityContext:
        allowPrivilegeEscalation: false
        privileged: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
      envFrom:
        - configMapRef:
            name: ${CONFIGMAP_NAME}
      env:
        - name: KUBE_INSIGHTAI_IDENTITY_OUTPUT_DIR
          value: /tmp/identity
      volumeMounts:
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: tmp
      emptyDir:
        sizeLimit: 16Mi
EOF

kubectl wait --for=condition=Ready "pod/${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" --timeout=120s >/dev/null

# Stream token strictly over stdin to python -m remote_agent.enroll (never in args/env/logs).
printf '%s\n' "${ENROLLMENT_TOKEN}" | kubectl exec -i "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- python -m remote_agent.enroll
ENROLLMENT_TOKEN=""

echo "Retrieving locally generated identity bundle into Kubernetes Secret '${IDENTITY_SECRET_NAME}'..."
kubectl exec "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- cat /tmp/identity/tls.crt > "${TEMP_DIR}/tls.crt"
kubectl exec "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- cat /tmp/identity/tls.key > "${TEMP_DIR}/tls.key"
kubectl exec "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- cat /tmp/identity/ca.crt > "${TEMP_DIR}/ca.crt"
chmod 600 "${TEMP_DIR}/tls.key"

kubectl create secret generic "${IDENTITY_SECRET_NAME}" \
  -n "${AGENT_NAMESPACE}" \
  --from-file=tls.crt="${TEMP_DIR}/tls.crt" \
  --from-file=tls.key="${TEMP_DIR}/tls.key" \
  --from-file=ca.crt="${TEMP_DIR}/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

echo "Verifying identity Secret exists..."
kubectl get secret "${IDENTITY_SECRET_NAME}" -n "${AGENT_NAMESPACE}" >/dev/null

echo "Deploying hardened Kube-InsightAI remote agent Deployment..."
kubectl apply -f "${MANIFEST_DIR}/deployment.yaml"
if [[ "${AGENT_IMAGE}" != "${DEFAULT_IMAGE}" ]]; then
  kubectl set image "deployment/${DEPLOYMENT_NAME}" "agent=${AGENT_IMAGE}" -n "${AGENT_NAMESPACE}"
fi

echo "Waiting for Deployment '${DEPLOYMENT_NAME}' to become ready..."
kubectl rollout status "deployment/${DEPLOYMENT_NAME}" -n "${AGENT_NAMESPACE}" --timeout=120s

echo "============================================================"
echo "SUCCESS: Kube-InsightAI remote agent installed."
echo "Namespace : ${AGENT_NAMESPACE}"
echo "Cluster ID: ${CLUSTER_ID}"
echo "Agent ID  : ${AGENT_ID}"
echo "Note: Persistent mTLS connection routing is implemented in Batch 4."
echo "============================================================"
