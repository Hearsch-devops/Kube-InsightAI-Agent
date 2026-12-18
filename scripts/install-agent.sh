#!/usr/bin/env bash
set -Eeuo pipefail
set +x

# Kube-InsightAI V2.0 — Remote Agent Installer (Batch 3)

AGENT_NAMESPACE="kube-insightai-agent"
AGENT_SERVICE_ACCOUNT="kube-insightai-agent"
ENROLLER_SERVICE_ACCOUNT="kube-insightai-agent-enroller"
IDENTITY_SECRET_NAME="kube-insightai-agent-identity"
CONFIGMAP_NAME="kube-insightai-agent-config"
DEPLOYMENT_NAME="kube-insightai-agent"
CA_CONFIGMAP_NAME="kube-insightai-platform-ca"
DEFAULT_IMAGE="kube-insightai-agent:1.0.0"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANIFEST_DIR="${MANIFEST_DIR:-${REPO_ROOT}/kubernetes-manifests/remote-agent}"

AGENT_IMAGE="${KUBE_INSIGHTAI_AGENT_IMAGE:-${DEFAULT_IMAGE}}"
PLATFORM_URL="${KUBE_INSIGHTAI_API_URL:-}"
WS_URL="${KUBE_INSIGHTAI_WS_URL:-}"
CLUSTER_ID="${KUBE_INSIGHTAI_CLUSTER_ID:-}"
AGENT_ID="${KUBE_INSIGHTAI_AGENT_ID:-}"
PLATFORM_CA_BUNDLE="${KUBE_INSIGHTAI_PLATFORM_CA_BUNDLE:-}"
GATEWAY_CA_BUNDLE="${KUBE_INSIGHTAI_GATEWAY_CA_BUNDLE:-}"

BOOTSTRAP_POD=""
TEMP_DIR=""
ENROLLMENT_TOKEN=""

cleanup() {
  local exit_code=$?
  trap - EXIT INT TERM

  ENROLLMENT_TOKEN=""

  if [[ -n "${BOOTSTRAP_POD}" ]]; then
    kubectl delete pod "${BOOTSTRAP_POD}" \
      -n "${AGENT_NAMESPACE}" --ignore-not-found=true \
      --wait=false >/dev/null 2>&1 || true
  fi

  if [[ -n "${TEMP_DIR}" && -d "${TEMP_DIR}" ]]; then
    rm -rf -- "${TEMP_DIR}"
  fi

  exit "${exit_code}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

die() {
  echo "ERROR: $*" >&2
  exit 1
}

require_tool() {
  command -v "$1" >/dev/null 2>&1 ||
    die "Required tool '$1' is not installed or not in PATH."
}

require_tool kubectl
require_tool curl
require_tool python3

[[ -d "${MANIFEST_DIR}" ]] || die "Manifest directory not found."
[[ -f "${MANIFEST_DIR}/namespace.yaml" ]] || die "namespace.yaml missing."
[[ -f "${MANIFEST_DIR}/serviceaccount.yaml" ]] || die "serviceaccount.yaml missing."
[[ -f "${MANIFEST_DIR}/rbac.yaml" ]] || die "rbac.yaml missing."
[[ -f "${MANIFEST_DIR}/configmap.yaml" ]] || die "configmap.yaml missing."
[[ -f "${MANIFEST_DIR}/deployment.yaml" ]] || die "deployment.yaml missing."

ACTIVE_CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
[[ -n "${ACTIVE_CONTEXT}" ]] || die "No active Kubernetes context found."

echo "============================================================"
echo "Kube-InsightAI V2.0 Remote Agent Installer"
echo "Context   : ${ACTIVE_CONTEXT}"
echo "Namespace : ${AGENT_NAMESPACE}"
echo "Image     : ${AGENT_IMAGE}"
echo "============================================================"

read -r -p "Install into context '${ACTIVE_CONTEXT}'? Type yes: " CONFIRM
[[ "${CONFIRM}" == "yes" ]] || {
  echo "Installation cancelled."
  exit 0
}

if [[ -z "${PLATFORM_URL}" ]]; then
  read -r -p "Central Kube-InsightAI HTTPS URL: " PLATFORM_URL
fi

PLATFORM_URL="${PLATFORM_URL%/}"

python3 - "${PLATFORM_URL}" <<'PY' ||
import sys
from urllib.parse import urlsplit

value = sys.argv[1]
try:
    parsed = urlsplit(value)
    valid = (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and not parsed.query
        and not parsed.fragment
        and not any(ord(c) < 32 for c in value)
    )
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        valid = False
except ValueError:
    valid = False

if not valid:
    print("ERROR: Platform URL must be a valid HTTPS URL without credentials, query, or fragment.", file=sys.stderr)
    sys.exit(1)
PY
  die "Invalid platform URL."

if [[ ! "${AGENT_IMAGE}" =~ ^[A-Za-z0-9._:/@+-]+$ ]]; then
  die "Agent image contains unsupported characters."
fi

echo "Checking platform connectivity..."
if ! curl -fsS --max-time 10 -o /dev/null "${PLATFORM_URL}/health"; then
  echo "WARNING: Platform /health check failed; continuing."
fi

if [[ -z "${CLUSTER_ID}" ]]; then
  read -r -p "Cluster ID (UUID): " CLUSTER_ID
fi

python3 - "${CLUSTER_ID}" <<'PY' ||
import sys
import uuid
try:
    uuid.UUID(sys.argv[1])
except (ValueError, AttributeError):
    sys.exit(1)
PY
  die "Cluster ID must be a valid UUID."

if [[ -z "${AGENT_ID}" ]]; then
  AGENT_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
fi

python3 - "${AGENT_ID}" <<'PY' ||
import sys
import uuid
try:
    uuid.UUID(sys.argv[1])
except (ValueError, AttributeError):
    sys.exit(1)
PY
  die "Agent ID must be a valid UUID."

if [[ -n "${PLATFORM_CA_BUNDLE}" ]]; then
  [[ -f "${PLATFORM_CA_BUNDLE}" && -r "${PLATFORM_CA_BUNDLE}" ]] ||
    die "Platform CA bundle must be a readable regular file."
  PLATFORM_CA_BUNDLE="$(realpath "${PLATFORM_CA_BUNDLE}")"
fi

if [[ -n "${GATEWAY_CA_BUNDLE}" ]]; then
  [[ -f "${GATEWAY_CA_BUNDLE}" && -r "${GATEWAY_CA_BUNDLE}" ]] ||
    die "Gateway CA bundle must be a readable regular file."
  GATEWAY_CA_BUNDLE="$(realpath "${GATEWAY_CA_BUNDLE}")"
fi

if [[ -n "${WS_URL}" && -z "${GATEWAY_CA_BUNDLE}" ]]; then
  die "KUBE_INSIGHTAI_GATEWAY_CA_BUNDLE is required when WebSocket URL is configured."
fi

read -r -s -p "One-time enrollment token (hidden): " ENROLLMENT_TOKEN
echo

[[ ${#ENROLLMENT_TOKEN} -ge 16 && ${#ENROLLMENT_TOKEN} -le 4096 ]] ||
  die "Enrollment token must be between 16 and 4096 characters."

[[ "${ENROLLMENT_TOKEN}" != *[[:space:]]* ]] ||
  die "Enrollment token must not contain whitespace."

echo "Applying namespace and production read-only RBAC..."
kubectl apply -f "${MANIFEST_DIR}/namespace.yaml"
kubectl apply -f "${MANIFEST_DIR}/serviceaccount.yaml"
kubectl apply -f "${MANIFEST_DIR}/rbac.yaml"
kubectl apply -f "${MANIFEST_DIR}/configmap.yaml"

# The enrollment pod has no Kubernetes API permissions.
kubectl create serviceaccount "${ENROLLER_SERVICE_ACCOUNT}" \
  -n "${AGENT_NAMESPACE}" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl patch serviceaccount "${ENROLLER_SERVICE_ACCOUNT}" \
  -n "${AGENT_NAMESPACE}" \
  --type merge \
  -p '{"automountServiceAccountToken":false}' >/dev/null

# Construct JSON safely; never interpolate user input into YAML or JSON.
export PLATFORM_URL WS_URL CLUSTER_ID AGENT_ID CONFIGMAP_NAME PLATFORM_CA_BUNDLE

PATCH_JSON="$(python3 - <<'PY'
import json
import os

print(json.dumps({
    "data": {
        "KUBE_INSIGHTAI_API_URL": os.environ["PLATFORM_URL"],
        "KUBE_INSIGHTAI_CLUSTER_ID": os.environ["CLUSTER_ID"],
        **({"KUBE_INSIGHTAI_WS_URL": os.environ["WS_URL"]} if os.environ.get("WS_URL") else {}),
        "KUBE_INSIGHTAI_AGENT_ID": os.environ["AGENT_ID"],
    }
}))
PY
)"

kubectl patch configmap "${CONFIGMAP_NAME}" \
  -n "${AGENT_NAMESPACE}" \
  --type merge -p "${PATCH_JSON}" >/dev/null

TEMP_DIR="$(mktemp -d)"
chmod 700 "${TEMP_DIR}"
BOOTSTRAP_POD="kube-insightai-enroll-$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"

if [[ -n "${PLATFORM_CA_BUNDLE}" ]]; then
  kubectl create configmap "${CA_CONFIGMAP_NAME}" \
    -n "${AGENT_NAMESPACE}" \
    --from-file=ca.crt="${PLATFORM_CA_BUNDLE}" \
    --dry-run=client -o yaml | kubectl apply -f -
fi

echo "Creating temporary enrollment pod..."

export BOOTSTRAP_POD AGENT_NAMESPACE ENROLLER_SERVICE_ACCOUNT AGENT_IMAGE CONFIGMAP_NAME

python3 - <<'PY' | kubectl apply -f - >/dev/null
import json
import os

volumes = [{"name": "tmp", "emptyDir": {"sizeLimit": "16Mi"}}]
mounts = [{"name": "tmp", "mountPath": "/tmp"}]
env = [
    {"name": "KUBE_INSIGHTAI_IDENTITY_OUTPUT_DIR", "value": "/tmp/identity"}
]

if os.environ.get("PLATFORM_CA_BUNDLE"):
    volumes.append({
        "name": "platform-ca",
        "configMap": {"name": "kube-insightai-platform-ca"}
    })
    mounts.append({
        "name": "platform-ca",
        "mountPath": "/etc/platform-ca",
        "readOnly": True
    })
    env.append({
        "name": "KUBE_INSIGHTAI_PLATFORM_CA_BUNDLE",
        "value": "/etc/platform-ca/ca.crt"
    })

pod = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {
        "name": os.environ["BOOTSTRAP_POD"],
        "namespace": os.environ["AGENT_NAMESPACE"],
        "labels": {
            "app.kubernetes.io/name": "kube-insightai-agent-enroll",
            "app.kubernetes.io/part-of": "kube-insightai"
        }
    },
    "spec": {
        "serviceAccountName": os.environ["ENROLLER_SERVICE_ACCOUNT"],
        "automountServiceAccountToken": False,
        "restartPolicy": "Never",
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 10001,
            "runAsGroup": 10001,
            "fsGroup": 10001,
            "seccompProfile": {"type": "RuntimeDefault"}
        },
        "containers": [{
            "name": "enroll",
            "image": os.environ["AGENT_IMAGE"],
            "imagePullPolicy": "IfNotPresent",
            "command": ["sh", "-c", "sleep 600"],
            "securityContext": {
                "allowPrivilegeEscalation": False,
                "privileged": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]}
            },
            "envFrom": [{"configMapRef": {"name": os.environ["CONFIGMAP_NAME"]}}],
            "env": env,
            "volumeMounts": mounts
        }],
        "volumes": volumes
    }
}

print(json.dumps(pod))
PY

kubectl wait --for=condition=Ready "pod/${BOOTSTRAP_POD}" \
  -n "${AGENT_NAMESPACE}" --timeout=180s

echo "Submitting enrollment request..."
printf '%s\n' "${ENROLLMENT_TOKEN}" |
  kubectl exec -i "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- \
    python -m remote_agent.enroll

ENROLLMENT_TOKEN=""

echo "Retrieving issued identity files..."
kubectl exec "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- \
  cat /tmp/identity/tls.crt > "${TEMP_DIR}/tls.crt"

kubectl exec "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- \
  cat /tmp/identity/tls.key > "${TEMP_DIR}/tls.key"

kubectl exec "${BOOTSTRAP_POD}" -n "${AGENT_NAMESPACE}" -- \
  cat /tmp/identity/ca.crt > "${TEMP_DIR}/ca.crt"

chmod 600 "${TEMP_DIR}/tls.key"
chmod 644 "${TEMP_DIR}/tls.crt" "${TEMP_DIR}/ca.crt"

[[ -s "${TEMP_DIR}/tls.crt" ]] || die "Issued client certificate is empty."
[[ -s "${TEMP_DIR}/tls.key" ]] || die "Issued private key is empty."
[[ -s "${TEMP_DIR}/ca.crt" ]] || die "Issued CA certificate is empty."

SECRET_ARGS=(
  --from-file=tls.crt="${TEMP_DIR}/tls.crt"
  --from-file=tls.key="${TEMP_DIR}/tls.key"
  --from-file=ca.crt="${TEMP_DIR}/ca.crt"
)

# Preserve the separately supplied Gateway CA for outbound WSS verification.
# The enrollment response ca.crt is the Agent CA, not the Gateway CA.
if [[ -n "${GATEWAY_CA_BUNDLE}" ]]; then
  cp -- "${GATEWAY_CA_BUNDLE}" "${TEMP_DIR}/gateway-ca.crt"
  chmod 644 "${TEMP_DIR}/gateway-ca.crt"
  [[ -s "${TEMP_DIR}/gateway-ca.crt" ]] || die "Gateway CA bundle is empty."
  SECRET_ARGS+=(--from-file=gateway-ca.crt="${TEMP_DIR}/gateway-ca.crt")
fi

echo "Updating identity Secret..."
kubectl create secret generic "${IDENTITY_SECRET_NAME}" \
  -n "${AGENT_NAMESPACE}" \
  "${SECRET_ARGS[@]}" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

kubectl get secret "${IDENTITY_SECRET_NAME}" \
  -n "${AGENT_NAMESPACE}" >/dev/null

echo "Deploying production agent..."
kubectl apply -f "${MANIFEST_DIR}/deployment.yaml"

if [[ "${AGENT_IMAGE}" != "${DEFAULT_IMAGE}" ]]; then
  kubectl set image "deployment/${DEPLOYMENT_NAME}" \
    "agent=${AGENT_IMAGE}" -n "${AGENT_NAMESPACE}"
fi

# Ensure the running process reloads the newly issued or rotated identity.
kubectl rollout restart "deployment/${DEPLOYMENT_NAME}" \
  -n "${AGENT_NAMESPACE}"

kubectl rollout status "deployment/${DEPLOYMENT_NAME}" \
  -n "${AGENT_NAMESPACE}" --timeout=180s

kubectl delete pod "${BOOTSTRAP_POD}" \
  -n "${AGENT_NAMESPACE}" --ignore-not-found=true --wait=false >/dev/null
BOOTSTRAP_POD=""

if [[ -n "${PLATFORM_CA_BUNDLE}" ]]; then
  kubectl delete configmap "${CA_CONFIGMAP_NAME}" \
    -n "${AGENT_NAMESPACE}" --ignore-not-found=true >/dev/null
fi

echo "============================================================"
echo "SUCCESS: Kube-InsightAI remote agent installed."
echo "Namespace : ${AGENT_NAMESPACE}"
echo "Cluster ID: ${CLUSTER_ID}"
echo "Agent ID  : ${AGENT_ID}"
echo "Note: Persistent mTLS connection routing is implemented in Batch 4."
echo "============================================================"
