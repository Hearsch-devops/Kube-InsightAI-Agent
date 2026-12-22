#!/usr/bin/env bash
# Offline, idempotent bootstrap generator for the AUTH-03-A1 internal mTLS PKI.
#
# Creates a dedicated internal mTLS CA (separate from the Agent CA) and issues:
#   1. ca.crt / ca.key               (internal mTLS CA; never reuse Agent CA key)
#   2. tls.crt / tls.key             (central agent client cert, CN=enrollment-authority, EKU=clientAuth)
#   3. server-tls.crt / server-tls.key (ca-signer server cert, CN=kube-insightai-ca-signer,
#                                       DNS SAN=kube-insightai-ca-signer.kube-insightai-ca-signer.svc.cluster.local,
#                                       EKU=serverAuth)
#
# Safety invariants:
#   - Refuses to run inside a Git working tree unless --allow-dir is explicitly passed.
#   - Refuses to overwrite existing certificates/keys unless --rotate is explicitly passed.
#   - Uses umask 077 and chmod 600 on all private keys.
#   - Never prints private key contents.

set -euo pipefail
umask 077

OUT_DIR="${HOME}/kube-insightai-signer-mtls"
DAYS="365"
ROTATE="0"
SIGNER_SERVICE_NAME="kube-insightai-ca-signer"
SIGNER_NAMESPACE="kube-insightai-ca-signer"
SIGNER_FQDN="${SIGNER_SERVICE_NAME}.${SIGNER_NAMESPACE}.svc.cluster.local"
CALLER_CN="enrollment-authority"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --days)
            DAYS="$2"
            shift 2
            ;;
        --rotate)
            ROTATE="1"
            shift
            ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *)
            echo "ERROR: Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

if [[ -d "${OUT_DIR}/.git" ]] || git -C "$OUT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "ERROR: Refusing to generate private keys inside a Git repository: ${OUT_DIR}" >&2
    exit 1
fi

EXISTING=()
for f in ca.crt ca.key tls.crt tls.key server-tls.crt server-tls.key; do
    if [[ -e "${OUT_DIR}/${f}" ]]; then
        EXISTING+=("${f}")
    fi
done

if [[ "${#EXISTING[@]}" -gt 0 && "${ROTATE}" != "1" ]]; then
    echo "Existing mTLS material detected in ${OUT_DIR}: ${EXISTING[*]}"
    echo "Refusing to overwrite/rotate existing material (pass --rotate to regenerate intentionally)."
    exit 0
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# 1. Internal mTLS CA (ECDSA P-256)
openssl ecparam -name prime256v1 -genkey -noout -out "${WORK_DIR}/ca.key"
openssl req -x509 -new -key "${WORK_DIR}/ca.key" -sha256 -days "${DAYS}" \
    -subj "/CN=kube-insightai-signer-internal-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "${WORK_DIR}/ca.crt"

# 2. Central agent signer-client identity (CN=enrollment-authority, clientAuth)
cat > "${WORK_DIR}/client.ext" << 'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "${WORK_DIR}/tls.key"
openssl req -new -key "${WORK_DIR}/tls.key" -subj "/CN=${CALLER_CN}" -out "${WORK_DIR}/client.csr"
openssl x509 -req -in "${WORK_DIR}/client.csr" \
    -CA "${WORK_DIR}/ca.crt" -CAkey "${WORK_DIR}/ca.key" -CAcreateserial \
    -days "${DAYS}" -sha256 -extfile "${WORK_DIR}/client.ext" \
    -out "${WORK_DIR}/tls.crt"

# 3. CA signer HTTPS server certificate (short CN <= 64 chars; full FQDN in DNS SAN)
cat > "${WORK_DIR}/server.ext" << EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:${SIGNER_FQDN},DNS:${SIGNER_SERVICE_NAME}
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "${WORK_DIR}/server-tls.key"
openssl req -new -key "${WORK_DIR}/server-tls.key" \
    -subj "/CN=${SIGNER_SERVICE_NAME}" \
    -out "${WORK_DIR}/server.csr"
openssl x509 -req -in "${WORK_DIR}/server.csr" \
    -CA "${WORK_DIR}/ca.crt" -CAkey "${WORK_DIR}/ca.key" -CAcreateserial \
    -days "${DAYS}" -sha256 -extfile "${WORK_DIR}/server.ext" \
    -out "${WORK_DIR}/server-tls.crt"

# 4. Verify trust chain before moving files into OUT_DIR
openssl verify -CAfile "${WORK_DIR}/ca.crt" "${WORK_DIR}/tls.crt" "${WORK_DIR}/server-tls.crt" >/dev/null

for f in ca.crt ca.key tls.crt tls.key server-tls.crt server-tls.key; do
    cp "${WORK_DIR}/${f}" "${OUT_DIR}/${f}"
done
chmod 600 "${OUT_DIR}/ca.key" "${OUT_DIR}/tls.key" "${OUT_DIR}/server-tls.key"
chmod 644 "${OUT_DIR}/ca.crt" "${OUT_DIR}/tls.crt" "${OUT_DIR}/server-tls.crt"

echo "Generated and verified internal mTLS bootstrap material in ${OUT_DIR}."
echo "Jenkins Secret file credential mapping:"
echo "  SIGNER_SERVER_CERT     <- ${OUT_DIR}/server-tls.crt"
echo "  SIGNER_SERVER_KEY      <- ${OUT_DIR}/server-tls.key"
echo "  SIGNER_CLIENT_CA_CERT  <- ${OUT_DIR}/ca.crt"
echo "  SIGNER_CLIENT_CERT     <- ${OUT_DIR}/tls.crt"
echo "  SIGNER_CLIENT_KEY      <- ${OUT_DIR}/tls.key"
echo "  SIGNER_SERVER_CA_CERT  <- ${OUT_DIR}/ca.crt"
