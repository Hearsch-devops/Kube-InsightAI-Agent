"""ASGI entrypoint for the isolated Kube-InsightAI CA signer service.

Started by kubernetes-manifests/ca-signer/deployment.yaml via:
    uvicorn app.signer.main:app --host 0.0.0.0 --port 8443 \
        --http app.signer.tls_protocol:MTLSHeaderSanitizingH11Protocol \
        --ssl-certfile /etc/kube-insightai/server-tls/tls.crt \
        --ssl-keyfile /etc/kube-insightai/server-tls/tls.key \
        --ssl-ca-certs /etc/kube-insightai/server-tls/client-ca.crt \
        --ssl-cert-reqs 2

Fails closed if CA material, client trust CA, or caller allowlist is missing.
Exposes only POST /v1/sign-client-certificate (no docs/OpenAPI schema).
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI

from app.signer.errors import SignerConfigurationError
from app.signer.service import CASignerService
from app.signer.transport import create_signer_app


def _parse_allowlist(raw: str) -> frozenset[str]:
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def build_signer_app_from_env() -> FastAPI:
    """Build the FastAPI mTLS signer app strictly from environment configuration."""
    client_ca_path = os.getenv("SIGNER_CLIENT_CA_CERT_PATH", "").strip()
    if not client_ca_path:
        raise SignerConfigurationError(
            "SIGNER_CLIENT_CA_CERT_PATH is required to authenticate mTLS callers."
        )

    ca_file = Path(client_ca_path)
    if not ca_file.is_file():
        raise SignerConfigurationError(
            "Configured SIGNER_CLIENT_CA_CERT_PATH file does not exist."
        )

    allowed_cns = _parse_allowlist(os.getenv("SIGNER_ALLOWED_CALLER_CNS", ""))
    allowed_san_uris = _parse_allowlist(os.getenv("SIGNER_ALLOWED_CALLER_SAN_URIS", ""))
    if not allowed_cns and not allowed_san_uris:
        raise SignerConfigurationError(
            "At least one of SIGNER_ALLOWED_CALLER_CNS or "
            "SIGNER_ALLOWED_CALLER_SAN_URIS must be configured."
        )

    client_ca_pem = ca_file.read_bytes()
    signer_service = CASignerService.from_env()
    return create_signer_app(
        signer_service,
        client_ca_cert_pem=client_ca_pem,
        allowed_caller_cns=allowed_cns,
        allowed_caller_san_uris=allowed_san_uris,
    )


app = build_signer_app_from_env()
