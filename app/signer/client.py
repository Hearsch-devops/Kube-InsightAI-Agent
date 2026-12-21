"""Narrow client interface decoupling enrollment authority from CA key custody."""

from __future__ import annotations

import os
from typing import Protocol, runtime_checkable

from app.signer.errors import SignerConfigurationError
from app.signer.models import SignedCertificateResponse, SigningRequest
from app.signer.service import CASignerService


@runtime_checkable
class CASignerClient(Protocol):
    """Narrow signing contract consumed by enrollment_service.

    Implementations may run over authenticated mTLS HTTPS to the isolated signer
    service (production default, Batch 3+) or in-process for isolated unit tests.
    """

    def sign_client_certificate(
        self,
        request: SigningRequest,
    ) -> SignedCertificateResponse: ...


class InProcessCASignerClient:
    """In-process adapter backed by CASignerService.

    Retained strictly for isolated unit tests. MUST NOT be used as an automatic
    fallback when remote mTLS signer configuration or connectivity fails.
    """

    def __init__(self, service: CASignerService | None = None) -> None:
        self._service = service

    def __repr__(self) -> str:
        initialized = self._service is not None
        return f"InProcessCASignerClient(initialized={initialized})"

    __str__ = __repr__

    def _get_service(self) -> CASignerService:
        if self._service is None:
            self._service = CASignerService.from_env()
        return self._service

    def sign_client_certificate(
        self,
        request: SigningRequest,
    ) -> SignedCertificateResponse:
        return self._get_service().sign_client_certificate(request)


def get_default_signer_client() -> CASignerClient:
    """Return the configured signer client, defaulting to remote mTLS (fail closed).

    Production configuration requires:
      - SIGNER_TRANSPORT_MODE=remote (default when unset)
      - CA_SIGNER_URL=https://<signer-service>:8443
      - CA_SIGNER_CLIENT_CERT_PATH=<path>
      - CA_SIGNER_CLIENT_KEY_PATH=<path>
      - CA_SIGNER_CA_CERT_PATH=<path>

    Setting SIGNER_TRANSPORT_MODE=in_process is permitted only for isolated unit tests.
    There is NO automatic fallback from remote to in_process.
    """
    mode = os.getenv("SIGNER_TRANSPORT_MODE", "remote").strip().lower()
    if mode == "remote":
        from app.signer.transport import RemoteMTLSCASignerClient

        return RemoteMTLSCASignerClient.from_env()
    if mode == "in_process":
        return InProcessCASignerClient()
    raise SignerConfigurationError(
        f"Unsupported SIGNER_TRANSPORT_MODE {mode!r}; expected 'remote' or 'in_process'."
    )
