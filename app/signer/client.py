"""Narrow client interface decoupling enrollment authority from CA key custody."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from app.signer.models import SignedCertificateResponse, SigningRequest
from app.signer.service import CASignerService


@runtime_checkable
class CASignerClient(Protocol):
    """Narrow signing contract consumed by enrollment_service.

    Implementations may run in-process (Batch 2) or over authenticated mTLS RPC
    to a dedicated signer workload (Batch 3/4) without exposing CA private keys.
    """

    def sign_client_certificate(
        self,
        request: SigningRequest,
    ) -> SignedCertificateResponse: ...


class InProcessCASignerClient:
    """In-process adapter backed by CASignerService.

    Lazily initializes CASignerService from environment configuration on first
    use when no explicit service instance is provided, keeping startup import-safe
    while still failing closed on missing or invalid CA material.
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
    """Return the default narrow signer client instance."""
    return InProcessCASignerClient()
