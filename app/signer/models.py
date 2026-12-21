"""Minimal request and response data models for the CA signer interface."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class SigningRequest:
    """Minimum information required to request an agent client certificate.

    Callers cannot pass arbitrary certificate subjects, extensions, or TTL overrides.
    """

    cluster_id: str
    agent_id: str
    public_key_pem: str
    csr_pem: str
    enrollment_tx_id: str | None = None

    def __repr__(self) -> str:
        return (
            "SigningRequest("
            f"cluster_id={self.cluster_id!r}, "
            f"agent_id={self.agent_id!r}, "
            f"enrollment_tx_id={self.enrollment_tx_id!r}, "
            "public_key_pem='<REDACTED>', "
            "csr_pem='<REDACTED>')"
        )


@dataclass(frozen=True)
class SignedCertificateResponse:
    """Public-only output returned by the signer. Never contains CA private-key material."""

    certificate_pem: str
    ca_certificate_pem: str
    serial_number: str
    fingerprint_sha256: str
    expires_at: datetime
    issuer_cert_sha256: str
