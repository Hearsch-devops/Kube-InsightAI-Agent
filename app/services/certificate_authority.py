"""Compatibility facade for certificate authority validation and error types.

ADR-AUTH-03-A1 Batch 2: All CA private-key loading, custody, startup validation,
and certificate signing live exclusively inside ``app.signer``. This module
retains public CSR validation helpers, exception types, and compatibility wrapper
``sign_agent_csr`` delegating to the narrow ``app.signer`` client interface.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

from app.signer import (
    SignerAuthorizationError,
    SignerConfigurationError,
    SignerValidationError,
    SigningRequest,
    get_default_signer_client,
)
from app.signer.config import MAX_PEM_BYTES, MIN_EC_KEY_SIZE, MIN_RSA_KEY_SIZE


class CertificateAuthorityError(Exception):
    """Base exception for certificate authority operations."""


class CAConfigurationError(CertificateAuthorityError):
    """Raised when the central CA certificate or private key is not configured."""


class CSRValidationError(CertificateAuthorityError):
    """Raised when a submitted public key or CSR fails validation."""


@dataclass(frozen=True)
class SignedClientCertificate:
    certificate_pem: str
    ca_certificate_pem: str
    serial_number: str
    fingerprint_sha256: str
    expires_at: datetime


def _check_key_strength(public_key: object) -> None:
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < MIN_RSA_KEY_SIZE:
            raise CSRValidationError(
                f"RSA public key must be at least {MIN_RSA_KEY_SIZE} bits."
            )
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.key_size < MIN_EC_KEY_SIZE:
            raise CSRValidationError(
                f"EC public key curve must be at least {MIN_EC_KEY_SIZE} bits."
            )
    elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return
    else:
        raise CSRValidationError("Unsupported public key algorithm.")


def _public_key_der(public_key: object) -> bytes:
    return public_key.public_bytes(  # type: ignore[attr-defined]
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def validate_public_key_and_csr(
    public_key_pem: str,
    csr_pem: str,
) -> x509.CertificateSigningRequest:
    """Validate PEM public key, PEM CSR, key match, and CSR self-signature."""
    if not public_key_pem or not csr_pem:
        raise CSRValidationError("Public key and CSR are required.")

    pub_bytes = public_key_pem.encode("utf-8")
    csr_bytes = csr_pem.encode("utf-8")
    if len(pub_bytes) > MAX_PEM_BYTES or len(csr_bytes) > MAX_PEM_BYTES:
        raise CSRValidationError("Submitted PEM payload exceeds maximum allowed size.")

    try:
        submitted_key = serialization.load_pem_public_key(pub_bytes)
    except Exception as exc:
        raise CSRValidationError("Invalid PEM-encoded public key.") from exc

    _check_key_strength(submitted_key)

    try:
        csr = x509.load_pem_x509_csr(csr_bytes)
    except Exception as exc:
        raise CSRValidationError("Invalid PEM-encoded CSR.") from exc

    if not csr.is_signature_valid:
        raise CSRValidationError("CSR signature verification failed.")

    csr_key = csr.public_key()
    _check_key_strength(csr_key)

    if _public_key_der(submitted_key) != _public_key_der(csr_key):
        raise CSRValidationError("CSR public key does not match submitted public key.")

    if isinstance(csr_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        try:
            csr_key.verify(csr.signature, csr.tbs_certrequest_bytes)
        except InvalidSignature as exc:
            raise CSRValidationError("CSR signature verification failed.") from exc

    return csr


def sign_agent_csr(
    *,
    cluster_id: str,
    agent_id: str,
    public_key_pem: str,
    csr_pem: str,
) -> SignedClientCertificate:
    """Delegate CSR signing to the isolated app.signer client interface.

    This module no longer loads or accesses CA private-key material directly.
    """
    client = get_default_signer_client()
    try:
        signed = client.sign_client_certificate(
            SigningRequest(
                cluster_id=cluster_id,
                agent_id=agent_id,
                public_key_pem=public_key_pem,
                csr_pem=csr_pem,
            )
        )
    except SignerValidationError as exc:
        raise CSRValidationError(str(exc)) from exc
    except (SignerConfigurationError, SignerAuthorizationError) as exc:
        raise CAConfigurationError(str(exc)) from exc

    return SignedClientCertificate(
        certificate_pem=signed.certificate_pem,
        ca_certificate_pem=signed.ca_certificate_pem,
        serial_number=signed.serial_number,
        fingerprint_sha256=signed.fingerprint_sha256,
        expires_at=signed.expires_at,
    )
