"""Isolated CA signer service owning CA private-key material and signing policy."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.signer.config import MAX_PEM_BYTES, SignerConfig
from app.signer.custody import (
    CAKeyMaterial,
    cert_not_after_utc,
    cert_not_before_utc,
    public_key_spki_der,
)
from app.signer.errors import SignerConfigurationError, SignerValidationError
from app.signer.models import SignedCertificateResponse, SigningRequest


class CASignerService:
    """Owns loaded CA private-key material and enforces certificate signing policy.

    Private-key material is encapsulated inside self._key_material and is never
    exposed through attributes, representations, logs, exceptions, or return values.
    """

    def __init__(
        self,
        config: SignerConfig,
        *,
        key_material: CAKeyMaterial | None = None,
        now: datetime | None = None,
    ) -> None:
        self._config = config
        if key_material is not None:
            self._key_material = key_material
        else:
            self._key_material = CAKeyMaterial.load_and_validate(config, now=now)

    def __repr__(self) -> str:
        return (
            "CASignerService("
            f"issuer_cert_sha256={self._key_material.issuer_cert_sha256!r}, "
            f"cert_ttl_hours={self._config.cert_ttl_hours})"
        )

    __str__ = __repr__

    @classmethod
    def from_env(cls, *, now: datetime | None = None) -> CASignerService:
        """Initialize the signer service from environment configuration and fail closed."""
        return cls(SignerConfig.from_env(), now=now)

    @property
    def ca_certificate_pem(self) -> str:
        """Return only the public CA certificate PEM."""
        return self._key_material.ca_certificate_pem

    @property
    def issuer_cert_sha256(self) -> str:
        """Return the SHA-256 hex digest of the public CA certificate DER."""
        return self._key_material.issuer_cert_sha256

    def _validate_uuid(self, raw_value: str, field_name: str) -> uuid.UUID:
        if not isinstance(raw_value, str) or not raw_value.strip():
            raise SignerValidationError(f"{field_name} must be a valid UUID.")
        try:
            return uuid.UUID(raw_value.strip())
        except ValueError as exc:
            raise SignerValidationError(f"{field_name} must be a valid UUID.") from exc

    def _check_subject_key_strength(self, public_key: object) -> None:
        if isinstance(public_key, rsa.RSAPublicKey):
            if public_key.key_size < self._config.min_rsa_key_size:
                raise SignerValidationError(
                    f"RSA public key must be at least {self._config.min_rsa_key_size} bits."
                )
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            if public_key.curve.key_size < self._config.min_ec_key_size:
                raise SignerValidationError(
                    f"EC public key curve must be at least {self._config.min_ec_key_size} bits."
                )
        elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            return
        else:
            raise SignerValidationError("Unsupported public key algorithm.")

    def _validate_request(
        self,
        request: SigningRequest,
    ) -> tuple[uuid.UUID, uuid.UUID, x509.CertificateSigningRequest]:
        cluster_uuid = self._validate_uuid(request.cluster_id, "cluster_id")
        agent_uuid = self._validate_uuid(request.agent_id, "agent_id")
        if request.enrollment_tx_id is not None:
            self._validate_uuid(request.enrollment_tx_id, "enrollment_tx_id")

        if not request.public_key_pem or not request.csr_pem:
            raise SignerValidationError("Public key and CSR are required.")

        pub_bytes = request.public_key_pem.encode("utf-8")
        csr_bytes = request.csr_pem.encode("utf-8")
        if len(pub_bytes) > MAX_PEM_BYTES or len(csr_bytes) > MAX_PEM_BYTES:
            raise SignerValidationError(
                "Submitted PEM payload exceeds maximum allowed size."
            )

        try:
            submitted_key = serialization.load_pem_public_key(pub_bytes)
        except Exception as exc:
            raise SignerValidationError("Invalid PEM-encoded public key.") from exc

        self._check_subject_key_strength(submitted_key)

        try:
            csr = x509.load_pem_x509_csr(csr_bytes)
        except Exception as exc:
            raise SignerValidationError("Invalid PEM-encoded CSR.") from exc

        if not csr.is_signature_valid:
            raise SignerValidationError("CSR signature verification failed.")

        csr_key = csr.public_key()
        self._check_subject_key_strength(csr_key)

        if public_key_spki_der(submitted_key) != public_key_spki_der(csr_key):
            raise SignerValidationError(
                "CSR public key does not match submitted public key."
            )

        if isinstance(csr_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            try:
                csr_key.verify(csr.signature, csr.tbs_certrequest_bytes)
            except InvalidSignature as exc:
                raise SignerValidationError("CSR signature verification failed.") from exc

        return cluster_uuid, agent_uuid, csr

    def sign_client_certificate(
        self,
        request: SigningRequest,
        *,
        now: datetime | None = None,
    ) -> SignedCertificateResponse:
        """Validate a signing request and issue a short-lived mTLS client certificate.

        Subject DN, SAN URI, BasicConstraints, KeyUsage, ExtendedKeyUsage, and TTL
        are strictly enforced by signer policy and cannot be overridden by callers.
        """
        cluster_uuid, agent_uuid, csr = self._validate_request(request)

        ca_cert = self._key_material.ca_certificate
        current_time = now or datetime.now(timezone.utc)

        if cert_not_before_utc(ca_cert) > current_time:
            raise SignerConfigurationError("Configured CA certificate is not yet valid.")

        ca_not_after = cert_not_after_utc(ca_cert)
        if ca_not_after <= current_time:
            raise SignerConfigurationError("Configured CA certificate has expired.")

        not_before = current_time - timedelta(minutes=1)
        expires_at = min(
            current_time + timedelta(hours=self._config.cert_ttl_hours),
            ca_not_after,
        )
        if expires_at <= current_time:
            raise SignerConfigurationError(
                "CA certificate remaining validity is insufficient to issue client certificates."
            )

        cluster_id_str = str(cluster_uuid)
        agent_id_str = str(agent_uuid)

        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{agent_id_str}"),
                x509.NameAttribute(
                    NameOID.ORGANIZATIONAL_UNIT_NAME,
                    f"cluster:{cluster_id_str}",
                ),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kube-InsightAI"),
            ]
        )

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(expires_at)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=True,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.UniformResourceIdentifier(
                            f"urn:kube-insightai:cluster:{cluster_id_str}:agent:{agent_id_str}"
                        )
                    ]
                ),
                critical=False,
            )
        )

        try:
            certificate = self._key_material.sign_certificate_builder(builder)
        except Exception:
            # Never propagate raw cryptographic backend details that could leak context.
            raise SignerConfigurationError("CA signing operation failed.") from None

        cert_der = certificate.public_bytes(serialization.Encoding.DER)
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        fingerprint = hashlib.sha256(cert_der).hexdigest()
        serial_hex = format(certificate.serial_number, "x")

        return SignedCertificateResponse(
            certificate_pem=cert_pem,
            ca_certificate_pem=self._key_material.ca_certificate_pem,
            serial_number=serial_hex,
            fingerprint_sha256=fingerprint,
            expires_at=expires_at,
            issuer_cert_sha256=self._key_material.issuer_cert_sha256,
        )
