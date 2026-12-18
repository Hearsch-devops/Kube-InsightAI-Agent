import hashlib
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MAX_PEM_BYTES = 16 * 1024
DEFAULT_AGENT_CERT_TTL_HOURS = 24
MIN_RSA_KEY_SIZE = 2048


def _validate_ca_key_and_certificate(
    ca_cert: x509.Certificate,
    ca_key: object,
    now: datetime,
) -> None:
    """Ensure the configured CA certificate is valid and matches its signing key."""
    if ca_cert.not_valid_before_utc > now:
        raise CAConfigurationError("Configured CA certificate is not yet valid.")

    if ca_cert.not_valid_after_utc <= now:
        raise CAConfigurationError("Configured CA certificate has expired.")

    try:
        constraints = ca_cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound as exc:
        raise CAConfigurationError(
            "CA certificate is missing BasicConstraints."
        ) from exc

    if not constraints.ca:
        raise CAConfigurationError(
            "Configured certificate is not authorized as a CA."
        )

    try:
        key_usage = ca_cert.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
    except x509.ExtensionNotFound as exc:
        raise CAConfigurationError(
            "CA certificate is missing KeyUsage."
        ) from exc

    if not key_usage.key_cert_sign:
        raise CAConfigurationError(
            "CA certificate does not permit certificate signing."
        )

    if isinstance(ca_key, rsa.RSAPrivateKey):
        if ca_key.key_size < MIN_RSA_KEY_SIZE:
            raise CAConfigurationError(
                f"CA RSA private key must be at least {MIN_RSA_KEY_SIZE} bits."
            )
    elif not isinstance(
        ca_key,
        (
            ec.EllipticCurvePrivateKey,
            ed25519.Ed25519PrivateKey,
            ed448.Ed448PrivateKey,
        ),
    ):
        raise CAConfigurationError(
            "Unsupported CA private key algorithm."
        )

    cert_public_key = ca_cert.public_key()
    key_public_key = ca_key.public_key()

    cert_public_der = cert_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_public_der = key_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    if cert_public_der != key_public_der:
        raise CAConfigurationError(
            "CA private key does not match the configured CA certificate."
        )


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


def _get_cert_ttl_hours() -> int:
    raw = os.getenv("AGENT_CERT_TTL_HOURS", str(DEFAULT_AGENT_CERT_TTL_HOURS)).strip()
    try:
        ttl = int(raw)
    except ValueError as exc:
        raise CAConfigurationError(
            "AGENT_CERT_TTL_HOURS must be a positive integer."
        ) from exc
    if ttl <= 0 or ttl > 24 * 30:
        raise CAConfigurationError(
            "AGENT_CERT_TTL_HOURS must be between 1 and 720 hours."
        )
    return ttl


def _load_ca_material() -> tuple[x509.Certificate, object, str]:
    cert_path_raw = os.getenv("AGENT_CA_CERT_PATH", "").strip()
    key_path_raw = os.getenv("AGENT_CA_KEY_PATH", "").strip()
    key_passphrase_raw = os.getenv("AGENT_CA_KEY_PASSPHRASE")

    if not cert_path_raw or not key_path_raw:
        raise CAConfigurationError(
            "Central CA is not configured. Set AGENT_CA_CERT_PATH and AGENT_CA_KEY_PATH "
            "to mounted secret files."
        )

    cert_path = Path(cert_path_raw)
    key_path = Path(key_path_raw)

    if not cert_path.is_file() or not key_path.is_file():
        raise CAConfigurationError(
            "Configured CA certificate or private key file does not exist."
        )

    try:
        ca_cert_bytes = cert_path.read_bytes()
        ca_cert = x509.load_pem_x509_certificate(ca_cert_bytes)
    except Exception as exc:
        raise CAConfigurationError("Failed to load CA certificate.") from exc

    password = key_passphrase_raw.encode("utf-8") if key_passphrase_raw else None
    try:
        ca_key = serialization.load_pem_private_key(
            key_path.read_bytes(),
            password=password,
        )
    except Exception as exc:
        raise CAConfigurationError("Failed to load CA private key.") from exc

    now = datetime.now(timezone.utc)
    _validate_ca_key_and_certificate(ca_cert, ca_key, now)

    return ca_cert, ca_key, ca_cert_bytes.decode("utf-8")


def _check_key_strength(public_key: object) -> None:
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < MIN_RSA_KEY_SIZE:
            raise CSRValidationError(
                f"RSA public key must be at least {MIN_RSA_KEY_SIZE} bits."
            )
    elif isinstance(public_key, (ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return
    else:
        raise CSRValidationError("Unsupported public key algorithm.")


def _public_key_der(public_key: object) -> bytes:
    return public_key.public_bytes(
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

    # Extra explicit signature sanity check where supported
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
    """Validate a remote agent CSR and sign a short-lived mTLS client certificate."""
    csr = validate_public_key_and_csr(public_key_pem, csr_pem)
    ca_cert, ca_key, ca_cert_pem = _load_ca_material()

    ttl_hours = _get_cert_ttl_hours()
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=1)
    expires_at = min(now + timedelta(hours=ttl_hours), ca_cert.not_valid_after_utc)

    if expires_at <= now:
        raise CAConfigurationError(
            "CA certificate remaining validity is insufficient to issue client certificates."
        )

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{agent_id}"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cluster_id}"),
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
                        f"urn:kube-insightai:cluster:{cluster_id}:agent:{agent_id}"
                    )
                ]
            ),
            critical=False,
        )
    )

    if isinstance(ca_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        certificate = builder.sign(private_key=ca_key, algorithm=None)
    else:
        certificate = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())

    cert_der = certificate.public_bytes(serialization.Encoding.DER)
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    fingerprint = hashlib.sha256(cert_der).hexdigest()
    serial_hex = format(certificate.serial_number, "x")

    return SignedClientCertificate(
        certificate_pem=cert_pem,
        ca_certificate_pem=ca_cert_pem,
        serial_number=serial_hex,
        fingerprint_sha256=fingerprint,
        expires_at=expires_at,
    )
