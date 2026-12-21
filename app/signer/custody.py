"""CA private-key custody and strict startup keypair validation.

Security invariants:
- CA private key bytes are loaded directly from disk into memory (no temp files).
- Private key is NEVER exposed via __repr__, __str__, logs, exceptions, or getters.
- Missing or invalid CA material fails closed; a replacement CA is never generated.
- Restrictive POSIX file permissions are enforced on the private key file (no group
  write, no world read/write/exec; permits 0400, 0440, 0600).
"""

from __future__ import annotations

import hashlib
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

from app.signer.config import SignerConfig
from app.signer.errors import SignerConfigurationError

# Disallow group-write (0o020) and any world access (0o007); allow 0400/0440/0600.
_FORBIDDEN_KEY_MODE_BITS = 0o027


def cert_not_before_utc(cert: x509.Certificate) -> datetime:
    """Return timezone-aware UTC notBefore across cryptography 38.x and 45.x+."""
    dt = getattr(cert, "not_valid_before_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_before.replace(tzinfo=timezone.utc)


def cert_not_after_utc(cert: x509.Certificate) -> datetime:
    """Return timezone-aware UTC notAfter across cryptography 38.x and 45.x+."""
    dt = getattr(cert, "not_valid_after_utc", None)
    if dt is not None:
        return dt
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def public_key_spki_der(public_key: object) -> bytes:
    return public_key.public_bytes(  # type: ignore[attr-defined]
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def validate_ca_key_and_certificate(
    ca_cert: x509.Certificate,
    ca_key: object,
    *,
    now: datetime,
    min_rsa_key_size: int = 2048,
    min_ec_key_size: int = 256,
) -> None:
    """Verify all ADR-AUTH-03-A1 startup CA invariants."""
    if cert_not_before_utc(ca_cert) > now:
        raise SignerConfigurationError("Configured CA certificate is not yet valid.")

    if cert_not_after_utc(ca_cert) <= now:
        raise SignerConfigurationError("Configured CA certificate has expired.")

    try:
        constraints = ca_cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound as exc:
        raise SignerConfigurationError(
            "CA certificate is missing BasicConstraints."
        ) from exc

    if not constraints.ca:
        raise SignerConfigurationError(
            "Configured certificate is not authorized as a CA (BasicConstraints.ca=False)."
        )

    try:
        key_usage = ca_cert.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
    except x509.ExtensionNotFound as exc:
        raise SignerConfigurationError("CA certificate is missing KeyUsage.") from exc

    if not key_usage.key_cert_sign:
        raise SignerConfigurationError(
            "CA certificate does not permit certificate signing (keyCertSign=False)."
        )

    if isinstance(ca_key, rsa.RSAPrivateKey):
        if ca_key.key_size < min_rsa_key_size:
            raise SignerConfigurationError(
                f"CA RSA private key must be at least {min_rsa_key_size} bits."
            )
    elif isinstance(ca_key, ec.EllipticCurvePrivateKey):
        if ca_key.curve.key_size < min_ec_key_size:
            raise SignerConfigurationError(
                f"CA EC private key curve must be at least {min_ec_key_size} bits."
            )
    elif not isinstance(ca_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
        raise SignerConfigurationError("Unsupported CA private key algorithm.")

    if public_key_spki_der(ca_cert.public_key()) != public_key_spki_der(ca_key.public_key()):
        raise SignerConfigurationError(
            "CA private key does not match the configured CA certificate."
        )


def _check_key_file_permissions(key_path: Path) -> None:
    if os.name != "posix":
        return
    try:
        mode = stat.S_IMODE(key_path.stat().st_mode)
    except OSError as exc:
        raise SignerConfigurationError("Unable to inspect CA private key permissions.") from exc

    if mode & _FORBIDDEN_KEY_MODE_BITS:
        raise SignerConfigurationError(
            "CA private key file permissions are too permissive."
        )


class CAKeyMaterial:
    """Encapsulated CA signing material owned exclusively by CASignerService.

    Does not expose the raw private key object or bytes outside this module.
    """

    def __init__(
        self,
        *,
        ca_cert: x509.Certificate,
        ca_key: object,
        ca_cert_pem: str,
        issuer_cert_sha256: str,
    ) -> None:
        self._ca_cert = ca_cert
        self._ca_key = ca_key
        self._ca_cert_pem = ca_cert_pem
        self._issuer_cert_sha256 = issuer_cert_sha256

    def __repr__(self) -> str:
        return (
            "CAKeyMaterial("
            f"issuer_cert_sha256={self._issuer_cert_sha256!r}, "
            "ca_key='<REDACTED>')"
        )

    __str__ = __repr__

    @property
    def ca_certificate(self) -> x509.Certificate:
        return self._ca_cert

    @property
    def ca_certificate_pem(self) -> str:
        return self._ca_cert_pem

    @property
    def issuer_cert_sha256(self) -> str:
        return self._issuer_cert_sha256

    def sign_certificate_builder(self, builder: x509.CertificateBuilder) -> x509.Certificate:
        """Sign an already-validated X.509 certificate builder without exposing the key."""
        if isinstance(self._ca_key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
            return builder.sign(private_key=self._ca_key, algorithm=None)
        return builder.sign(private_key=self._ca_key, algorithm=hashes.SHA256())

    @classmethod
    def load_and_validate(cls, config: SignerConfig, *, now: datetime | None = None) -> CAKeyMaterial:
        cert_path = Path(config.ca_cert_path)
        key_path = Path(config.ca_key_path)

        if not cert_path.is_file():
            raise SignerConfigurationError("Configured CA certificate file does not exist.")
        if not key_path.is_file():
            raise SignerConfigurationError("Configured CA private key file does not exist.")

        if config.enforce_key_file_permissions:
            _check_key_file_permissions(key_path)

        try:
            ca_cert_bytes = cert_path.read_bytes()
            ca_cert = x509.load_pem_x509_certificate(ca_cert_bytes)
        except Exception as exc:
            raise SignerConfigurationError("Failed to parse configured CA certificate.") from exc

        try:
            key_bytes = key_path.read_bytes()
            ca_key = serialization.load_pem_private_key(
                key_bytes,
                password=config.ca_key_passphrase,
            )
        except Exception as exc:
            # Deliberately drop underlying exception details to prevent secret leakage.
            raise SignerConfigurationError("Failed to parse configured CA private key.") from None

        check_time = now or datetime.now(timezone.utc)
        validate_ca_key_and_certificate(
            ca_cert,
            ca_key,
            now=check_time,
            min_rsa_key_size=config.min_rsa_key_size,
            min_ec_key_size=config.min_ec_key_size,
        )

        issuer_der = ca_cert.public_bytes(serialization.Encoding.DER)
        issuer_sha256 = hashlib.sha256(issuer_der).hexdigest()
        return cls(
            ca_cert=ca_cert,
            ca_key=ca_key,
            ca_cert_pem=ca_cert_bytes.decode("utf-8"),
            issuer_cert_sha256=issuer_sha256,
        )

def verify_cert_issued_by(
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
) -> None:
    """Verify cert was directly signed by issuer_cert across cryptography 38.x and 45.x+."""
    if hasattr(cert, "verify_directly_issued_by"):
        cert.verify_directly_issued_by(issuer_cert)
        return
    if cert.issuer != issuer_cert.subject:
        raise ValueError("Certificate issuer DN does not match CA subject DN.")
    issuer_pub = issuer_cert.public_key()
    from cryptography.hazmat.primitives.asymmetric import padding as _asym_padding
    if isinstance(issuer_pub, rsa.RSAPublicKey):
        issuer_pub.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            _asym_padding.PKCS1v15(),
            cert.signature_hash_algorithm,  # type: ignore[arg-type]
        )
    elif isinstance(issuer_pub, ec.EllipticCurvePublicKey):
        issuer_pub.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),  # type: ignore[arg-type]
        )
    elif isinstance(issuer_pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes)
    else:
        raise ValueError("Unsupported CA signature algorithm.")
