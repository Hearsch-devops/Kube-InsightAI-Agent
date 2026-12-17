"""Local key generation, CSR creation, certificate validation, and atomic identity storage."""

from __future__ import annotations

import logging
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from remote_agent.schemas import EnrollmentPayload, EnrollmentResponse

logger = logging.getLogger(__name__)


class IdentityError(RuntimeError):
    """Raised when local agent identity material is invalid or cannot be processed."""


@dataclass(frozen=True)
class CertificateStatus:
    valid: bool
    expires_at: datetime | None
    reason: str | None = None
    subject_cn: str | None = None


@dataclass(frozen=True)
class LocalIdentityRequest:
    """Generated locally; private_key_pem must never be sent over the network."""

    private_key_pem: bytes
    public_key_pem: str
    csr_pem: str


def generate_key_and_csr(
    *,
    cluster_id: str,
    agent_id: str,
    key_type: str = "ec",
) -> LocalIdentityRequest:
    """Generate a private key locally and build a matching signed CSR."""
    if key_type == "ec":
        private_key = ec.generate_private_key(ec.SECP256R1())
    elif key_type == "rsa":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        raise IdentityError(f"Unsupported key type: {key_type}")

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{agent_id}"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"cluster:{cluster_id}"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kube-InsightAI"),
        ]
    )

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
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
        .sign(private_key, hashes.SHA256())
    )

    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    return LocalIdentityRequest(
        private_key_pem=private_key_pem,
        public_key_pem=public_key_pem,
        csr_pem=csr_pem,
    )


def build_enrollment_payload(
    *,
    cluster_id: str,
    agent_id: str,
    enrollment_token: str,
    identity_request: LocalIdentityRequest,
    agent_version: str | None = None,
) -> EnrollmentPayload:
    """Build the Batch 2 enrollment request strictly excluding the private key."""
    return EnrollmentPayload(
        cluster_id=cluster_id,
        enrollment_token=enrollment_token,
        agent_id=agent_id,
        public_key=identity_request.public_key_pem,
        csr=identity_request.csr_pem,
        agent_version=agent_version,
    )


def validate_certificate_bundle(
    *,
    certificate_pem: str | bytes,
    ca_certificate_pem: str | bytes,
    expected_agent_id: str | None = None,
    expected_cluster_id: str | None = None,
    now: datetime | None = None,
) -> CertificateStatus:
    """Validate client certificate format, expiry, CA signature, and optional identity."""
    check_time = now or datetime.now(timezone.utc)
    cert_bytes = (
        certificate_pem.encode("utf-8")
        if isinstance(certificate_pem, str)
        else certificate_pem
    )
    ca_bytes = (
        ca_certificate_pem.encode("utf-8")
        if isinstance(ca_certificate_pem, str)
        else ca_certificate_pem
    )

    try:
        cert = x509.load_pem_x509_certificate(cert_bytes)
    except Exception:
        return CertificateStatus(valid=False, expires_at=None, reason="invalid_client_certificate")

    try:
        ca_cert = x509.load_pem_x509_certificate(ca_bytes)
    except Exception:
        return CertificateStatus(valid=False, expires_at=None, reason="invalid_ca_certificate")

    if ca_cert.not_valid_after_utc <= check_time:
        return CertificateStatus(
            valid=False,
            expires_at=cert.not_valid_after_utc,
            reason="ca_certificate_expired",
        )

    if cert.not_valid_before_utc > check_time:
        return CertificateStatus(
            valid=False,
            expires_at=cert.not_valid_after_utc,
            reason="certificate_not_yet_valid",
        )

    if cert.not_valid_after_utc <= check_time:
        return CertificateStatus(
            valid=False,
            expires_at=cert.not_valid_after_utc,
            reason="certificate_expired",
        )

    try:
        cert.verify_directly_issued_by(ca_cert)
    except Exception:
        return CertificateStatus(
            valid=False,
            expires_at=cert.not_valid_after_utc,
            reason="ca_signature_verification_failed",
        )

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = cn_attrs[0].value if cn_attrs else None

    if expected_agent_id and subject_cn != f"agent:{expected_agent_id}":
        return CertificateStatus(
            valid=False,
            expires_at=cert.not_valid_after_utc,
            reason="agent_identity_mismatch",
            subject_cn=subject_cn,
        )

    if expected_cluster_id:
        ou_attrs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        subject_ou = ou_attrs[0].value if ou_attrs else None
        if subject_ou != f"cluster:{expected_cluster_id}":
            return CertificateStatus(
                valid=False,
                expires_at=cert.not_valid_after_utc,
                reason="cluster_identity_mismatch",
                subject_cn=subject_cn,
            )

    return CertificateStatus(
        valid=True,
        expires_at=cert.not_valid_after_utc,
        reason=None,
        subject_cn=subject_cn,
    )


def _atomic_write(target: Path, content: bytes, mode: int) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def save_identity_atomically(
    *,
    cert_path: Path,
    key_path: Path,
    ca_path: Path,
    certificate_pem: str | bytes,
    private_key_pem: bytes | None,
    ca_certificate_pem: str | bytes,
    expected_agent_id: str | None = None,
    expected_cluster_id: str | None = None,
) -> CertificateStatus:
    """Validate and atomically write certificate, CA certificate, and optional private key.

    Never overwrites existing valid files if validation fails.
    """
    status = validate_certificate_bundle(
        certificate_pem=certificate_pem,
        ca_certificate_pem=ca_certificate_pem,
        expected_agent_id=expected_agent_id,
        expected_cluster_id=expected_cluster_id,
    )
    if not status.valid:
        raise IdentityError(f"Refusing to persist invalid certificate bundle: {status.reason}")

    cert_bytes = (
        certificate_pem.encode("utf-8")
        if isinstance(certificate_pem, str)
        else certificate_pem
    )
    ca_bytes = (
        ca_certificate_pem.encode("utf-8")
        if isinstance(ca_certificate_pem, str)
        else ca_certificate_pem
    )

    if private_key_pem is not None:
        _atomic_write(key_path, private_key_pem, 0o400)
    _atomic_write(ca_path, ca_bytes, 0o444)
    _atomic_write(cert_path, cert_bytes, 0o444)
    return status


def inspect_local_certificate(
    *,
    cert_path: Path,
    ca_path: Path,
    expected_agent_id: str | None = None,
    expected_cluster_id: str | None = None,
) -> CertificateStatus:
    """Inspect certificates mounted on disk without exposing any private key material."""
    if not cert_path.is_file() or not ca_path.is_file():
        return CertificateStatus(valid=False, expires_at=None, reason="certificate_files_missing")
    try:
        cert_bytes = cert_path.read_bytes()
        ca_bytes = ca_path.read_bytes()
    except OSError:
        return CertificateStatus(valid=False, expires_at=None, reason="certificate_files_unreadable")
    return validate_certificate_bundle(
        certificate_pem=cert_bytes,
        ca_certificate_pem=ca_bytes,
        expected_agent_id=expected_agent_id,
        expected_cluster_id=expected_cluster_id,
    )


def submit_enrollment(
    *,
    api_url: str,
    payload: EnrollmentPayload,
    ca_bundle_path: str | None = None,
    timeout_seconds: int = 30,
    http_client: Any | None = None,
) -> EnrollmentResponse:
    """Submit CSR and public key to the Batch 2 POST /api/clusters/enroll endpoint.

    TLS certificate verification is strictly enforced (never verify=False).
    """
    url = f"{api_url.rstrip('/')}/api/clusters/enroll"
    verify: bool | str = ca_bundle_path if ca_bundle_path else True
    body = payload.model_dump()

    if http_client is not None:
        response = http_client.post(url, json=body, timeout=timeout_seconds)
    else:
        import httpx

        with httpx.Client(verify=verify, timeout=timeout_seconds) as client:
            response = client.post(url, json=body)

    if response.status_code != 200:
        raise IdentityError(
            f"Enrollment failed with HTTP {response.status_code}."
        )

    return EnrollmentResponse.model_validate(response.json())
