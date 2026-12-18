
"""Local key generation, CSR creation, certificate validation, and identity storage."""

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
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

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


def _expected_uri(cluster_id: str, agent_id: str) -> str:
    return f"urn:kube-insightai:cluster:{cluster_id}:agent:{agent_id}"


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
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
    else:
        raise IdentityError(f"Unsupported key type: {key_type}")

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent:{agent_id}"),
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME,
                f"cluster:{cluster_id}",
            ),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kube-InsightAI"),
        ]
    )

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(_expected_uri(cluster_id, agent_id))]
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
    """Build the Batch 2 enrollment request without private key material."""
    return EnrollmentPayload(
        cluster_id=cluster_id,
        enrollment_token=enrollment_token,
        agent_id=agent_id,
        public_key=identity_request.public_key_pem,
        csr=identity_request.csr_pem,
        agent_version=agent_version,
    )


def _load_pem_certificate(value: str | bytes) -> x509.Certificate:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return x509.load_pem_x509_certificate(data)


def _load_private_key(value: bytes):
    return serialization.load_pem_private_key(value, password=None)


def _public_key_bytes(public_key: Any) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def validate_certificate_bundle(
    *,
    certificate_pem: str | bytes,
    ca_certificate_pem: str | bytes,
    expected_agent_id: str | None = None,
    expected_cluster_id: str | None = None,
    now: datetime | None = None,
) -> CertificateStatus:
    """Validate certificate dates, CA constraints, signature, and agent identity."""
    check_time = now or datetime.now(timezone.utc)

    if check_time.tzinfo is None:
        check_time = check_time.replace(tzinfo=timezone.utc)
    else:
        check_time = check_time.astimezone(timezone.utc)

    try:
        cert = _load_pem_certificate(certificate_pem)
    except Exception:
        return CertificateStatus(
            valid=False,
            expires_at=None,
            reason="invalid_client_certificate",
        )

    try:
        ca_cert = _load_pem_certificate(ca_certificate_pem)
    except Exception:
        return CertificateStatus(
            valid=False,
            expires_at=None,
            reason="invalid_ca_certificate",
        )

    expires_at = cert.not_valid_after_utc

    if ca_cert.not_valid_before_utc > check_time:
        return CertificateStatus(False, expires_at, "ca_certificate_not_yet_valid")

    if ca_cert.not_valid_after_utc <= check_time:
        return CertificateStatus(False, expires_at, "ca_certificate_expired")

    if cert.not_valid_before_utc > check_time:
        return CertificateStatus(False, expires_at, "certificate_not_yet_valid")

    if cert.not_valid_after_utc <= check_time:
        return CertificateStatus(False, expires_at, "certificate_expired")

    # The trust certificate must explicitly be a CA.
    try:
        constraints = ca_cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        if not constraints.ca:
            return CertificateStatus(False, expires_at, "ca_basic_constraints_invalid")
    except x509.ExtensionNotFound:
        return CertificateStatus(False, expires_at, "ca_basic_constraints_missing")

    # A CA used to issue client certificates must have certificate-signing usage.
    try:
        key_usage = ca_cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not key_usage.key_cert_sign:
            return CertificateStatus(False, expires_at, "ca_key_usage_invalid")
    except x509.ExtensionNotFound:
        return CertificateStatus(False, expires_at, "ca_key_usage_missing")

    try:
        cert.verify_directly_issued_by(ca_cert)
    except Exception:
        return CertificateStatus(
            False,
            expires_at,
            "ca_signature_verification_failed",
        )

    # Require client authentication EKU.
    try:
        eku = cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            return CertificateStatus(False, expires_at, "client_auth_eku_missing")
    except x509.ExtensionNotFound:
        return CertificateStatus(False, expires_at, "client_auth_eku_missing")

    # If KeyUsage is present, require digital signatures for TLS client auth.
    try:
        client_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not client_usage.digital_signature:
            return CertificateStatus(False, expires_at, "client_key_usage_invalid")
    except x509.ExtensionNotFound:
        return CertificateStatus(False, expires_at, "client_key_usage_missing")

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = cn_attrs[0].value if len(cn_attrs) == 1 else None

    ou_attrs = cert.subject.get_attributes_for_oid(
        NameOID.ORGANIZATIONAL_UNIT_NAME
    )
    subject_ou = ou_attrs[0].value if len(ou_attrs) == 1 else None

    if expected_agent_id is not None:
        if subject_cn != f"agent:{expected_agent_id}":
            return CertificateStatus(
                False,
                expires_at,
                "agent_identity_mismatch",
                subject_cn,
            )

    if expected_cluster_id is not None:
        if subject_ou != f"cluster:{expected_cluster_id}":
            return CertificateStatus(
                False,
                expires_at,
                "cluster_identity_mismatch",
                subject_cn,
            )

    # When both expected identifiers are supplied, require their exact URI SAN.
    if expected_agent_id is not None and expected_cluster_id is not None:
        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            uri_names = san.get_values_for_type(x509.UniformResourceIdentifier)
        except x509.ExtensionNotFound:
            return CertificateStatus(False, expires_at, "certificate_san_missing", subject_cn)

        expected_uri = _expected_uri(expected_cluster_id, expected_agent_id)
        if expected_uri not in uri_names:
            return CertificateStatus(False, expires_at, "certificate_san_mismatch", subject_cn)

    return CertificateStatus(
        valid=True,
        expires_at=expires_at,
        subject_cn=subject_cn,
    )


def _atomic_write(target: Path, content: bytes, mode: int) -> None:
    """Atomically replace one file using a temporary file in the same directory."""
    target.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
    )

    try:
        os.fchmod(fd, mode)

        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(tmp_name, target)

        # Persist the directory entry where supported.
        dir_fd = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass

        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass

        raise


def _atomic_write_bundle(files: list[tuple[Path, bytes, int]]) -> None:
    """Stage all files first and restore previous files if replacement fails.

    This provides rollback for ordinary process-level write/replace failures.
    It is not a crash-proof multi-file filesystem transaction.
    """
    staged: list[tuple[Path, str, int]] = []
    backups: dict[Path, tuple[bytes, int] | None] = {}
    replaced: list[Path] = []

    targets = [target for target, _, _ in files]
    if len(set(targets)) != len(targets):
        raise IdentityError("Identity file paths must be distinct.")

    try:
        for target, content, mode in files:
            target.parent.mkdir(parents=True, exist_ok=True)

            if target.exists():
                if not target.is_file():
                    raise IdentityError(f"Identity target is not a regular file: {target}")
                old_stat = target.stat()
                backups[target] = (target.read_bytes(), old_stat.st_mode & 0o777)
            else:
                backups[target] = None

            fd, tmp_name = tempfile.mkstemp(
                dir=str(target.parent),
                prefix=f".{target.name}.",
            )
            try:
                os.fchmod(fd, mode)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                try:
                    os.unlink(tmp_name)
                except FileNotFoundError:
                    pass
                raise

            staged.append((target, tmp_name, mode))

        for target, tmp_name, _ in staged:
            os.replace(tmp_name, target)
            replaced.append(target)

    except Exception as exc:
        rollback_errors: list[str] = []

        for target in reversed(replaced):
            previous = backups[target]
            try:
                if previous is None:
                    target.unlink(missing_ok=True)
                else:
                    previous_content, previous_mode = previous
                    _atomic_write(target, previous_content, previous_mode)
            except Exception as rollback_exc:
                rollback_errors.append(f"{target}: {type(rollback_exc).__name__}")

        for _, tmp_name, _ in staged:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass

        if rollback_errors:
            raise IdentityError(
                "Identity update failed and rollback was incomplete: "
                + "; ".join(rollback_errors)
            ) from exc

        raise IdentityError("Identity update failed; previous files were restored.") from exc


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
    """Validate and persist the client certificate, CA, and optional private key."""
    status = validate_certificate_bundle(
        certificate_pem=certificate_pem,
        ca_certificate_pem=ca_certificate_pem,
        expected_agent_id=expected_agent_id,
        expected_cluster_id=expected_cluster_id,
    )

    if not status.valid:
        raise IdentityError(
            f"Refusing to persist invalid certificate bundle: {status.reason}"
        )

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

    files: list[tuple[Path, bytes, int]] = []

    if private_key_pem is not None:
        try:
            private_key = _load_private_key(private_key_pem)
            cert = _load_pem_certificate(cert_bytes)
        except Exception as exc:
            raise IdentityError("Invalid private key or client certificate.") from exc

        if _public_key_bytes(private_key.public_key()) != _public_key_bytes(
            cert.public_key()
        ):
            raise IdentityError(
                "Private key does not match the issued client certificate."
            )

        files.append((key_path, private_key_pem, 0o400))

    files.extend(
        [
            (ca_path, ca_bytes, 0o444),
            (cert_path, cert_bytes, 0o444),
        ]
    )

    _atomic_write_bundle(files)
    return status


def inspect_local_certificate(
    *,
    cert_path: Path,
    ca_path: Path,
    expected_agent_id: str | None = None,
    expected_cluster_id: str | None = None,
) -> CertificateStatus:
    """Inspect certificates mounted on disk without exposing private key material."""
    if not cert_path.is_file() or not ca_path.is_file():
        return CertificateStatus(
            valid=False,
            expires_at=None,
            reason="certificate_files_missing",
        )

    try:
        cert_bytes = cert_path.read_bytes()
        ca_bytes = ca_path.read_bytes()
    except OSError:
        return CertificateStatus(
            valid=False,
            expires_at=None,
            reason="certificate_files_unreadable",
        )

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
    """Submit CSR and public key to the Batch 2 enrollment endpoint.

    The internally created HTTPX client always verifies TLS. A supplied
    http_client must already be configured with equivalent TLS verification.
    """
    if timeout_seconds <= 0:
        raise IdentityError("Enrollment timeout must be positive.")

    url = f"{api_url.rstrip('/')}/api/clusters/enroll"
    verify: bool | str = ca_bundle_path if ca_bundle_path else True
    body = payload.model_dump()

    if http_client is not None:
        response = http_client.post(
            url,
            json=body,
            timeout=timeout_seconds,
        )
    else:
        import httpx

        with httpx.Client(verify=verify, timeout=timeout_seconds) as client:
            response = client.post(url, json=body)

    if response.status_code != 200:
        raise IdentityError(
            f"Enrollment failed with HTTP {response.status_code}."
        )

    try:
        return EnrollmentResponse.model_validate(response.json())
    except Exception as exc:
        raise IdentityError("Enrollment endpoint returned an invalid response.") from exc
