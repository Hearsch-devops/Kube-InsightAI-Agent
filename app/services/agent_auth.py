"""mTLS client certificate authentication against the Batch 2 CA and database credentials.

ADR-AUTH-03-A1 Batch 3 adds:
- ``authenticate_agent_peer_der()`` verifying raw DER bytes from trusted ASGI
  ``scope["kiai_verified_peer_der"]`` populated by MTLSHeaderSanitizingH11Protocol.
- ``cryptography 38.x`` / ``45.x+`` UTC validity helper compatibility.
- Authoritative revocation verification via ``RevocationCache`` (fail closed on DB errors).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Cluster, ClusterAgentCredential, InternalRevokedCert
from app.services.revocation_cache import RevocationCache
from app.signer.custody import cert_not_after_utc, cert_not_before_utc, verify_cert_issued_by


class AgentAuthError(PermissionError):
    """Raised when an mTLS client certificate fails validation."""


@dataclass(frozen=True)
class AuthenticatedAgentIdentity:
    cluster_id: uuid.UUID
    agent_id: uuid.UUID
    credential_id: uuid.UUID
    certificate_serial: str
    certificate_fingerprint: str
    expires_at: datetime


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_trusted_ca_certificate(
    ca_cert_pem: str | bytes | None = None,
) -> x509.Certificate:
    """Load and validate the trusted CA certificate."""
    if ca_cert_pem is not None:
        raw = ca_cert_pem.encode("utf-8") if isinstance(ca_cert_pem, str) else ca_cert_pem
    else:
        ca_path = os.getenv("AGENT_CA_CERT_PATH", "").strip()
        if not ca_path or not Path(ca_path).is_file():
            raise AgentAuthError("Trusted CA certificate is not configured.")
        raw = Path(ca_path).read_bytes()

    try:
        ca_cert = x509.load_pem_x509_certificate(raw)
    except Exception as exc:
        raise AgentAuthError("Trusted CA certificate could not be loaded.") from exc

    now = datetime.now(timezone.utc)
    if cert_not_before_utc(ca_cert) > now:
        raise AgentAuthError("Trusted CA certificate is not yet valid.")
    if cert_not_after_utc(ca_cert) <= now:
        raise AgentAuthError("Trusted CA certificate has expired.")

    try:
        basic_constraints = ca_cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound as exc:
        raise AgentAuthError("Trusted CA is missing BasicConstraints.") from exc

    if not basic_constraints.ca:
        raise AgentAuthError("Trusted certificate is not authorized as a CA.")

    try:
        key_usage = ca_cert.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value
    except x509.ExtensionNotFound as exc:
        raise AgentAuthError("Trusted CA is missing KeyUsage.") from exc

    if not key_usage.key_cert_sign:
        raise AgentAuthError("Trusted CA is not permitted to sign certificates.")

    return ca_cert


def _validate_x509_agent_cert(
    cert: x509.Certificate,
    ca_cert: x509.Certificate,
    check_time: datetime,
) -> tuple[uuid.UUID, uuid.UUID, str, str, str]:
    """Validate X.509 constraints, issuer, identity, and return canonical identifiers."""
    if cert_not_before_utc(cert) > check_time:
        raise AgentAuthError("Client certificate is not yet valid.")
    if cert_not_after_utc(cert) <= check_time:
        raise AgentAuthError("Client certificate has expired.")

    try:
        basic_constraints = cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound as exc:
        raise AgentAuthError("Client certificate is missing BasicConstraints.") from exc

    if basic_constraints.ca:
        raise AgentAuthError("CA certificates cannot authenticate as agents.")

    try:
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise AgentAuthError("Client certificate is missing KeyUsage.") from exc

    if not key_usage.digital_signature:
        raise AgentAuthError("Client certificate does not permit digital signatures.")

    try:
        extended_key_usage = cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
    except x509.ExtensionNotFound as exc:
        raise AgentAuthError("Client certificate is missing ExtendedKeyUsage.") from exc

    if ExtendedKeyUsageOID.CLIENT_AUTH not in extended_key_usage:
        raise AgentAuthError("Certificate is not authorized for TLS client authentication.")

    try:
        verify_cert_issued_by(cert, ca_cert)
    except Exception as exc:
        raise AgentAuthError("Client certificate is not issued by the trusted CA.") from exc

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    ou_attrs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)

    if len(cn_attrs) != 1 or len(ou_attrs) != 1:
        raise AgentAuthError(
            "Client certificate must contain exactly one CN and one OU identity."
        )

    cn_val = cn_attrs[0].value
    ou_val = ou_attrs[0].value

    if not cn_val.startswith("agent:") or not ou_val.startswith("cluster:"):
        raise AgentAuthError("Client certificate subject identity is invalid.")

    try:
        agent_uuid = uuid.UUID(cn_val.removeprefix("agent:"))
        cluster_uuid = uuid.UUID(ou_val.removeprefix("cluster:"))
    except ValueError as exc:
        raise AgentAuthError("Client certificate contains invalid UUID identity.") from exc

    expected_san = f"urn:kube-insightai:cluster:{cluster_uuid}:agent:{agent_uuid}"
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound as exc:
        raise AgentAuthError("Client certificate is missing Subject Alternative Name.") from exc

    san_uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    if san_uris != [expected_san]:
        raise AgentAuthError("Client certificate SAN does not match its subject identity.")

    serial_hex = format(cert.serial_number, "x")
    fingerprint = hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()
    issuer_sha256 = hashlib.sha256(
        ca_cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()
    return cluster_uuid, agent_uuid, serial_hex, fingerprint, issuer_sha256


def _is_revoked_in_db(db: Session, issuer_sha256: str, serial_hex: str) -> bool:
    row = db.scalar(
        select(InternalRevokedCert).where(
            InternalRevokedCert.issuer_cert_sha256 == issuer_sha256,
            InternalRevokedCert.serial_canonical_hex == serial_hex,
        )
    )
    return row is not None


def _verify_against_db(
    db: Session,
    *,
    cluster_uuid: uuid.UUID,
    agent_uuid: uuid.UUID,
    serial_hex: str,
    fingerprint: str,
    issuer_sha256: str,
    check_time: datetime,
    revocation_cache: RevocationCache | None = None,
    revocation_db_lookup: Callable[[str, str], bool] | None = None,
) -> AuthenticatedAgentIdentity:
    lookup_fn = (
        revocation_db_lookup
        if revocation_db_lookup is not None
        else lambda iss, ser: _is_revoked_in_db(db, iss, ser)
    )

    try:
        if revocation_cache is not None:
            rev_result = revocation_cache.is_revoked(
                issuer_cert_sha256=issuer_sha256,
                serial_canonical_hex=serial_hex,
                db_lookup=lookup_fn,
            )
            if rev_result.is_revoked:
                raise AgentAuthError("Agent certificate has been revoked.")
        elif lookup_fn(issuer_sha256, serial_hex):
            raise AgentAuthError("Agent certificate has been revoked.")
    except AgentAuthError:
        raise
    except Exception as exc:
        # Fail closed on any revocation database failure.
        raise AgentAuthError("Certificate revocation check failed.") from exc

    credential = db.scalar(
        select(ClusterAgentCredential).where(
            ClusterAgentCredential.certificate_serial == serial_hex
        )
    )
    if credential is None:
        raise AgentAuthError("Unknown agent credential.")

    if credential.revoked_at is not None:
        raise AgentAuthError("Agent credential has been revoked.")

    if _ensure_utc(credential.expires_at) <= check_time:
        raise AgentAuthError("Agent credential has expired.")

    if credential.agent_id != agent_uuid or credential.cluster_id != cluster_uuid:
        raise AgentAuthError("Certificate identity does not match registered credential.")

    if not hmac.compare_digest(credential.certificate_fingerprint, fingerprint):
        raise AgentAuthError("Certificate fingerprint mismatch.")

    cluster = db.get(Cluster, cluster_uuid)
    if cluster is None or cluster.connection_method != "agent":
        raise AgentAuthError("Cluster is not eligible for remote agent connections.")

    if cluster.status == "revoked" or cluster.revoked_at is not None:
        raise AgentAuthError("Cluster has been revoked.")

    return AuthenticatedAgentIdentity(
        cluster_id=cluster_uuid,
        agent_id=agent_uuid,
        credential_id=credential.id,
        certificate_serial=serial_hex,
        certificate_fingerprint=fingerprint,
        expires_at=_ensure_utc(credential.expires_at),
    )


def authenticate_agent_peer_der(
    db: Session,
    *,
    peer_cert_der: bytes | None,
    ca_cert_pem: str | bytes | None = None,
    revocation_cache: RevocationCache | None = None,
    revocation_db_lookup: Callable[[str, str], bool] | None = None,
    now: datetime | None = None,
) -> AuthenticatedAgentIdentity:
    """Authenticate an agent strictly from connection-bound TLS peer DER bytes."""
    if not isinstance(peer_cert_der, (bytes, bytearray)) or not peer_cert_der:
        raise AgentAuthError("Verified TLS peer certificate is required.")

    check_time = _ensure_utc(now or datetime.now(timezone.utc))
    ca_cert = load_trusted_ca_certificate(ca_cert_pem)

    try:
        cert = x509.load_der_x509_certificate(bytes(peer_cert_der))
    except Exception as exc:
        raise AgentAuthError("Invalid TLS peer certificate DER.") from exc

    cluster_uuid, agent_uuid, serial_hex, fingerprint, issuer_sha256 = (
        _validate_x509_agent_cert(cert, ca_cert, check_time)
    )
    return _verify_against_db(
        db,
        cluster_uuid=cluster_uuid,
        agent_uuid=agent_uuid,
        serial_hex=serial_hex,
        fingerprint=fingerprint,
        issuer_sha256=issuer_sha256,
        check_time=check_time,
        revocation_cache=revocation_cache,
        revocation_db_lookup=revocation_db_lookup,
    )


def authenticate_agent_certificate(
    db: Session,
    *,
    client_cert_pem: str | bytes | None,
    ca_cert_pem: str | bytes | None = None,
    revocation_cache: RevocationCache | None = None,
    now: datetime | None = None,
) -> AuthenticatedAgentIdentity:
    """Validate client certificate chain, expiry, identity, and registered DB credential."""
    if not client_cert_pem:
        raise AgentAuthError("Client certificate is required.")

    check_time = _ensure_utc(now or datetime.now(timezone.utc))
    ca_cert = load_trusted_ca_certificate(ca_cert_pem)

    cert_bytes = (
        client_cert_pem.encode("utf-8")
        if isinstance(client_cert_pem, str)
        else client_cert_pem
    )
    try:
        cert = x509.load_pem_x509_certificate(cert_bytes)
    except Exception as exc:
        raise AgentAuthError("Invalid client certificate.") from exc

    cluster_uuid, agent_uuid, serial_hex, fingerprint, issuer_sha256 = (
        _validate_x509_agent_cert(cert, ca_cert, check_time)
    )
    return _verify_against_db(
        db,
        cluster_uuid=cluster_uuid,
        agent_uuid=agent_uuid,
        serial_hex=serial_hex,
        fingerprint=fingerprint,
        issuer_sha256=issuer_sha256,
        check_time=check_time,
        revocation_cache=revocation_cache,
    )
