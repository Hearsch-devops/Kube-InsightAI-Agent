"""mTLS client certificate authentication against the Batch 2 CA and database credentials."""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Cluster, ClusterAgentCredential


class AgentAuthError(PermissionError):
    """Raised when a remote agent's mTLS certificate fails validation."""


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


def load_trusted_ca_certificate(ca_cert_pem: str | bytes | None = None) -> x509.Certificate:
    """Load the Batch 2 trusted CA certificate (never trusts self-signed client certs)."""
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

    if ca_cert.not_valid_after_utc <= datetime.now(timezone.utc):
        raise AgentAuthError("Trusted CA certificate has expired.")
    return ca_cert


def authenticate_agent_certificate(
    db: Session,
    *,
    client_cert_pem: str | bytes | None,
    ca_cert_pem: str | bytes | None = None,
    now: datetime | None = None,
) -> AuthenticatedAgentIdentity:
    """Validate client certificate chain, expiry, identity, and registered DB credential.

    Identity is derived strictly from the validated certificate and DB credential —
    never from an unauthenticated request payload.
    """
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

    if cert.not_valid_before_utc > check_time:
        raise AgentAuthError("Client certificate is not yet valid.")
    if cert.not_valid_after_utc <= check_time:
        raise AgentAuthError("Client certificate has expired.")

    try:
        cert.verify_directly_issued_by(ca_cert)
    except Exception as exc:
        raise AgentAuthError("Client certificate is not issued by the trusted CA.") from exc

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    ou_attrs = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    cn_val = cn_attrs[0].value if cn_attrs else ""
    ou_val = ou_attrs[0].value if ou_attrs else ""

    if not cn_val.startswith("agent:") or not ou_val.startswith("cluster:"):
        raise AgentAuthError("Client certificate subject identity is invalid.")

    try:
        agent_uuid = uuid.UUID(cn_val.removeprefix("agent:"))
        cluster_uuid = uuid.UUID(ou_val.removeprefix("cluster:"))
    except ValueError as exc:
        raise AgentAuthError("Client certificate contains invalid UUID identity.") from exc

    serial_hex = format(cert.serial_number, "x")
    fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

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
