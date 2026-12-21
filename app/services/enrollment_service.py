import hmac
import os
import uuid
from urllib.parse import urlsplit
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import (
    AuditEvent,
    Cluster,
    ClusterAgentCredential,
    ClusterConnection,
    ClusterRegistrationToken,
    utc_now,
)
from app.services.certificate_authority import (
    CAConfigurationError,
    CSRValidationError,
)
from app.services.cluster_registry import hash_registration_token
from app.signer import (
    CASignerClient,
    SignerAuthorizationError,
    SignerConfigurationError,
    SignerValidationError,
    SigningRequest,
    get_default_signer_client,
)

GENERIC_ENROLLMENT_AUTH_ERROR = "Invalid or expired enrollment credentials."

class PlatformURLConfigurationError(CAConfigurationError):
    """Raised when PUBLIC_PLATFORM_URL is unsafe or invalid."""


class EnrollmentError(Exception):
    """Base exception for remote agent enrollment operations."""


class EnrollmentAuthError(EnrollmentError):
    """Generic authentication failure that does not leak cluster/token existence."""


class EnrollmentConflictError(EnrollmentError):
    """Raised when an agent identity conflicts with an existing credential."""


@dataclass(frozen=True)
class EnrollmentResult:
    cluster_id: str
    agent_id: str
    client_certificate_pem: str
    ca_certificate_pem: str
    certificate_serial: str
    certificate_expires_at: datetime
    cluster_status: str
    platform_url: str


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_public_platform_url() -> str:
    """Return a validated HTTPS platform URL, or an empty string if unset."""
    raw = os.getenv("PUBLIC_PLATFORM_URL", "")
    if not raw.strip():
        return ""

    url = raw.strip()

    # Reject whitespace, control characters, and shell-sensitive backslashes.
    if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in url):
        raise PlatformURLConfigurationError(
            "PUBLIC_PLATFORM_URL contains whitespace or control characters."
        )
    if "\\" in url:
        raise PlatformURLConfigurationError(
            "PUBLIC_PLATFORM_URL contains an invalid character."
        )

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        # Accessing .port also validates malformed/out-of-range ports.
        parsed.port
    except ValueError as exc:
        raise PlatformURLConfigurationError(
            "PUBLIC_PLATFORM_URL is not a valid URL."
        ) from exc

    if (
        parsed.scheme.lower() != "https"
        or not parsed.netloc
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or "?" in url
        or "#" in url
    ):
        raise PlatformURLConfigurationError(
            "PUBLIC_PLATFORM_URL must be an HTTPS URL without credentials, "
            "query parameters, or fragments."
        )

    return url.rstrip("/")


def enroll_remote_agent(
    db: Session,
    *,
    cluster_id: str,
    enrollment_token: str,
    agent_id: str,
    public_key_pem: str,
    csr_pem: str,
    agent_version: str | None = None,
    remote_addr: str | None = None,
    signer_client: CASignerClient | None = None,
) -> EnrollmentResult:
    """Authenticate a remote agent with a one-time token, validate CSR, sign cert, and record credential."""
    platform_url = get_public_platform_url()

    try:
        cluster_uuid = uuid.UUID(cluster_id.strip())
        agent_uuid = uuid.UUID(agent_id.strip())
    except (ValueError, AttributeError) as exc:
        raise EnrollmentAuthError(GENERIC_ENROLLMENT_AUTH_ERROR) from exc

    clean_token = enrollment_token.strip()
    if not clean_token:
        raise EnrollmentAuthError(GENERIC_ENROLLMENT_AUTH_ERROR)

    cluster_stmt = select(Cluster).where(Cluster.id == cluster_uuid)
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        cluster_stmt = cluster_stmt.with_for_update()

    cluster = db.scalar(cluster_stmt)
    if (
        cluster is None
        or cluster.connection_method != "agent"
        or cluster.status == "revoked"
        or cluster.revoked_at is not None
    ):
        raise EnrollmentAuthError(GENERIC_ENROLLMENT_AUTH_ERROR)

    candidate_hash = hash_registration_token(clean_token)
    now = utc_now()

    token_records = db.scalars(
        select(ClusterRegistrationToken).where(
            ClusterRegistrationToken.cluster_id == cluster.id,
            ClusterRegistrationToken.consumed_at.is_(None),
            ClusterRegistrationToken.revoked_at.is_(None),
        )
    ).all()

    matched_token: ClusterRegistrationToken | None = None
    for tok in token_records:
        if hmac.compare_digest(tok.token_hash, candidate_hash):
            matched_token = tok
            break

    if matched_token is None or _ensure_utc(matched_token.expires_at) <= now:
        raise EnrollmentAuthError(GENERIC_ENROLLMENT_AUTH_ERROR)

    # Reject duplicate agent identity before consuming the token.
    existing_agent = db.scalar(
        select(ClusterAgentCredential).where(
            ClusterAgentCredential.agent_id == agent_uuid
        )
    )
    if existing_agent is not None:
        raise EnrollmentConflictError("Agent identity is already registered.")

    # Request certificate signing via the narrow signer client interface before
    # consuming the token or mutating DB state. Private key material never enters this module.
    client = signer_client if signer_client is not None else get_default_signer_client()
    try:
        signed = client.sign_client_certificate(
            SigningRequest(
                cluster_id=str(cluster.id),
                agent_id=str(agent_uuid),
                public_key_pem=public_key_pem,
                csr_pem=csr_pem,
            )
        )
    except SignerValidationError as exc:
        raise CSRValidationError(str(exc)) from exc
    except (SignerConfigurationError, SignerAuthorizationError) as exc:
        raise CAConfigurationError(str(exc)) from exc

    # Atomically consume the one-time token so concurrent replay fails.
    consume_result = db.execute(
        update(ClusterRegistrationToken)
        .where(
            ClusterRegistrationToken.id == matched_token.id,
            ClusterRegistrationToken.consumed_at.is_(None),
            ClusterRegistrationToken.revoked_at.is_(None),
            ClusterRegistrationToken.expires_at > now,
        )
        .values(consumed_at=now)
        .execution_options(synchronize_session=False)
    )
    if consume_result.rowcount != 1:
        db.rollback()
        raise EnrollmentAuthError(GENERIC_ENROLLMENT_AUTH_ERROR)

    credential = ClusterAgentCredential(
        id=uuid.uuid4(),
        cluster_id=cluster.id,
        agent_id=agent_uuid,
        certificate_fingerprint=signed.fingerprint_sha256,
        certificate_serial=signed.serial_number,
        expires_at=signed.expires_at,
        created_at=now,
    )
    connection = ClusterConnection(
        id=uuid.uuid4(),
        cluster_id=cluster.id,
        agent_id=agent_uuid,
        connection_status="connecting",
        connected_at=now,
        last_heartbeat_at=None,
        agent_version=agent_version.strip() if agent_version else None,
        connection_metadata={
            "event": "enrolled",
            "remote_addr": remote_addr,
        }
        if remote_addr
        else {"event": "enrolled"},
    )

    cluster.status = "connecting"
    cluster.updated_at = now

    try:
        db.add(credential)
        db.add(connection)
        db.add(
            AuditEvent(
                cluster_id=cluster.id,
                actor=f"agent:{agent_uuid}",
                event_type="cluster_agent_enrolled",
                details={
                    "cluster_id": str(cluster.id),
                    "agent_id": str(agent_uuid),
                    "certificate_serial": signed.serial_number,
                    "certificate_expires_at": signed.expires_at.isoformat(),
                    "agent_version": agent_version,
                },
            )
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise EnrollmentConflictError(
            "Agent credential could not be registered due to a uniqueness conflict."
        ) from exc

    return EnrollmentResult(
        cluster_id=str(cluster.id),
        agent_id=str(agent_uuid),
        client_certificate_pem=signed.certificate_pem,
        ca_certificate_pem=signed.ca_certificate_pem,
        certificate_serial=signed.serial_number,
        certificate_expires_at=signed.expires_at,
        cluster_status=cluster.status,
        platform_url=platform_url,
    )


__all__ = [
    "CAConfigurationError",
    "CSRValidationError",
    "EnrollmentAuthError",
    "EnrollmentConflictError",
    "EnrollmentError",
    "EnrollmentResult",
    "PlatformURLConfigurationError",
    "GENERIC_ENROLLMENT_AUTH_ERROR",
    "enroll_remote_agent",
    "get_public_platform_url",
]
