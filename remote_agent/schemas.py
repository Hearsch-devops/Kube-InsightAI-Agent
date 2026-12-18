"""Structured request, response, health, and heartbeat schemas for the remote agent."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# RFC 1123 DNS label / subdomain constraints for Kubernetes resource names
_DNS_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$"
)
_DNS_SUBDOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)*$"
)


def validate_k8s_namespace(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Namespace must not be empty.")
    if len(cleaned) > 63 or not _DNS_LABEL_RE.match(cleaned):
        raise ValueError(f"Invalid Kubernetes namespace name: '{cleaned}'.")
    return cleaned


def validate_k8s_resource_name(value: str) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 253 or not _DNS_SUBDOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid Kubernetes resource name: '{cleaned}'.")
    return cleaned


def validate_iso_timestamp(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Timestamp must not be empty.")
    normalized = cleaned.replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class OperationRequest(BaseModel):
    """Structured read-only operation request executed by the agent dispatcher."""

    model_config = ConfigDict(extra="forbid")

    operation: str = Field(..., min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    request_id: str | None = Field(default=None, max_length=64)


class OperationResponse(BaseModel):
    """Structured operation result returned by the agent dispatcher."""

    model_config = ConfigDict(extra="forbid")

    success: bool
    operation: str
    request_id: str | None = None
    data: Any = None
    error: str | None = None
    error_code: str | None = None
    truncated: bool = False
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class EnrollmentPayload(BaseModel):
    """Exact Batch 2 POST /api/clusters/enroll request contract."""

    model_config = ConfigDict(extra="forbid")

    cluster_id: str = Field(..., min_length=1, max_length=64)
    enrollment_token: str = Field(..., min_length=16, max_length=256)
    agent_id: str = Field(..., min_length=1, max_length=64)
    public_key: str = Field(..., min_length=32, max_length=16384)
    csr: str = Field(..., min_length=32, max_length=16384)
    agent_version: str | None = Field(default=None, max_length=50)

    @field_validator("public_key", "csr")
    @classmethod
    def reject_private_key_material(cls, value: str) -> str:
        upper = value.upper()
        if "PRIVATE KEY" in upper:
            raise ValueError("Private key material must never be included in enrollment payload.")
        return value


class EnrollmentResponse(BaseModel):
    """Exact Batch 2 POST /api/clusters/enroll response contract."""

    model_config = ConfigDict(extra="ignore")

    success: bool
    cluster_id: str
    agent_id: str
    cluster_status: str
    certificate: str
    ca_certificate: str
    certificate_serial: str
    certificate_expires_at: str
    connection: dict[str, Any] = Field(default_factory=dict)


class HealthStatus(BaseModel):
    """Safe internal health endpoint response with zero sensitive material."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["healthy", "degraded", "unhealthy"]
    agent_version: str
    cluster_id: str
    agent_id: str
    certificate_valid: bool
    certificate_expires_at: str | None = None
    kubernetes_api_reachable: bool
    last_check_at: str
    details: dict[str, str] = Field(default_factory=dict)


class HeartbeatMessage(BaseModel):
    """Structured heartbeat payload prepared for Batch 4 outbound mTLS channel."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    cluster_id: str
    agent_version: str
    timestamp: str
    health_status: Literal["healthy", "degraded", "unhealthy"]
