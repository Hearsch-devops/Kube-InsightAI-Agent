"""Versioned JSON wire protocol (v1) shared between central platform and remote agents."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

PROTOCOL_VERSION = "1"
MAX_MESSAGE_BYTES = 1_048_576  # 1 MiB
MAX_PARAMS_BYTES = 65_536  # 64 KiB

ALLOWED_OPERATIONS: frozenset[str] = frozenset(
    {
        "get_cluster_metrics",
        "get_pod_metrics",
        "list_pods",
        "get_pod_owner",
        "get_pod_logs",
        "get_pod_logs_by_time",
        "list_deployments",
        "list_events_by_time",
        "list_events",
        "get_pod_events",
        "list_services",
        "list_ingresses",
        "list_namespaces",
        "get_pod_scheduling_details",
        "get_node_scheduling_details",
        "list_statefulsets",
        "list_daemonsets",
        "list_jobs",
        "list_cronjobs",
        "list_pvcs",
        "get_service_endpoints",
        "list_hpas",
    }
)


class ProtocolError(ValueError):
    """Raised when an incoming or outgoing agent protocol message is invalid."""


def _validate_uuid(value: str) -> str:
    cleaned = str(value).strip()
    try:
        return str(uuid.UUID(cleaned))
    except ValueError as exc:
        raise ValueError("Expected a valid UUID string.") from exc


class AgentRegisterMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol_version: Literal["1"] = PROTOCOL_VERSION
    message_type: Literal["agent_register"] = "agent_register"
    agent_id: str = Field(..., min_length=1, max_length=64)
    cluster_id: str = Field(..., min_length=1, max_length=64)
    agent_version: str = Field(default="1.0.0", min_length=1, max_length=50)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @field_validator("agent_id", "cluster_id")
    @classmethod
    def check_uuid(cls, value: str) -> str:
        return _validate_uuid(value)


class HeartbeatProtocolMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol_version: Literal["1"] = PROTOCOL_VERSION
    message_type: Literal["heartbeat"] = "heartbeat"
    agent_id: str = Field(..., min_length=1, max_length=64)
    cluster_id: str = Field(..., min_length=1, max_length=64)
    agent_version: str = Field(default="1.0.0", min_length=1, max_length=50)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    health_status: Literal["healthy", "degraded", "unhealthy"] = "healthy"

    @field_validator("agent_id", "cluster_id")
    @classmethod
    def check_uuid(cls, value: str) -> str:
        return _validate_uuid(value)


class OperationRequestMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol_version: Literal["1"] = PROTOCOL_VERSION
    message_type: Literal["operation_request"] = "operation_request"
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    operation: str = Field(..., min_length=1, max_length=64)
    parameters: dict[str, Any] = Field(default_factory=dict)

    @field_validator("request_id")
    @classmethod
    def check_request_id(cls, value: str) -> str:
        return _validate_uuid(value)

    @field_validator("operation")
    @classmethod
    def check_operation(cls, value: str) -> str:
        op = value.strip()
        if op not in ALLOWED_OPERATIONS:
            raise ValueError(f"Operation '{op}' is not in the allowlist.")
        return op

    @field_validator("parameters")
    @classmethod
    def check_params_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(value, default=str).encode("utf-8")
        if len(encoded) > MAX_PARAMS_BYTES:
            raise ValueError("Operation parameters exceed maximum allowed size.")
        return value


class OperationResponseMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol_version: Literal["1"] = PROTOCOL_VERSION
    message_type: Literal["operation_response"] = "operation_response"
    request_id: str = Field(..., min_length=1, max_length=64)
    success: bool
    data: Any = None
    error: str | None = None
    error_code: str | None = None
    truncated: bool = False

    @field_validator("request_id")
    @classmethod
    def check_request_id(cls, value: str) -> str:
        return _validate_uuid(value)


class ProtocolErrorMessage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol_version: Literal["1"] = PROTOCOL_VERSION
    message_type: Literal["error"] = "error"
    code: str = Field(..., min_length=1, max_length=64)
    message: str = Field(..., min_length=1, max_length=500)
    request_id: str | None = None


ParsedMessage = (
    AgentRegisterMessage
    | HeartbeatProtocolMessage
    | OperationRequestMessage
    | OperationResponseMessage
    | ProtocolErrorMessage
)


def parse_agent_message(raw_text: str) -> ParsedMessage:
    """Strictly parse and validate a raw JSON protocol message."""
    if not isinstance(raw_text, str):
        raise ProtocolError("Message payload must be UTF-8 text.")
    if len(raw_text.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise ProtocolError("Message exceeds maximum allowed size.")

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ProtocolError("Malformed JSON message.") from exc

    if not isinstance(payload, dict):
        raise ProtocolError("Message must be a JSON object.")

    version = str(payload.get("protocol_version", ""))
    if version != PROTOCOL_VERSION:
        raise ProtocolError(f"Unsupported protocol version: '{version}'.")

    msg_type = payload.get("message_type")
    try:
        if msg_type == "agent_register":
            return AgentRegisterMessage.model_validate(payload)
        if msg_type == "heartbeat":
            return HeartbeatProtocolMessage.model_validate(payload)
        if msg_type == "operation_request":
            return OperationRequestMessage.model_validate(payload)
        if msg_type == "operation_response":
            return OperationResponseMessage.model_validate(payload)
        if msg_type == "error":
            return ProtocolErrorMessage.model_validate(payload)
    except Exception as exc:
        raise ProtocolError(f"Invalid '{msg_type}' message schema: {exc}") from exc

    raise ProtocolError(f"Unknown message_type: '{msg_type}'.")
