"""Validated runtime configuration for the Kube-InsightAI remote agent."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from remote_agent import __version__


class AgentConfigError(ValueError):
    """Raised when required remote agent configuration is missing or invalid."""


class AgentConfig(BaseModel):
    """Strictly validated configuration loaded from environment variables."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_url: str = Field(..., min_length=1, max_length=512)
    ws_url: str | None = Field(default=None, max_length=512)
    cluster_id: str = Field(..., min_length=1, max_length=64)
    agent_id: str = Field(..., min_length=1, max_length=64)
    agent_version: str = Field(default=__version__, min_length=1, max_length=50)
    namespace: str = Field(default="kube-insightai-agent", min_length=1, max_length=63)
    heartbeat_interval_seconds: int = Field(default=30, ge=5, le=300)
    request_timeout_seconds: int = Field(default=15, ge=1, le=120)
    max_response_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    max_log_lines: int = Field(default=500, ge=1, le=5000)
    max_log_bytes: int = Field(default=262_144, ge=1024, le=2_097_152)
    cert_path: Path = Field(default=Path("/etc/kube-insightai/identity/tls.crt"))
    key_path: Path = Field(default=Path("/etc/kube-insightai/identity/tls.key"))
    ca_path: Path = Field(default=Path("/etc/kube-insightai/identity/ca.crt"))
    server_ca_path: Path = Field(
        default=Path("/etc/kube-insightai/identity/gateway-ca.crt")
    )
    health_host: str = Field(default="127.0.0.1")
    health_port: int = Field(default=8080, ge=1024, le=65535)
    environment: str = Field(default="production")

    @field_validator("api_url")
    @classmethod
    def validate_api_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise ValueError("KUBE_INSIGHTAI_API_URL must be a valid http(s) URL.")
        if parsed.username or parsed.password:
            raise ValueError("KUBE_INSIGHTAI_API_URL must not contain embedded credentials.")
        if parsed.query or parsed.fragment:
            raise ValueError("KUBE_INSIGHTAI_API_URL must not contain query parameters or fragments.")
        return cleaned

    @field_validator("ws_url")
    @classmethod
    def validate_ws_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None

        cleaned = value.strip().rstrip("/")
        parsed = urlparse(cleaned)

        if parsed.scheme not in {"wss", "ws"} or not parsed.netloc:
            raise ValueError("KUBE_INSIGHTAI_WS_URL must be a valid ws(s) URL.")
        if parsed.username or parsed.password:
            raise ValueError("KUBE_INSIGHTAI_WS_URL must not contain embedded credentials.")
        if parsed.query or parsed.fragment:
            raise ValueError("KUBE_INSIGHTAI_WS_URL must not contain query parameters or fragments.")

        return cleaned

    @field_validator("cluster_id", "agent_id")
    @classmethod
    def validate_uuid(cls, value: str) -> str:
        cleaned = value.strip()
        try:
            return str(uuid.UUID(cleaned))
        except ValueError as exc:
            raise ValueError("Identifier must be a valid UUID.") from exc

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"production", "staging", "development", "testing"}:
            raise ValueError("Environment must be production, staging, development, or testing.")
        return normalized

    @model_validator(mode="after")
    def enforce_https_in_production(self) -> "AgentConfig":
        if self.environment == "production" and not self.api_url.startswith("https://"):
            raise ValueError("KUBE_INSIGHTAI_API_URL must use HTTPS in production.")
        if self.environment == "production" and self.ws_url and not self.ws_url.startswith("wss://"):
            raise ValueError("KUBE_INSIGHTAI_WS_URL must use WSS in production.")
        return self


def load_config(env: dict[str, str] | None = None) -> AgentConfig:
    """Load and validate remote agent configuration from environment variables."""
    source = os.environ if env is None else env

    api_url = source.get("KUBE_INSIGHTAI_API_URL", "").strip()
    cluster_id = source.get("KUBE_INSIGHTAI_CLUSTER_ID", "").strip()
    agent_id = source.get("KUBE_INSIGHTAI_AGENT_ID", "").strip()

    missing = [
        name
        for name, val in (
            ("KUBE_INSIGHTAI_API_URL", api_url),
            ("KUBE_INSIGHTAI_CLUSTER_ID", cluster_id),
            ("KUBE_INSIGHTAI_AGENT_ID", agent_id),
        )
        if not val
    ]
    if missing:
        raise AgentConfigError(
            f"Missing required environment variable(s): {', '.join(missing)}"
        )

    raw_kwargs: dict[str, object] = {
        "api_url": api_url,
        "cluster_id": cluster_id,
        "agent_id": agent_id,
        "environment": source.get("KUBE_INSIGHTAI_AGENT_ENV", "production"),
    }

    optional_str = {
        "KUBE_INSIGHTAI_AGENT_VERSION": "agent_version",
        "KUBE_INSIGHTAI_AGENT_NAMESPACE": "namespace",
        "KUBE_INSIGHTAI_AGENT_CERT_PATH": "cert_path",
        "KUBE_INSIGHTAI_AGENT_KEY_PATH": "key_path",
        "KUBE_INSIGHTAI_AGENT_CA_PATH": "ca_path",
        "KUBE_INSIGHTAI_AGENT_SERVER_CA_PATH": "server_ca_path",
        "KUBE_INSIGHTAI_WS_URL": "ws_url",
        "KUBE_INSIGHTAI_AGENT_HEALTH_HOST": "health_host",
    }
    for env_key, field_name in optional_str.items():
        val = source.get(env_key)
        if val is not None and val.strip():
            raw_kwargs[field_name] = val.strip()

    optional_int = {
        "KUBE_INSIGHTAI_AGENT_HEARTBEAT_INTERVAL": "heartbeat_interval_seconds",
        "KUBE_INSIGHTAI_AGENT_REQUEST_TIMEOUT": "request_timeout_seconds",
        "KUBE_INSIGHTAI_AGENT_MAX_RESPONSE_BYTES": "max_response_bytes",
        "KUBE_INSIGHTAI_AGENT_MAX_LOG_LINES": "max_log_lines",
        "KUBE_INSIGHTAI_AGENT_MAX_LOG_BYTES": "max_log_bytes",
        "KUBE_INSIGHTAI_AGENT_HEALTH_PORT": "health_port",
    }
    for env_key, field_name in optional_int.items():
        val = source.get(env_key)
        if val is not None and val.strip():
            try:
                raw_kwargs[field_name] = int(val.strip())
            except ValueError as exc:
                raise AgentConfigError(f"{env_key} must be an integer.") from exc

    try:
        return AgentConfig(**raw_kwargs)
    except Exception as exc:
        raise AgentConfigError(str(exc)) from exc
