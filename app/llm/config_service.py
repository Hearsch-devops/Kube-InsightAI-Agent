
import os
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select

from app.database import LLMConfig, SessionLocal
from app.llm.crypto import (
    encrypt_api_token,
    decrypt_api_token,
    LLMEncryptionError,
)


class LLMConfigError(Exception):
    """Raised when Master LLM configuration operations fail."""


def save_llm_config(
    provider: str,
    model: str,
    api_token: str | None = None,
    base_url: str = "",
    auth_header: str = "Authorization: Bearer",
    temperature: float = 0.1,
) -> dict[str, Any]:
    """Save or update the single active Master LLM configuration."""

    provider = provider.strip().lower()
    model = model.strip()
    base_url = (base_url or "").strip()
    auth_header = (auth_header or "").strip()

    if not provider or not model:
        raise LLMConfigError("Provider and model are required.")

    if not 0.0 <= temperature <= 2.0:
        raise LLMConfigError(
            "Temperature must be between 0.0 and 2.0."
        )

    db = SessionLocal()

    try:
        config = db.execute(
            select(LLMConfig)
            .where(LLMConfig.is_active.is_(True))
            .order_by(LLMConfig.id.desc())
            .with_for_update()
        ).scalars().first()

        # A blank token preserves the existing credential on updates.
        if api_token and api_token.strip():
            encrypted_token = encrypt_api_token(api_token.strip())
        elif config:
            encrypted_token = config.encrypted_api_token
        else:
            raise LLMConfigError(
                "An API token is required for the initial configuration."
            )

        if config:
            config.provider = provider
            config.model = model
            config.base_url = base_url
            config.encrypted_api_token = encrypted_token
            config.auth_header = (
                auth_header or "Authorization: Bearer"
            )
            config.temperature = temperature
        else:
            config = LLMConfig(
                provider=provider,
                model=model,
                base_url=base_url,
                encrypted_api_token=encrypted_token,
                auth_header=(
                    auth_header or "Authorization: Bearer"
                ),
                temperature=temperature,
                is_active=True,
            )
            db.add(config)

        db.commit()
        db.refresh(config)

        return {
            "id": config.id,
            "provider": config.provider,
            "model": config.model,
            "base_url": config.base_url,
            "auth_header": config.auth_header,
            "temperature": config.temperature,
            "has_api_token": bool(config.encrypted_api_token),
            "is_active": config.is_active,
            "updated_at": config.updated_at,
        }

    except LLMEncryptionError as exc:
        db.rollback()
        raise LLMConfigError(
            "Unable to process the API token. Check the encryption configuration."
        ) from exc

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


def get_active_llm_config() -> dict[str, Any] | None:
    """Retrieve active configuration for internal LLM initialization."""

    db = SessionLocal()

    try:
        config = db.execute(
            select(LLMConfig)
            .where(LLMConfig.is_active.is_(True))
            .order_by(LLMConfig.id.desc())
        ).scalars().first()

        if not config:
            return None

        api_token = decrypt_api_token(
            config.encrypted_api_token
        )

        return {
            "id": config.id,
            "provider": config.provider,
            "model": config.model,
            "base_url": config.base_url,
            "api_token": api_token,
            "auth_header": config.auth_header,
            "temperature": config.temperature,
        }

    finally:
        db.close()


def get_llm_config_summary() -> dict[str, Any] | None:
    """Return safe configuration metadata without exposing credentials."""

    db = SessionLocal()

    try:
        config = db.execute(
            select(LLMConfig)
            .where(LLMConfig.is_active.is_(True))
            .order_by(LLMConfig.id.desc())
        ).scalars().first()

        if not config:
            return None

        return {
            "id": config.id,
            "provider": config.provider,
            "model": config.model,
            "base_url": config.base_url,
            "auth_header": config.auth_header,
            "temperature": config.temperature,
            "has_api_token": bool(config.encrypted_api_token),
            "is_active": config.is_active,
            "updated_at": config.updated_at,
        }

    finally:
        db.close()


EMBEDDING_COMPATIBLE_PROVIDERS = frozenset(
    {"gemini", "llmfoundry", "openai"}
)

INCOMPATIBLE_EMBEDDING_HOSTS = frozenset(
    {"api.anthropic.com", "anthropic.com", "api.cohere.ai"}
)


def _is_embedding_compatible_provider(provider: str | None) -> bool:
    return (provider or "").strip().lower() in EMBEDDING_COMPATIBLE_PROVIDERS


def _validate_explicit_embedding_base_url(base_url: str | None) -> str:
    """Validate an explicitly configured EMBEDDING_BASE_URL without restricting private proxies."""
    cleaned = (base_url or "").strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise LLMConfigError(
            "Explicit EMBEDDING_BASE_URL is empty or contains whitespace."
        )
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise LLMConfigError(
            f"Explicit EMBEDDING_BASE_URL uses unsupported scheme '{parsed.scheme or 'none'}'. "
            "Only http and https URLs are supported."
        )
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or not parsed.netloc:
        raise LLMConfigError(
            f"Explicit EMBEDDING_BASE_URL '{cleaned}' is missing a valid host."
        )
    if hostname in INCOMPATIBLE_EMBEDDING_HOSTS or hostname.endswith(".anthropic.com"):
        raise LLMConfigError(
            f"Explicit EMBEDDING_BASE_URL host '{hostname}' is not compatible "
            "with OpenAI-compatible embeddings."
        )
    return cleaned.rstrip("/")


def _is_compatible_embedding_base_url(base_url: str | None) -> bool:
    """Verify an implicit chat base_url is an OpenAI-compatible embeddings endpoint."""
    cleaned = (base_url or "").strip().lower()
    if not cleaned.startswith(("http://", "https://")):
        return False
    return (
        "llmfoundry.straive.com/gemini" in cleaned
        or "generativelanguage.googleapis.com" in cleaned
        or "api.openai.com" in cleaned
        or "/openai" in cleaned
    )


def get_active_embedding_config() -> dict[str, Any]:
    """Retrieve active embedding configuration distinct from chat model selection.

    Reuses the centralized encrypted API token from Master LLM configuration
    when the chat provider is compatible with OpenAI-compatible embeddings.
    Never reuses the chat model name as an embedding model.
    """
    default_base_url = "https://llmfoundry.straive.com/gemini/v1beta/openai"
    default_model = "models/gemini-embedding-001"

    env_token = (
        os.getenv("EMBEDDING_API_TOKEN")
        or os.getenv("LLMFOUNDRY_TOKEN")
        or ""
    ).strip()
    env_base_url = (os.getenv("EMBEDDING_BASE_URL") or "").strip()
    env_model = (os.getenv("EMBEDDING_MODEL") or "").strip()
    env_provider = (os.getenv("EMBEDDING_PROVIDER") or "").strip().lower()

    active_chat_cfg = None
    try:
        active_chat_cfg = get_active_llm_config()
    except Exception:
        # Allow environment fallback when DB config is unavailable (e.g., offline scripts).
        active_chat_cfg = None

    # Explicit embedding endpoint/provider takes precedence over chat config.
    if env_base_url:
        provider = env_provider or "gemini"
        if not _is_embedding_compatible_provider(provider):
            raise LLMConfigError(
                f"Configured embedding provider '{provider}' is not compatible "
                "with OpenAI-compatible embeddings."
            )
        validated_base_url = _validate_explicit_embedding_base_url(env_base_url)
        token = env_token
        auth_header = "Authorization: Bearer"
        if active_chat_cfg and not token and _is_embedding_compatible_provider(active_chat_cfg.get("provider")):
            token = (active_chat_cfg.get("api_token") or "").strip()
            auth_header = (active_chat_cfg.get("auth_header") or auth_header).strip()
        return {
            "provider": provider,
            "model": env_model or default_model,
            "base_url": validated_base_url,
            "api_token": token,
            "auth_header": auth_header,
        }

    # No explicit embedding endpoint: inspect active chat configuration carefully.
    if active_chat_cfg:
        chat_provider = (active_chat_cfg.get("provider") or "").strip().lower()
        chat_base_url = (active_chat_cfg.get("base_url") or "").strip()
        if not _is_embedding_compatible_provider(chat_provider):
            raise LLMConfigError(
                f"Active chat provider '{chat_provider}' does not support "
                "OpenAI-compatible embeddings and no EMBEDDING_BASE_URL is configured."
            )
        if chat_base_url and not _is_compatible_embedding_base_url(chat_base_url):
            raise LLMConfigError(
                f"Active chat endpoint '{chat_base_url}' is not verified as "
                "compatible with OpenAI-compatible embeddings. Set EMBEDDING_BASE_URL explicitly."
            )
        token = (active_chat_cfg.get("api_token") or "").strip() or env_token
        auth_header = (active_chat_cfg.get("auth_header") or "Authorization: Bearer").strip()
        base_url = chat_base_url or default_base_url
        return {
            "provider": chat_provider or "gemini",
            "model": env_model or default_model,
            "base_url": base_url.rstrip("/"),
            "api_token": token,
            "auth_header": auth_header,
        }

    # Offline / no DB config fallback strictly from environment variables.
    provider = env_provider or "gemini"
    if not _is_embedding_compatible_provider(provider):
        raise LLMConfigError(
            f"Configured embedding provider '{provider}' is not compatible "
            "with OpenAI-compatible embeddings."
        )
    return {
        "provider": provider,
        "model": env_model or default_model,
        "base_url": default_base_url,
        "api_token": env_token,
        "auth_header": "Authorization: Bearer",
    }


def delete_llm_config() -> bool:
    """Delete the active Master LLM configuration (returns True if removed)."""
    db = SessionLocal()
    try:
        rows = db.execute(
            select(LLMConfig).where(LLMConfig.is_active.is_(True))
        ).scalars().all()
        if not rows:
            return False
        for row in rows:
            db.delete(row)
        db.commit()
        return True
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
