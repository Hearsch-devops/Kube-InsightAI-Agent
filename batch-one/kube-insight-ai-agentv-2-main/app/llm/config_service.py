
from typing import Any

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
