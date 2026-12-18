
import os

from cryptography.fernet import Fernet, InvalidToken


class LLMEncryptionError(Exception):
    """Raised when LLM credential encryption or decryption fails."""


def _get_fernet() -> Fernet:
    """Initialize Fernet using the externally managed encryption key."""

    key = os.getenv("LLM_ENCRYPTION_KEY")

    if not key:
        raise LLMEncryptionError(
            "LLM_ENCRYPTION_KEY is not configured."
        )

    try:
        return Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise LLMEncryptionError(
            "LLM_ENCRYPTION_KEY is invalid."
        ) from exc


def encrypt_api_token(api_token: str) -> str:
    """Encrypt an API token before storing it in PostgreSQL."""

    if not api_token:
        raise LLMEncryptionError("API token cannot be empty.")

    try:
        encrypted = _get_fernet().encrypt(
            api_token.encode("utf-8")
        )
        return encrypted.decode("utf-8")
    except LLMEncryptionError:
        raise
    except Exception as exc:
        raise LLMEncryptionError(
            "Failed to encrypt API token."
        ) from exc


def decrypt_api_token(encrypted_token: str) -> str:
    """Decrypt an API token retrieved from PostgreSQL."""

    if not encrypted_token:
        raise LLMEncryptionError(
            "Encrypted API token cannot be empty."
        )

    try:
        decrypted = _get_fernet().decrypt(
            encrypted_token.encode("utf-8")
        )
        return decrypted.decode("utf-8")
    except InvalidToken as exc:
        raise LLMEncryptionError(
            "Unable to decrypt API token. Check the encryption key."
        ) from exc
    except LLMEncryptionError:
        raise
    except Exception as exc:
        raise LLMEncryptionError(
            "Failed to decrypt API token."
        ) from exc
