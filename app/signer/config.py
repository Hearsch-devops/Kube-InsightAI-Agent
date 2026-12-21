"""Strict immutable configuration for the isolated CA signer service."""

from __future__ import annotations

import os
from dataclasses import dataclass

from app.signer.errors import SignerConfigurationError

DEFAULT_AGENT_CERT_TTL_HOURS = 24
MAX_AGENT_CERT_TTL_HOURS = 24 * 30
MIN_RSA_KEY_SIZE = 2048
MIN_EC_KEY_SIZE = 256
MAX_PEM_BYTES = 16 * 1024


@dataclass(frozen=True)
class SignerConfig:
    """Configuration for loading and validating CA key custody material.

    __repr__ deliberately redacts passphrase presence/value.
    """

    ca_cert_path: str
    ca_key_path: str
    ca_key_passphrase: bytes | None = None
    cert_ttl_hours: int = DEFAULT_AGENT_CERT_TTL_HOURS
    min_rsa_key_size: int = MIN_RSA_KEY_SIZE
    min_ec_key_size: int = MIN_EC_KEY_SIZE
    enforce_key_file_permissions: bool = True

    def __repr__(self) -> str:
        return (
            "SignerConfig("
            f"ca_cert_path={self.ca_cert_path!r}, "
            f"ca_key_path={self.ca_key_path!r}, "
            "ca_key_passphrase='<REDACTED>', "
            f"cert_ttl_hours={self.cert_ttl_hours}, "
            f"min_rsa_key_size={self.min_rsa_key_size}, "
            f"min_ec_key_size={self.min_ec_key_size}, "
            f"enforce_key_file_permissions={self.enforce_key_file_permissions})"
        )

    @classmethod
    def from_env(cls) -> SignerConfig:
        cert_path = os.getenv("AGENT_CA_CERT_PATH", "").strip()
        key_path = os.getenv("AGENT_CA_KEY_PATH", "").strip()
        passphrase_raw = os.getenv("AGENT_CA_KEY_PASSPHRASE")
        raw_ttl = os.getenv("AGENT_CERT_TTL_HOURS", str(DEFAULT_AGENT_CERT_TTL_HOURS)).strip()

        if not cert_path or not key_path:
            raise SignerConfigurationError(
                "CA signer is not configured. Set AGENT_CA_CERT_PATH and AGENT_CA_KEY_PATH."
            )

        try:
            ttl_hours = int(raw_ttl)
        except ValueError as exc:
            raise SignerConfigurationError(
                "AGENT_CERT_TTL_HOURS must be a positive integer."
            ) from exc

        if ttl_hours <= 0 or ttl_hours > MAX_AGENT_CERT_TTL_HOURS:
            raise SignerConfigurationError(
                f"AGENT_CERT_TTL_HOURS must be between 1 and {MAX_AGENT_CERT_TTL_HOURS} hours."
            )

        return cls(
            ca_cert_path=cert_path,
            ca_key_path=key_path,
            ca_key_passphrase=passphrase_raw.encode("utf-8") if passphrase_raw else None,
            cert_ttl_hours=ttl_hours,
        )
