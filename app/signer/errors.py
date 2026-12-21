"""Sanitized exception hierarchy for the isolated CA signer service."""

from __future__ import annotations


class SignerError(Exception):
    """Base exception for CA signer operations. Messages must never contain key material."""


class SignerConfigurationError(SignerError):
    """Raised when CA certificate, private key, or signer policy config is invalid."""


class SignerValidationError(SignerError):
    """Raised when a signing request or CSR fails strict policy validation."""


class SignerAuthorizationError(SignerError):
    """Raised when a signing call lacks required authorization context."""
