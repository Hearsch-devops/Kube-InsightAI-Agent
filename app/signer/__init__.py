"""ADR-AUTH-03-A1 Batch 2: Isolated CA Signer Service package.

Public exports expose only the narrow signing interface, request/response models,
and sanitized error hierarchy. CA private-key material is never exported.
"""

from app.signer.client import (
    CASignerClient,
    InProcessCASignerClient,
    get_default_signer_client,
)
from app.signer.config import SignerConfig
from app.signer.errors import (
    SignerAuthorizationError,
    SignerConfigurationError,
    SignerError,
    SignerValidationError,
)
from app.signer.models import SignedCertificateResponse, SigningRequest
from app.signer.service import CASignerService

__all__ = [
    "CASignerClient",
    "CASignerService",
    "InProcessCASignerClient",
    "SignedCertificateResponse",
    "SignerAuthorizationError",
    "SignerConfigurationError",
    "SignerConfig",
    "SignerError",
    "SignerValidationError",
    "SigningRequest",
    "get_default_signer_client",
]
