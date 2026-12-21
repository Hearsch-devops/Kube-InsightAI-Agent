"""ADR-AUTH-03-A1 Batch 2 & Batch 3: Isolated CA Signer Service package.

Public exports expose only the narrow signing interface, remote mTLS transport,
request/response models, and sanitized error hierarchy. CA private-key material
is never exported.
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
from app.signer.tls_protocol import (
    MTLSHeaderSanitizingH11Protocol,
    PEER_CERT_DER_SCOPE_KEY,
    get_mtls_uvicorn_protocol_class,
)
from app.signer.transport import (
    NonceReplayCache,
    RemoteMTLSCASignerClient,
    SignerTransportConfig,
    create_signer_app,
)

__all__ = [
    "CASignerClient",
    "CASignerService",
    "InProcessCASignerClient",
    "MTLSHeaderSanitizingH11Protocol",
    "NonceReplayCache",
    "PEER_CERT_DER_SCOPE_KEY",
    "RemoteMTLSCASignerClient",
    "SignedCertificateResponse",
    "SignerAuthorizationError",
    "SignerConfigurationError",
    "SignerConfig",
    "SignerError",
    "SignerTransportConfig",
    "SignerValidationError",
    "SigningRequest",
    "create_signer_app",
    "get_default_signer_client",
    "get_mtls_uvicorn_protocol_class",
]
