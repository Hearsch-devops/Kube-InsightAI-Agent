"""Authenticated mTLS remote transport for the isolated CA signer service.

Security invariants:
- Enrollment authority authenticates the signer server certificate via strict TLS 1.2+.
- Signer authenticates the enrollment authority via actual TLS peer DER bytes
  injected into ASGI scope["kiai_verified_peer_der"] by MTLSHeaderSanitizingH11Protocol.
- HTTP headers are never trusted as client-certificate identity.
- Replay protection rejects duplicate nonces and stale timestamps.
- Transport failures fail closed with SignerConfigurationError; there is NO
  automatic fallback to InProcessCASignerClient.
"""

from __future__ import annotations

import os
import secrets
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.signer.custody import cert_not_after_utc, cert_not_before_utc, verify_cert_issued_by
from app.signer.errors import (
    SignerAuthorizationError,
    SignerConfigurationError,
    SignerValidationError,
)
from app.signer.models import SignedCertificateResponse, SigningRequest
from app.signer.service import CASignerService
from app.signer.tls_protocol import PEER_CERT_DER_SCOPE_KEY, build_client_ssl_context

SIGN_ENDPOINT_PATH = "/v1/sign-client-certificate"
MAX_SIGN_REQUEST_BYTES = 48 * 1024
DEFAULT_REQUEST_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 60.0
NONCE_MIN_LENGTH = 16
NONCE_MAX_LENGTH = 128


@dataclass(frozen=True)
class SignerTransportConfig:
    """Configuration for RemoteMTLSCASignerClient."""

    signer_url: str
    client_cert_path: str
    client_key_path: str
    server_ca_cert_path: str
    client_key_passphrase: str | None = None
    timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS

    def __repr__(self) -> str:
        return (
            "SignerTransportConfig("
            f"signer_url={self.signer_url!r}, "
            f"client_cert_path={self.client_cert_path!r}, "
            f"client_key_path={self.client_key_path!r}, "
            f"server_ca_cert_path={self.server_ca_cert_path!r}, "
            "client_key_passphrase='<REDACTED>', "
            f"timeout_seconds={self.timeout_seconds})"
        )

    @classmethod
    def from_env(cls) -> SignerTransportConfig:
        signer_url = os.getenv("CA_SIGNER_URL", "").strip().rstrip("/")
        client_cert = os.getenv("CA_SIGNER_CLIENT_CERT_PATH", "").strip()
        client_key = os.getenv("CA_SIGNER_CLIENT_KEY_PATH", "").strip()
        ca_cert = os.getenv("CA_SIGNER_CA_CERT_PATH", "").strip()
        passphrase = os.getenv("CA_SIGNER_CLIENT_KEY_PASSPHRASE") or None
        raw_timeout = os.getenv(
            "CA_SIGNER_TIMEOUT_SECONDS",
            str(DEFAULT_REQUEST_TIMEOUT_SECONDS),
        ).strip()

        if not signer_url or not client_cert or not client_key or not ca_cert:
            raise SignerConfigurationError(
                "Remote CA signer transport is not configured. Set CA_SIGNER_URL, "
                "CA_SIGNER_CLIENT_CERT_PATH, CA_SIGNER_CLIENT_KEY_PATH, and "
                "CA_SIGNER_CA_CERT_PATH."
            )

        if not signer_url.startswith("https://"):
            raise SignerConfigurationError("CA_SIGNER_URL must use https://.")

        try:
            timeout_s = float(raw_timeout)
        except ValueError as exc:
            raise SignerConfigurationError(
                "CA_SIGNER_TIMEOUT_SECONDS must be a positive number."
            ) from exc

        if timeout_s <= 0 or timeout_s > 60:
            raise SignerConfigurationError(
                "CA_SIGNER_TIMEOUT_SECONDS must be between 0 and 60 seconds."
            )

        return cls(
            signer_url=signer_url,
            client_cert_path=client_cert,
            client_key_path=client_key,
            server_ca_cert_path=ca_cert,
            client_key_passphrase=passphrase,
            timeout_seconds=timeout_s,
        )


class NonceReplayCache:
    """Thread-safe bounded replay cache for signer request nonces."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 120.0,
        max_entries: int = 50_000,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}

    def check_and_record(self, nonce: str, *, now_monotonic: float | None = None) -> bool:
        """Return True if nonce is fresh and recorded, False if replayed."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        expires_at = now + self._ttl_seconds
        with self._lock:
            expired = [k for k, exp in self._seen.items() if now >= exp]
            for k in expired:
                self._seen.pop(k, None)
            if nonce in self._seen:
                return False
            if len(self._seen) >= self._max_entries:
                oldest = min(self._seen, key=lambda k: self._seen[k])
                self._seen.pop(oldest, None)
            self._seen[nonce] = expires_at
            return True


def verify_enrollment_caller_peer_der(
    peer_cert_der: bytes | None,
    *,
    trusted_ca_cert: x509.Certificate,
    allowed_caller_cns: frozenset[str] = frozenset(),
    allowed_caller_san_uris: frozenset[str] = frozenset(),
    now: datetime | None = None,
) -> str:
    """Validate signer caller peer cert DER from the live TLS connection boundary.

    Returns the authenticated caller CN on success; raises SignerAuthorizationError otherwise.
    """
    if not isinstance(peer_cert_der, (bytes, bytearray)) or not peer_cert_der:
        raise SignerAuthorizationError("Authenticated mTLS peer certificate is required.")

    try:
        cert = x509.load_der_x509_certificate(bytes(peer_cert_der))
    except Exception as exc:
        raise SignerAuthorizationError("Malformed peer certificate.") from exc

    check_time = now or datetime.now(timezone.utc)
    if cert_not_before_utc(cert) > check_time or cert_not_after_utc(cert) <= check_time:
        raise SignerAuthorizationError("Peer certificate is expired or not yet valid.")

    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            raise SignerAuthorizationError("CA certificates cannot call the signer API.")
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.digital_signature:
            raise SignerAuthorizationError("Peer certificate lacks digitalSignature usage.")
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise SignerAuthorizationError("Peer certificate lacks clientAuth EKU.")
    except x509.ExtensionNotFound as exc:
        raise SignerAuthorizationError("Peer certificate is missing required extensions.") from exc

    try:
        verify_cert_issued_by(cert, trusted_ca_cert)
    except Exception as exc:
        raise SignerAuthorizationError("Peer certificate is not issued by trusted CA.") from exc

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cn_attrs) != 1 or not cn_attrs[0].value:
        raise SignerAuthorizationError("Peer certificate must have exactly one CN.")
    caller_cn = str(cn_attrs[0].value)

    if not allowed_caller_cns and not allowed_caller_san_uris:
        raise SignerAuthorizationError("Signer caller allowlist is not configured.")

    if allowed_caller_cns and caller_cn in allowed_caller_cns:
        return caller_cn

    if allowed_caller_san_uris:
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            uris = set(san.get_values_for_type(x509.UniformResourceIdentifier))
            if uris & allowed_caller_san_uris:
                return caller_cn
        except x509.ExtensionNotFound:
            pass

    raise SignerAuthorizationError("Peer certificate identity is not authorized.")


def _parse_iso_utc(raw_ts: str) -> datetime:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise SignerValidationError("request_timestamp is required.")
    candidate = raw_ts.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise SignerValidationError("request_timestamp must be valid ISO-8601.") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def create_signer_app(
    signer_service: CASignerService,
    *,
    client_ca_cert_pem: str | bytes,
    allowed_caller_cns: frozenset[str] = frozenset(),
    allowed_caller_san_uris: frozenset[str] = frozenset(),
    replay_cache: NonceReplayCache | None = None,
    max_clock_skew_seconds: float = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
) -> FastAPI:
    """Build the minimal FastAPI signer app exposing only POST /v1/sign-client-certificate."""
    ca_bytes = (
        client_ca_cert_pem.encode("utf-8")
        if isinstance(client_ca_cert_pem, str)
        else client_ca_cert_pem
    )
    trusted_ca_cert = x509.load_pem_x509_certificate(ca_bytes)
    nonces = replay_cache if replay_cache is not None else NonceReplayCache()

    app = FastAPI(title="Kube-InsightAI Isolated CA Signer", docs_url=None, redoc_url=None, openapi_url=None)

    @app.post(SIGN_ENDPOINT_PATH)
    async def sign_client_certificate_endpoint(request: Request) -> JSONResponse:
        # 1. Authenticate caller strictly from connection-bound TLS peer DER.
        peer_der = request.scope.get(PEER_CERT_DER_SCOPE_KEY)
        try:
            verify_enrollment_caller_peer_der(
                peer_der,
                trusted_ca_cert=trusted_ca_cert,
                allowed_caller_cns=allowed_caller_cns,
                allowed_caller_san_uris=allowed_caller_san_uris,
            )
        except SignerAuthorizationError as exc:
            status = 401 if not peer_der else 403
            return JSONResponse(status_code=status, content={"detail": str(exc)})

        # 2. Enforce strict body size limit before JSON parsing.
        raw_body = await request.body()
        if not raw_body or len(raw_body) > MAX_SIGN_REQUEST_BYTES:
            return JSONResponse(
                status_code=413 if len(raw_body) > MAX_SIGN_REQUEST_BYTES else 400,
                content={"detail": "Signing request payload size is invalid."},
            )

        try:
            payload: dict[str, Any] = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"detail": "Signing request body must be valid JSON."},
            )

        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=400,
                content={"detail": "Signing request body must be a JSON object."},
            )

        # 3. Validate timestamp skew and replay nonce.
        request_nonce = payload.get("request_nonce")
        request_ts_raw = payload.get("request_timestamp")
        if (
            not isinstance(request_nonce, str)
            or not (NONCE_MIN_LENGTH <= len(request_nonce) <= NONCE_MAX_LENGTH)
        ):
            return JSONResponse(
                status_code=400,
                content={"detail": "request_nonce is invalid."},
            )

        try:
            req_ts = _parse_iso_utc(request_ts_raw)
        except SignerValidationError as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})

        now_utc = datetime.now(timezone.utc)
        if abs((now_utc - req_ts).total_seconds()) > max_clock_skew_seconds:
            return JSONResponse(
                status_code=400,
                content={"detail": "request_timestamp outside allowed skew window."},
            )

        if not nonces.check_and_record(request_nonce):
            return JSONResponse(
                status_code=409,
                content={"detail": "Duplicate or replayed signing request."},
            )

        # 4. Validate minimal signing request contract (no extra fields accepted).
        allowed_fields = {
            "cluster_id",
            "agent_id",
            "public_key_pem",
            "csr_pem",
            "enrollment_tx_id",
            "request_nonce",
            "request_timestamp",
        }
        extra = set(payload.keys()) - allowed_fields
        if extra:
            return JSONResponse(
                status_code=400,
                content={"detail": "Unexpected field in signing request."},
            )

        try:
            tx_id = payload.get("enrollment_tx_id")
            if tx_id is not None:
                uuid.UUID(str(tx_id))
            req = SigningRequest(
                cluster_id=str(payload.get("cluster_id", "")),
                agent_id=str(payload.get("agent_id", "")),
                public_key_pem=str(payload.get("public_key_pem", "")),
                csr_pem=str(payload.get("csr_pem", "")),
                enrollment_tx_id=str(tx_id) if tx_id is not None else None,
            )
            signed = signer_service.sign_client_certificate(req)
        except (SignerValidationError, ValueError) as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})
        except SignerConfigurationError:
            return JSONResponse(
                status_code=503,
                content={"detail": "CA signer service is unavailable."},
            )

        return JSONResponse(
            status_code=200,
            content={
                "certificate_pem": signed.certificate_pem,
                "ca_certificate_pem": signed.ca_certificate_pem,
                "serial_number": signed.serial_number,
                "fingerprint_sha256": signed.fingerprint_sha256,
                "expires_at": signed.expires_at.isoformat(),
                "issuer_cert_sha256": signed.issuer_cert_sha256,
            },
        )

    return app


class RemoteMTLSCASignerClient:
    """CASignerClient implementation over authenticated mTLS HTTPS.

    Fails closed on TLS, authentication, timeout, or server errors. Never falls
    back to InProcessCASignerClient.
    """

    def __init__(
        self,
        config: SignerTransportConfig,
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._config = config
        if ssl_context is not None:
            self._ssl_context = ssl_context
        else:
            for p in (
                config.client_cert_path,
                config.client_key_path,
                config.server_ca_cert_path,
            ):
                if not Path(p).is_file():
                    raise SignerConfigurationError(
                        "Remote CA signer TLS material file does not exist."
                    )
            self._ssl_context = build_client_ssl_context(
                client_cert_path=config.client_cert_path,
                client_key_path=config.client_key_path,
                server_ca_cert_path=config.server_ca_cert_path,
                client_key_password=config.client_key_passphrase,
            )

    def __repr__(self) -> str:
        return (
            "RemoteMTLSCASignerClient("
            f"signer_url={self._config.signer_url!r}, "
            f"timeout_seconds={self._config.timeout_seconds})"
        )

    __str__ = __repr__

    @classmethod
    def from_env(cls) -> RemoteMTLSCASignerClient:
        return cls(SignerTransportConfig.from_env())

    def sign_client_certificate(
        self,
        request: SigningRequest,
    ) -> SignedCertificateResponse:
        body = {
            "cluster_id": request.cluster_id,
            "agent_id": request.agent_id,
            "public_key_pem": request.public_key_pem,
            "csr_pem": request.csr_pem,
            "enrollment_tx_id": request.enrollment_tx_id,
            "request_nonce": secrets.token_hex(16),
            "request_timestamp": datetime.now(timezone.utc).isoformat(),
        }
        timeout = httpx.Timeout(self._config.timeout_seconds)
        url = f"{self._config.signer_url}{SIGN_ENDPOINT_PATH}"

        try:
            with httpx.Client(verify=self._ssl_context, timeout=timeout) as client:
                resp = client.post(url, json=body)
        except httpx.TimeoutException as exc:
            raise SignerConfigurationError("CA signer request timed out.") from exc
        except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
            raise SignerConfigurationError(
                "Failed to reach authenticated CA signer service."
            ) from exc

        if resp.status_code == 400 or resp.status_code == 413:
            detail = _safe_detail(resp, "Signing request rejected by CA signer.")
            raise SignerValidationError(detail)
        if resp.status_code in (401, 403):
            detail = _safe_detail(resp, "CA signer rejected caller authentication.")
            raise SignerAuthorizationError(detail)
        if resp.status_code == 409:
            detail = _safe_detail(resp, "Duplicate or replayed signing request.")
            raise SignerValidationError(detail)
        if resp.status_code != 200:
            raise SignerConfigurationError(
                f"CA signer returned unexpected status {resp.status_code}."
            )

        try:
            data = resp.json()
            expires_at = _parse_iso_utc(data["expires_at"])
            return SignedCertificateResponse(
                certificate_pem=str(data["certificate_pem"]),
                ca_certificate_pem=str(data["ca_certificate_pem"]),
                serial_number=str(data["serial_number"]),
                fingerprint_sha256=str(data["fingerprint_sha256"]),
                expires_at=expires_at,
                issuer_cert_sha256=str(data["issuer_cert_sha256"]),
            )
        except Exception as exc:
            raise SignerConfigurationError(
                "Malformed response received from CA signer service."
            ) from exc


def _safe_detail(response: httpx.Response, fallback: str) -> str:
    try:
        data = response.json()
        detail = data.get("detail")
        if isinstance(detail, str) and detail and "PRIVATE KEY" not in detail:
            return detail[:200]
    except Exception:
        pass
    return fallback
