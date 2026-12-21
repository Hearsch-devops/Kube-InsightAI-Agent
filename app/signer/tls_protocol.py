"""Uvicorn TLS peer-certificate extraction and strict mTLS SSLContext builders.

Source-level verification baseline: Uvicorn 0.35.0
- uvicorn.protocols.http.h11_impl.H11Protocol.connection_made(transport)
- uvicorn.protocols.http.h11_impl.H11Protocol.connection_lost(exc)
- transport.get_extra_info("ssl_object").getpeercert(binary_form=True)

Security invariants:
- Peer certificate DER bytes come exclusively from the live TLS connection object.
- State is bound per protocol instance (one connection) and cleared on connection_lost.
- Spoofable client-certificate HTTP headers are stripped before reaching ASGI apps.
- Missing or malformed peer certificates fail closed (scope value set to None).
- Peer certificate bytes are never logged.
"""

from __future__ import annotations

import asyncio
import ssl
from typing import Any, Callable

from uvicorn.protocols.http.h11_impl import H11Protocol

PEER_CERT_DER_SCOPE_KEY = "kiai_verified_peer_der"

SPOOFABLE_CERT_HEADERS = frozenset(
    {
        b"x-kube-insightai-client-cert",
        b"x-forwarded-client-cert",
        b"ssl-client-cert",
        b"x-ssl-client-cert",
        b"x-client-cert",
        b"x-amzn-mtls-clientcert",
        b"x-amzn-mtls-clientcert-leaf",
    }
)


def extract_peer_cert_der_from_transport(
    transport: asyncio.BaseTransport | None,
) -> bytes | None:
    """Extract raw DER peer certificate bytes from an asyncio TLS transport.

    Returns None on plain HTTP, missing SSLObject, missing client cert, or any error.
    """
    if transport is None:
        return None
    try:
        ssl_object = transport.get_extra_info("ssl_object")
        if ssl_object is None:
            return None
        peer_der = ssl_object.getpeercert(binary_form=True)
        if not isinstance(peer_der, (bytes, bytearray)) or not peer_der:
            return None
        return bytes(peer_der)
    except Exception:
        return None


def strip_spoofable_cert_headers(
    headers: list[tuple[bytes, bytes]] | None,
) -> list[tuple[bytes, bytes]]:
    """Remove HTTP headers that could spoof forwarded mTLS client certificates."""
    if not headers:
        return []
    return [
        (key, value)
        for key, value in headers
        if key.lower() not in SPOOFABLE_CERT_HEADERS
    ]


class MTLSHeaderSanitizingH11Protocol(H11Protocol):
    """Per-connection Uvicorn H11Protocol binding real TLS peer DER into ASGI scope."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._peer_cert_der: bytes | None = None
        original_app: Callable[..., Any] = self.app

        async def _scope_binding_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope.get("type") in {"http", "websocket"}:
                bound_scope = dict(scope)
                bound_scope["headers"] = strip_spoofable_cert_headers(
                    list(scope.get("headers") or [])
                )
                # Always overwrite from this connection's live TLS state; never trust caller.
                bound_scope[PEER_CERT_DER_SCOPE_KEY] = self._peer_cert_der
                await original_app(bound_scope, receive, send)
            else:
                await original_app(scope, receive, send)

        self.app = _scope_binding_app  # type: ignore[assignment]

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        self._peer_cert_der = extract_peer_cert_der_from_transport(transport)

    def connection_lost(self, exc: Exception | None) -> None:
        self._peer_cert_der = None
        super().connection_lost(exc)


def get_mtls_uvicorn_protocol_class() -> type[MTLSHeaderSanitizingH11Protocol]:
    """Return the verified Uvicorn H11Protocol subclass for mTLS peer binding."""
    return MTLSHeaderSanitizingH11Protocol


def build_server_ssl_context(
    *,
    server_cert_path: str,
    server_key_path: str,
    client_ca_cert_path: str,
    server_key_password: str | bytes | None = None,
) -> ssl.SSLContext:
    """Create a strict TLS 1.2+ server SSLContext requiring client certificates."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=client_ca_cert_path)
    ctx.load_cert_chain(
        certfile=server_cert_path,
        keyfile=server_key_path,
        password=server_key_password,
    )
    return ctx


def build_client_ssl_context(
    *,
    client_cert_path: str,
    client_key_path: str,
    server_ca_cert_path: str,
    client_key_password: str | bytes | None = None,
) -> ssl.SSLContext:
    """Create a strict TLS 1.2+ client SSLContext presenting a client certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=server_ca_cert_path)
    ctx.load_cert_chain(
        certfile=client_cert_path,
        keyfile=client_key_path,
        password=client_key_password,
    )
    return ctx
