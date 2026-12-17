"""WebSocket endpoint (`WS /api/agents/ws`) authenticated strictly via mTLS client certificates."""

from __future__ import annotations

import logging
import urllib.parse

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.database import SessionLocal
from app.monitoring.cluster_metrics import (
    AGENT_AUTH_FAILURES,
    AGENT_CONNECTION_ATTEMPTS,
    AGENT_PROTOCOL_ERRORS,
)
from app.services.agent_auth import AgentAuthError, authenticate_agent_certificate
from app.services.agent_connection_manager import (
    AgentConnectionError,
    agent_connection_manager,
)
from app.services.agent_protocol import (
    AgentRegisterMessage,
    HeartbeatProtocolMessage,
    OperationResponseMessage,
    ProtocolError,
    parse_agent_message,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/agents", tags=["Remote Agents"])


def _extract_client_cert_pem(websocket: WebSocket) -> str | None:
    """Extract peer certificate PEM from direct TLS transport or trusted ingress header."""
    # 1. Direct ASGI TLS transport (Uvicorn with ssl_cert_reqs=CERT_REQUIRED)
    transport = websocket.scope.get("transport")
    if transport is not None and hasattr(transport, "get_extra_info"):
        ssl_obj = transport.get_extra_info("ssl_object")
        if ssl_obj is not None and hasattr(ssl_obj, "getpeercert"):
            der = ssl_obj.getpeercert(binary_form=True)
            if der:
                from cryptography import x509
                from cryptography.hazmat.primitives import serialization

                cert = x509.load_der_x509_certificate(der)
                return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    # 2. Optional reverse-proxy forwarded PEM (must only be enabled behind trusted mTLS proxy)
    forwarded = websocket.headers.get("x-ssl-client-cert") or websocket.headers.get(
        "ssl-client-cert"
    )
    if forwarded:
        return urllib.parse.unquote(forwarded).strip()

    return None


@router.websocket("/ws")
async def agent_websocket_endpoint(websocket: WebSocket) -> None:
    """Persistent outbound agent channel authenticated exclusively by mTLS certificate."""
    await websocket.accept()

    cert_pem = _extract_client_cert_pem(websocket)
    if not cert_pem:
        AGENT_CONNECTION_ATTEMPTS.labels(outcome="auth_failed").inc()
        AGENT_AUTH_FAILURES.labels(reason="missing_certificate").inc()
        await websocket.close(code=1008, reason="Client certificate required")
        return

    with SessionLocal() as db:
        try:
            identity = authenticate_agent_certificate(db, client_cert_pem=cert_pem)
        except AgentAuthError as exc:
            AGENT_CONNECTION_ATTEMPTS.labels(outcome="auth_failed").inc()
            AGENT_AUTH_FAILURES.labels(reason="invalid_certificate").inc()
            logger.warning("Remote agent authentication rejected: %s", exc)
            await websocket.close(code=1008, reason="Authentication failed")
            return

    # Require authenticated `agent_register` handshake matching certificate identity.
    try:
        raw_reg = await websocket.receive_text()
        reg_msg = parse_agent_message(raw_reg)
        if not isinstance(reg_msg, AgentRegisterMessage):
            raise ProtocolError("First message must be 'agent_register'.")
        if (
            reg_msg.cluster_id != str(identity.cluster_id)
            or reg_msg.agent_id != str(identity.agent_id)
        ):
            raise ProtocolError("Registration identity does not match certificate identity.")
    except (ProtocolError, WebSocketDisconnect) as exc:
        AGENT_CONNECTION_ATTEMPTS.labels(outcome="protocol_error").inc()
        AGENT_PROTOCOL_ERRORS.labels(error_type="registration_failed").inc()
        try:
            await websocket.close(code=1008, reason=f"Invalid registration: {type(exc).__name__}")
        except Exception:
            pass
        return

    async def _send_json(payload: dict) -> None:
        await websocket.send_json(payload)

    async def _close(code: int, reason: str) -> None:
        await websocket.close(code=code, reason=reason)

    with SessionLocal() as db:
        try:
            await agent_connection_manager.register_connection(
                db=db,
                identity=identity,
                agent_version=reg_msg.agent_version,
                send_json=_send_json,
                close_fn=_close,
            )
            AGENT_CONNECTION_ATTEMPTS.labels(outcome="connected").inc()
        except AgentConnectionError as exc:
            AGENT_CONNECTION_ATTEMPTS.labels(outcome="rejected").inc()
            await websocket.close(code=1013, reason=str(exc))
            return

    disconnect_reason = "disconnected"
    try:
        while True:
            raw_text = await websocket.receive_text()
            try:
                msg = parse_agent_message(raw_text)
            except ProtocolError as exc:
                AGENT_PROTOCOL_ERRORS.labels(error_type="invalid_message").inc()
                await websocket.send_json(
                    {
                        "protocol_version": "1",
                        "message_type": "error",
                        "code": "invalid_message",
                        "message": str(exc)[:200],
                    }
                )
                continue

            if isinstance(msg, HeartbeatProtocolMessage):
                with SessionLocal() as db:
                    await agent_connection_manager.record_heartbeat(
                        db=db,
                        cluster_id=identity.cluster_id,
                        agent_id=identity.agent_id,
                        health_status=msg.health_status,
                        agent_version=msg.agent_version,
                    )
            elif isinstance(msg, OperationResponseMessage):
                await agent_connection_manager.handle_operation_response(
                    cluster_id=identity.cluster_id,
                    agent_id=identity.agent_id,
                    response=msg,
                )
            else:
                AGENT_PROTOCOL_ERRORS.labels(error_type="unexpected_message_type").inc()
    except WebSocketDisconnect:
        disconnect_reason = "client_disconnected"
    except Exception as exc:
        logger.warning(
            "Agent WebSocket error for cluster=%s: %s",
            identity.cluster_id,
            type(exc).__name__,
        )
        disconnect_reason = "error"
    finally:
        with SessionLocal() as db:
            await agent_connection_manager.disconnect(
                db=db,
                cluster_id=identity.cluster_id,
                reason=disconnect_reason,
                expected_agent_id=identity.agent_id,
            )
