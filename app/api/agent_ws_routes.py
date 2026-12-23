"""WebSocket endpoint authenticated through the trusted mTLS Gateway and Agent CA."""

from __future__ import annotations

import hmac
import logging
import os
import urllib.parse

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.database import SessionLocal
from app.db_identities import DatabaseIdentityError, central_agent_session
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


def _is_trusted_gateway_request(websocket: WebSocket) -> bool:
    """Require the dedicated shared secret supplied by the trusted mTLS Gateway."""
    expected = os.environ.get("GATEWAY_AUTH_TOKEN", "")
    supplied = websocket.headers.get("x-kube-insightai-gateway-auth", "")
    return bool(expected and supplied) and hmac.compare_digest(supplied, expected)


def _extract_client_cert_pem(websocket: WebSocket) -> str | None:
    """Extract the client certificate forwarded by the trusted mTLS gateway.

    The gateway must overwrite this header after verifying the TLS client
    certificate. Direct backend access must be restricted to trusted callers.
    """
    forwarded = websocket.headers.get("x-kube-insightai-client-cert")
    if not forwarded:
        return None

    try:
        cert_pem = urllib.parse.unquote(forwarded).strip()
    except Exception:
        return None

    if not cert_pem or len(cert_pem) > 16 * 1024:
        return None

    if "-----BEGIN CERTIFICATE-----" not in cert_pem:
        return None

    return cert_pem


@router.websocket("/ws")
async def agent_websocket_endpoint(websocket: WebSocket) -> None:
    """Persistent outbound agent channel authenticated by Gateway trust and Agent CA validation."""
    if not _is_trusted_gateway_request(websocket):
        AGENT_CONNECTION_ATTEMPTS.labels(outcome="auth_failed").inc()
        AGENT_AUTH_FAILURES.labels(reason="gateway_auth_failed").inc()
        await websocket.close(code=1008, reason="Trusted Gateway authentication required")
        return

    cert_pem = _extract_client_cert_pem(websocket)
    if not cert_pem:
        AGENT_CONNECTION_ATTEMPTS.labels(outcome="auth_failed").inc()
        AGENT_AUTH_FAILURES.labels(reason="missing_certificate").inc()
        await websocket.close(code=1008, reason="Client certificate required")
        return

    # Read-only certificate authentication uses the ordinary app DB identity.
    with SessionLocal() as db:
        try:
            identity = authenticate_agent_certificate(db, client_cert_pem=cert_pem)
        except AgentAuthError as exc:
            AGENT_CONNECTION_ATTEMPTS.labels(outcome="auth_failed").inc()
            AGENT_AUTH_FAILURES.labels(reason="invalid_certificate").inc()
            logger.warning("Remote agent authentication rejected: %s", exc)
            await websocket.close(code=1008, reason="Authentication failed")
            return

    # Accept only after the forwarded certificate has passed backend validation.
    await websocket.accept()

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

    # All cluster connection-state & heartbeat writes use svc_central_agent exclusively.
    try:
        with central_agent_session() as db:
            await agent_connection_manager.register_connection(
                db=db,
                identity=identity,
                agent_version=reg_msg.agent_version,
                send_json=_send_json,
                close_fn=_close,
            )
            AGENT_CONNECTION_ATTEMPTS.labels(outcome="connected").inc()
    except DatabaseIdentityError as exc:
        logger.error("Central-agent DB identity unavailable during registration: %s", exc)
        AGENT_CONNECTION_ATTEMPTS.labels(outcome="rejected").inc()
        await websocket.close(code=1011, reason="Central-agent database identity unavailable")
        return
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
                with central_agent_session() as db:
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
        try:
            with central_agent_session() as db:
                await agent_connection_manager.disconnect(
                    db=db,
                    cluster_id=identity.cluster_id,
                    reason=disconnect_reason,
                    expected_agent_id=identity.agent_id,
                )
        except DatabaseIdentityError as exc:
            logger.error("Central-agent DB identity unavailable during disconnect: %s", exc)
            await agent_connection_manager.disconnect(
                db=None,
                cluster_id=identity.cluster_id,
                reason=disconnect_reason,
                expected_agent_id=identity.agent_id,
            )
