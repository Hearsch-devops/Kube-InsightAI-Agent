"""Outbound reconnecting mTLS WebSocket client for the Kube-InsightAI remote agent."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

from remote_agent.config import AgentConfig
from remote_agent.dispatcher import OperationDispatcher
from remote_agent.health import AgentHealthMonitor
from remote_agent.schemas import OperationRequest

logger = logging.getLogger("remote_agent.ws_client")

PROTOCOL_VERSION = "1"


def build_ws_url(api_url: str, ws_url: str | None = None) -> str:
    """Build the agent WebSocket endpoint, preferring an explicitly configured gateway URL."""
    if ws_url:
        parsed = urlparse(ws_url.rstrip("/"))
        scheme = parsed.scheme
        base_path = parsed.path.rstrip("/")
    else:
        parsed = urlparse(api_url.rstrip("/"))
        scheme = "wss" if parsed.scheme == "https" else "ws"
        base_path = parsed.path.rstrip("/")

    if base_path.endswith("/api/agents/ws"):
        path = base_path
    else:
        path = f"{base_path}/api/agents/ws"

    return urlunparse((scheme, parsed.netloc, path, "", "", ""))


def build_mtls_ssl_context(config: AgentConfig) -> ssl.SSLContext:
    """Create a strict TLS 1.2+ mutual-TLS SSLContext using the agent's local identity."""
    ctx = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
        cafile=str(config.server_ca_path),
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(
        certfile=str(config.cert_path),
        keyfile=str(config.key_path),
    )
    return ctx


def compute_backoff_seconds(
    attempt: int,
    *,
    base_seconds: float = 1.0,
    max_seconds: float = 60.0,
) -> float:
    """Bounded exponential backoff with jitter to avoid rapid reconnect storms."""
    exp = min(max_seconds, base_seconds * (2 ** max(0, attempt)))
    jitter = random.uniform(0.0, exp * 0.25)
    return min(max_seconds, exp + jitter)


class RemoteAgentWebSocketClient:
    """Maintains the outbound authenticated mTLS WebSocket connection to central platform."""

    def __init__(
        self,
        config: AgentConfig,
        dispatcher: OperationDispatcher,
        health_monitor: AgentHealthMonitor,
    ) -> None:
        self._config = config
        self._dispatcher = dispatcher
        self._health_monitor = health_monitor
        self._stop_event = asyncio.Event()

    def stop(self) -> None:
        self._stop_event.set()

    async def run_forever(self) -> None:
        """Connect, register, send heartbeats, dispatch ops, and reconnect with backoff."""
        try:
            import websockets
        except ImportError:
            logger.error("The 'websockets' package is required for WS client mode.")
            return

        ws_url = build_ws_url(self._config.api_url, self._config.ws_url)
        attempt = 0

        while not self._stop_event.is_set():
            try:
                ssl_ctx = (
                    build_mtls_ssl_context(self._config)
                    if ws_url.startswith("wss://")
                    else None
                )
                logger.info("Connecting outbound agent channel to %s", ws_url)
                async with websockets.connect(
                    ws_url,
                    ssl=ssl_ctx,
                    max_size=self._config.max_response_bytes,
                    open_timeout=self._config.request_timeout_seconds,
                    ping_interval=20,
                    ping_timeout=20,
                ) as ws:
                    attempt = 0
                    register_msg = {
                        "protocol_version": PROTOCOL_VERSION,
                        "message_type": "agent_register",
                        "agent_id": self._config.agent_id,
                        "cluster_id": self._config.cluster_id,
                        "agent_version": self._config.agent_version,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    await ws.send(json.dumps(register_msg))

                    hb_task = asyncio.create_task(self._heartbeat_loop(ws))
                    try:
                        async for raw in ws:
                            await self._handle_message(ws, raw)
                    finally:
                        hb_task.cancel()
                        try:
                            await hb_task
                        except asyncio.CancelledError:
                            pass
            except asyncio.CancelledError:
                break
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                delay = compute_backoff_seconds(attempt)
                attempt += 1
                logger.warning(
                    "Agent WS connection failed (%s); retrying in %.1fs",
                    type(exc).__name__,
                    delay,
                )
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass

    async def _heartbeat_loop(self, ws) -> None:
        while not self._stop_event.is_set():
            hb = self._health_monitor.build_heartbeat()
            await ws.send(
                json.dumps(
                    {
                        "protocol_version": PROTOCOL_VERSION,
                        "message_type": "heartbeat",
                        "agent_id": hb.agent_id,
                        "cluster_id": hb.cluster_id,
                        "agent_version": hb.agent_version,
                        "timestamp": hb.timestamp,
                        "health_status": hb.health_status,
                    }
                )
            )
            await asyncio.sleep(self._config.heartbeat_interval_seconds)

    async def _handle_message(self, ws, raw: str) -> None:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return
        if (
            not isinstance(payload, dict)
            or str(payload.get("protocol_version")) != PROTOCOL_VERSION
            or payload.get("message_type") != "operation_request"
        ):
            return

        req_id = payload.get("request_id")
        operation = payload.get("operation", "")
        params = payload.get("parameters") or {}
        if not req_id or not isinstance(params, dict):
            return

        result = self._dispatcher.dispatch(
            OperationRequest(
                operation=operation,
                params=params,
                request_id=req_id,
            )
        )
        await ws.send(
            json.dumps(
                {
                    "protocol_version": PROTOCOL_VERSION,
                    "message_type": "operation_response",
                    "request_id": req_id,
                    "success": result.success,
                    "data": result.data,
                    "error": result.error,
                    "error_code": result.error_code,
                    "truncated": result.truncated,
                }
            )
        )
