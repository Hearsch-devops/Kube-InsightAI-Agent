"""FastAPI entry point for the Kube-InsightAI V2.0 remote Kubernetes agent.

Batch 3 provides internal health/readiness endpoints and the allowlisted
dispatcher/heartbeat foundation. Outbound persistent mTLS connection routing
to the central platform is intentionally deferred to Batch 4.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response, status

from remote_agent.config import AgentConfig, load_config
from remote_agent.dispatcher import OperationDispatcher
from remote_agent.health import AgentHealthMonitor
from remote_agent.k8s_client import KubernetesClientManager
from remote_agent.schemas import HealthStatus

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("remote_agent.main")


def create_app(
    *,
    config: AgentConfig | None = None,
    k8s_manager: KubernetesClientManager | None = None,
) -> FastAPI:
    agent_config = config or load_config()
    k8s = k8s_manager or KubernetesClientManager(
        request_timeout_seconds=agent_config.request_timeout_seconds
    )
    dispatcher = OperationDispatcher(
        k8s,
        max_response_bytes=agent_config.max_response_bytes,
        max_log_lines=agent_config.max_log_lines,
        max_log_bytes=agent_config.max_log_bytes,
    )
    health_monitor = AgentHealthMonitor(agent_config, k8s)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info(
            "Starting Kube-InsightAI remote agent version=%s cluster=%s agent=%s",
            agent_config.agent_version,
            agent_config.cluster_id,
            agent_config.agent_id,
        )
        import asyncio
        import os

        ws_task = None
        ws_client = None

        try:
            if os.getenv(
                "KUBE_INSIGHTAI_ENABLE_WS_CLIENT", "false"
            ).strip().lower() == "true":
                from remote_agent.ws_client import RemoteAgentWebSocketClient

                ws_client = RemoteAgentWebSocketClient(
                    agent_config, dispatcher, health_monitor
                )
                ws_task = asyncio.create_task(ws_client.run_forever())
                logger.info("Remote agent WebSocket client started.")

            yield
        finally:
            try:
                if ws_client is not None:
                    ws_client.stop()

                if ws_task is not None:
                    ws_task.cancel()
                    try:
                        await ws_task
                    except asyncio.CancelledError:
                        pass
            finally:
                logger.info(
                    "Shutting down Kube-InsightAI remote agent gracefully."
                )
                k8s.close()

    app = FastAPI(
        title="Kube-InsightAI Remote Agent",
        version=agent_config.agent_version,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.config = agent_config
    app.state.k8s = k8s
    app.state.dispatcher = dispatcher
    app.state.health_monitor = health_monitor

    @app.get("/healthz", response_model=HealthStatus)
    def liveness() -> HealthStatus:
        """Internal liveness check returning safe operational metadata only."""
        return health_monitor.evaluate()

    @app.get("/readyz", response_model=HealthStatus)
    def readiness(response: Response) -> HealthStatus:
        """Internal readiness check requiring valid cert and reachable Kubernetes API."""
        result = health_monitor.evaluate()
        if result.status != "healthy":
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return result

    return app


def _run() -> None:
    import uvicorn

    cfg = load_config()
    app = create_app(config=cfg)
    uvicorn.run(
        app,
        host=cfg.health_host,
        port=cfg.health_port,
        access_log=False,
        log_level="info",
    )


if __name__ == "__main__":
    _run()
