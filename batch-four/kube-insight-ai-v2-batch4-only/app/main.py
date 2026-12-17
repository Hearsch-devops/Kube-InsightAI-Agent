import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

import app.monitoring.cluster_metrics  # noqa: F401
import app.monitoring.llm_metrics  # noqa: F401

from app.api.admin_routes import router as admin_router
from app.api.agent_ws_routes import router as agent_ws_router
from app.api.auth_routes import router as auth_router
from app.api.cluster_routes import router as cluster_router
from app.api.remediation_routes import router as remediation_router
from app.api.routes import router
from app.database import SessionLocal, init_db
from app.llm.llm import close_llm_http_clients
from app.services.agent_connection_manager import agent_connection_manager

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


async def _heartbeat_sweeper_loop(stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        try:
            with SessionLocal() as db:
                await agent_connection_manager.sweep_stale_heartbeats(db=db)
        except Exception as exc:
            logger.warning("Heartbeat sweeper error: %s", type(exc).__name__)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=30)
        except asyncio.TimeoutError:
            pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("Database initialized successfully")

    stop_event = asyncio.Event()
    sweeper_task = asyncio.create_task(_heartbeat_sweeper_loop(stop_event))

    try:
        yield
    finally:
        stop_event.set()
        sweeper_task.cancel()
        try:
            await sweeper_task
        except asyncio.CancelledError:
            pass
        with SessionLocal() as db:
            await agent_connection_manager.shutdown(db=db)
        await close_llm_http_clients()
        logger.info("Agent connections and LLM HTTP clients closed")


app = FastAPI(
    title="Kube-InsightAI",
    lifespan=lifespan,
)


@app.get("/")
async def health_check():
    return {
        "status": "ok",
        "service": "Kube-InsightAI",
    }


@app.get("/metrics", include_in_schema=False)
async def metrics():
    return Response(
        content=generate_latest(),
        media_type=CONTENT_TYPE_LATEST,
    )


app.include_router(router, prefix="/api")
app.include_router(auth_router, prefix="/api")
app.include_router(admin_router, prefix="/api")
app.include_router(remediation_router, prefix="/api")
app.include_router(cluster_router, prefix="/api")
app.include_router(agent_ws_router, prefix="/api")
