
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

import app.monitoring.llm_metrics

from app.api.routes import router
from app.database import init_db
from app.db_identities import (
    DatabaseIdentityError,
    central_agent_session,
    dispose_identity_engines,
)
from app.api.auth_routes import router as auth_router
from app.api.admin_routes import router as admin_router
from app.api.remediation_routes import router as remediation_router
from app.api.cluster_routes import router as cluster_router
from app.llm.llm import close_llm_http_clients
from app.api.agent_ws_routes import router as agent_ws_router
from app.api.incident_routes import router as incident_router
from app.api.ai_evolution_routes import router as ai_evolution_router
from app.api.rag_routes import router as rag_router
from app.services.agent_connection_manager import agent_connection_manager

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


async def _heartbeat_sweeper():
    """Periodically disconnect remote agents with stale heartbeats."""
    while True:
        await asyncio.sleep(30)
        try:
            with central_agent_session() as db:
                stale = await agent_connection_manager.sweep_stale_heartbeats(
                    db=db
                )
                if stale:
                    logger.warning(
                        "Disconnected %s remote agent(s) with stale heartbeats",
                        len(stale),
                    )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Remote-agent heartbeat sweep failed")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("Database initialized successfully")

    heartbeat_task = asyncio.create_task(_heartbeat_sweeper())

    try:
        yield
    finally:
        heartbeat_task.cancel()
        try:
            await heartbeat_task
        except asyncio.CancelledError:
            pass

        try:
            with central_agent_session() as db:
                await agent_connection_manager.shutdown(db=db)
        except DatabaseIdentityError as exc:
            logger.warning("Central-agent DB identity unavailable during shutdown: %s", exc)
            await agent_connection_manager.shutdown(db=None)
        except Exception:
            logger.exception("Remote-agent shutdown failed")
        finally:
            dispose_identity_engines()
            await close_llm_http_clients()
            logger.info("LLM HTTP clients and identity DB pools closed")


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
app.include_router(incident_router, prefix="/api")
app.include_router(ai_evolution_router, prefix="/api")
app.include_router(rag_router, prefix="/api")
