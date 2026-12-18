
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

import app.monitoring.llm_metrics

from app.api.routes import router
from app.database import init_db
from app.api.auth_routes import router as auth_router
from app.api.admin_routes import router as admin_router
from app.api.remediation_routes import router as remediation_router
from app.api.cluster_routes import router as cluster_router
from app.llm.llm import close_llm_http_clients

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("Database initialized successfully")

    try:
        yield
    finally:
        await close_llm_http_clients()
        logger.info("LLM HTTP clients closed")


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
