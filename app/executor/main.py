"""Standalone Kube-InsightAI executor API.

This initial scaffold intentionally exposes health checks only.
Do not add a Pod-deletion endpoint until service-to-service authentication,
approved-proposal validation, and execution auditing are implemented.
"""

import logging

from fastapi import FastAPI

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Kube-InsightAI Executor",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.get("/", include_in_schema=False)
async def health_check() -> dict[str, str]:
    return {
        "status": "ok",
        "service": "Kube-InsightAI Executor",
    }


@app.get("/healthz", include_in_schema=False)
async def healthz() -> dict[str, str]:
    return {"status": "ok"}
