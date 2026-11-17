"""Standalone Kube-InsightAI executor API.

This initial scaffold intentionally exposes health checks only.
Do not add a Pod-deletion endpoint until service-to-service authentication,
approved-proposal validation, and execution auditing are implemented.
"""
import hmac
import os

import logging

from fastapi import FastAPI, Header, HTTPException

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

EXECUTOR_TOKEN = os.getenv("EXECUTOR_TOKEN")

if not EXECUTOR_TOKEN:
    logger.warning("EXECUTOR_TOKEN is not configured")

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

def verify_executor_token(
    authorization: str | None = Header(default=None),
) -> None:
    if not EXECUTOR_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Executor authentication is not configured.",
        )

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing authentication token.",
        )

    supplied_token = authorization.removeprefix("Bearer ").strip()

    if not hmac.compare_digest(supplied_token, EXECUTOR_TOKEN):
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication token.",
        )