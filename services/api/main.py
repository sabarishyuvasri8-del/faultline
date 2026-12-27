"""FAULTLINE FastAPI application factory, session middleware, CORS, and sanitized error handling."""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from packages.core.config import get_settings
from packages.core.db import get_session_factory, init_db
from packages.core.durable import maybe_launch_dbos
from packages.foundry.snapshots import seed_judge_snapshots_if_empty

from services.api.routes_apps import router as apps_router
from services.api.routes_evals import router as evals_router
from services.api.routes_hitl import router as hitl_router
from services.api.routes_runs import router as runs_router

logger = logging.getLogger("faultline.api")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    maybe_launch_dbos()
    sf = get_session_factory()
    async with sf() as session:
        await seed_judge_snapshots_if_empty(session)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="FAULTLINE Control Plane API",
        description="Autonomous MCP Chaos Foundry, Red-Teamer, Formal Cedar Policy Compiler & DPO Flywheel",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def session_cookie_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if not request.cookies.get("faultline_session") and not request.headers.get("X-Session-Id"):
            response.set_cookie(
                key="faultline_session",
                value=f"sess_{uuid.uuid4().hex[:16]}",
                httponly=True,
                samesite="lax",
            )
        return response

    @app.exception_handler(Exception)
    async def sanitized_exception_handler(_request: Request, exc: Exception):
        trace_ref = uuid.uuid4().hex[:12]
        logger.exception("Unhandled error trace_ref=%s: %s", trace_ref, exc)
        return JSONResponse(
            status_code=500,
            content={"error": "Internal server error", "trace_ref": trace_ref},
        )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "faultline-api"}

    app.include_router(apps_router)
    app.include_router(runs_router)
    app.include_router(hitl_router)
    app.include_router(evals_router)
    return app


app = create_app()
