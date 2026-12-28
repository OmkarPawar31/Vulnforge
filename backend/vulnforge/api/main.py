from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from vulnforge.analysis.analyser import analyser_loop
from vulnforge.api.routes.auth import router as auth_router
from vulnforge.api.routes.findings import router as findings_router
from vulnforge.api.routes.reports import router as reports_router
from vulnforge.api.routes.scans import router as scans_router
from vulnforge.api.routes.system import router as system_router
from vulnforge.api.routes.targets import router as targets_router
from vulnforge.config import get_settings
from vulnforge.db.client import close_client
from vulnforge.security.rbac import authenticate_request

logger = logging.getLogger("vulnforge.api")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = app.state.settings
    task = asyncio.create_task(analyser_loop(settings), name="vulnforge-analyser")
    logger.info("analysis worker started")
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        await close_client()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="VulnForge Light", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.cors_origin],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Content-Type", "X-Requested-With"],
    )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Any:
        s = request.app.state.settings
        request.state.user = authenticate_request(
            request,
            secret=s.jwt_secret,
            issuer=s.jwt_issuer,
            audience=s.jwt_audience,
            cookie_name=s.cookie_name,
        )
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin")
            xrw = request.headers.get("x-requested-with")
            if origin != s.cors_origin or xrw != "vulnforge":
                return JSONResponse(status_code=403, content={"detail": "CSRF validation failed"})
        return await call_next(request)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    app.include_router(system_router, prefix="/api/v1")
    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(targets_router, prefix="/api/v1")
    app.include_router(scans_router, prefix="/api/v1")
    app.include_router(findings_router, prefix="/api/v1")
    app.include_router(reports_router, prefix="/api/v1")
    return app


app = create_app()
