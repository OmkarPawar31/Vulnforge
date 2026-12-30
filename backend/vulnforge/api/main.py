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
from vulnforge.analysis.kev import ensure_kev
from vulnforge.api.routes.auth import router as auth_router
from vulnforge.api.routes.eval import router as eval_router
from vulnforge.api.routes.findings import router as findings_router
from vulnforge.api.routes.reports import router as reports_router
from vulnforge.api.routes.scans import router as scans_router
from vulnforge.api.routes.stats import router as stats_router
from vulnforge.api.routes.system import router as system_router
from vulnforge.api.routes.targets import router as targets_router
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import close_client, get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.security.rbac import authenticate_request

logger = logging.getLogger("vulnforge.api")


async def _kev_maintenance(settings: Settings) -> None:
    await asyncio.sleep(2)
    while True:
        status = "unavailable"
        meta: dict[str, Any] = {}
        try:
            status, meta = await asyncio.wait_for(
                ensure_kev(get_db(settings), kev_url=settings.kev_url), timeout=40
            )
            logger.info("KEV maintenance status=%s catalog=%s", status, meta.get("catalog_version"))
            await write_audit_log(
                get_db(settings),
                actor="api-startup",
                action="kev_refresh",
                target="kev",
                result=status,
                details={
                    "catalog_version": meta.get("catalog_version"),
                    "count": meta.get("count"),
                },
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "KEV maintenance failed (scan still completes with unavailable): %s", exc
            )
            try:
                await write_audit_log(
                    get_db(settings),
                    actor="api-startup",
                    action="kev_refresh",
                    target="kev",
                    result="unavailable",
                    details={"error": exc.__class__.__name__},
                )
            except Exception:  # noqa: BLE001
                logger.debug("KEV maintenance audit write failed", exc_info=True)
        await asyncio.sleep(3600 if status == "ok" else 600)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = app.state.settings
    from vulnforge.db.bootstrap import ensure_indexes

    try:
        await ensure_indexes()
    except Exception as exc:  # noqa: BLE001
        logger.warning("ensure_indexes failed at startup: %s", exc)
    task = asyncio.create_task(analyser_loop(settings), name="vulnforge-analyser")
    kev_task = asyncio.create_task(_kev_maintenance(settings), name="vulnforge-kev-refresh")
    logger.info("analysis worker started")
    try:
        yield
    finally:
        for t in (task, kev_task):
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await t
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
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    app.include_router(system_router, prefix="/api/v1")
    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(targets_router, prefix="/api/v1")
    app.include_router(scans_router, prefix="/api/v1")
    app.include_router(findings_router, prefix="/api/v1")
    app.include_router(reports_router, prefix="/api/v1")
    app.include_router(stats_router, prefix="/api/v1")
    app.include_router(eval_router, prefix="/api/v1")
    return app


app = create_app()
