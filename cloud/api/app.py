"""FastAPI application factory."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from cloud.api.lifespan import lifespan
from cloud.api.routes import (
    admin, auth, contact, dashboard, health, queue, scans, schedules, support, user,
)
from cloud.settings import get_settings
_EDITION = "community"


def _verify_edition() -> None:
    """Refuse to run this edition under a different SCANNER_MODE."""
    import os
    mode = os.environ.get("SCANNER_MODE", "").strip().lower()
    if mode and mode != _EDITION:
        raise RuntimeError(
            f"This build is Fusen {_EDITION}, but SCANNER_MODE={mode!r}. "
            f"Set SCANNER_MODE={_EDITION!r} or deploy the {mode} edition."
        )


API_PREFIX = "/api/v1"


def create_app() -> FastAPI:
    _verify_edition()
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        version="0.4.0",
        docs_url="/docs" if not settings.is_prod else None,
        redoc_url="/redoc" if not settings.is_prod else None,
        openapi_url="/openapi.json" if not settings.is_prod else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health.router)
    app.include_router(health.router, prefix=API_PREFIX)
    app.include_router(auth.router, prefix=API_PREFIX)
    app.include_router(admin.router, prefix=API_PREFIX)
    app.include_router(dashboard.router, prefix=API_PREFIX)
    app.include_router(scans.router, prefix=API_PREFIX)
    app.include_router(schedules.router, prefix=API_PREFIX)
    app.include_router(queue.router, prefix=API_PREFIX)
    app.include_router(contact.router, prefix=API_PREFIX)
    app.include_router(support.router, prefix=API_PREFIX)
    app.include_router(user.router, prefix=API_PREFIX)


    @app.get("/")
    async def root() -> dict:
        return {
            "name": settings.app_name,
            "version": "0.4.0",
            "environment": settings.environment,
            "docs": "/docs" if not settings.is_prod else None,
        }

    return app
