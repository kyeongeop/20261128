"""FastAPI application entry point for the vulnerability triage workbench."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from .db import connect, init_db
from .dependencies import _settings
from .routers import advisories, importer


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        settings = _settings()
        settings.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = connect(settings.db_path)
        init_db(conn)
        conn.close()
        yield

    app = FastAPI(
        title="Vulnerability Triage Workbench",
        version="1.0.0",
        description="Imports heterogeneous vulnerability advisories into a "
        "unified, deduplicated SQLite-backed case store.",
        lifespan=lifespan,
    )
    app.include_router(importer.router)
    app.include_router(advisories.router)

    @app.get("/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok"}

    return app


app = create_app()
