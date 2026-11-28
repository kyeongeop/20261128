from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.db import default_database_path, initialize_database, open_database
from app.repository import (
    NotFoundError,
    build_timeline,
    clear_host_correction,
    list_incidents,
    set_host_correction,
)
from app.schemas import CorrectionRequest

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    database_path: str | Path | None = None,
    *,
    seed_demo: bool = True,
) -> FastAPI:
    resolved_database_path = Path(database_path or default_database_path())

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        initialize_database(resolved_database_path, seed_demo=seed_demo)
        yield

    app = FastAPI(
        title="事故时间线时钟校准",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.database_path = resolved_database_path

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/incidents")
    def incidents(request: Request) -> list[dict]:
        with open_database(request.app.state.database_path) as connection:
            return list_incidents(connection)

    @app.get("/api/incidents/{incident_id}/timeline")
    def timeline(
        incident_id: str,
        request: Request,
        view: Literal["raw", "corrected"] = "corrected",
    ) -> dict:
        try:
            with open_database(request.app.state.database_path) as connection:
                return build_timeline(connection, incident_id, view)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.put("/api/hosts/{host_id}/correction")
    def apply_correction(
        host_id: str,
        correction: CorrectionRequest,
        request: Request,
        view: Literal["raw", "corrected"] = "corrected",
    ) -> dict:
        try:
            with open_database(request.app.state.database_path) as connection:
                incident_id = set_host_correction(
                    connection,
                    host_id,
                    offset_ms=correction.offset_ms,
                    confidence_ms=correction.confidence_ms,
                    note=correction.note,
                )
                return build_timeline(connection, incident_id, view)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.delete("/api/hosts/{host_id}/correction")
    def reset_correction(
        host_id: str,
        request: Request,
        view: Literal["raw", "corrected"] = "corrected",
    ) -> dict:
        try:
            with open_database(request.app.state.database_path) as connection:
                incident_id = clear_host_correction(connection, host_id)
                return build_timeline(connection, incident_id, view)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
