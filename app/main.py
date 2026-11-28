from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.db import Database
from app.errors import TimelineError
from app.schemas import DecisionRequest, IngestEventRequest
from app.service import TimelineService


BASE_DIR = Path(__file__).resolve().parent


def _env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off"}


def create_app(
    database_path: str | Path | None = None,
    *,
    window_seconds: int | None = None,
    seed_demo: bool | None = None,
) -> FastAPI:
    path = Path(
        database_path
        or os.getenv("TIMELINE_DB", str(BASE_DIR.parent / "data" / "timeline.db"))
    )
    database = Database(path)
    window = window_seconds or int(os.getenv("MERGE_WINDOW_SECONDS", "300"))
    service = TimelineService(database, window_seconds=window)
    should_seed = (
        _env_flag("AUTO_SEED_DEMO", True) if seed_demo is None else seed_demo
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        database.initialize()
        if should_seed:
            from app.seed import seed_demo_data

            seed_demo_data(service, database)
        yield

    application = FastAPI(
        title="Incident Timeline · Conflict Event Merge",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.state.database = database
    application.state.service = service
    application.mount(
        "/static", StaticFiles(directory=BASE_DIR / "static"), name="static"
    )

    @application.exception_handler(TimelineError)
    async def timeline_error_handler(_, exc: TimelineError):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.message, "error": exc.__class__.__name__},
        )

    @application.exception_handler(ValueError)
    async def value_error_handler(_, exc: ValueError):
        return JSONResponse(
            status_code=422, content={"detail": str(exc), "error": "InvalidInput"}
        )

    @application.get("/", include_in_schema=False)
    def index():
        return FileResponse(BASE_DIR / "static" / "index.html")

    @application.get("/healthz")
    def healthz():
        return {"status": "ok", "database": str(path)}

    @application.get("/api/meta")
    def meta():
        return {
            "merge_window_seconds": window,
            "decisions": ["keep", "split", "unknown"],
            "raw_events_immutable": True,
        }

    @application.get("/api/stats")
    def stats():
        return service.stats()

    @application.get("/api/candidates")
    def candidates(
        status: str | None = Query(
            default=None, pattern="^(pending|keep|split|unknown)$"
        )
    ):
        return service.list_candidates(status)

    @application.get("/api/candidates/{candidate_id}")
    def candidate_detail(candidate_id: int):
        return service.get_candidate(candidate_id)

    @application.post("/api/candidates/{candidate_id}/decision")
    def decide(candidate_id: int, request: DecisionRequest):
        return service.decide(
            candidate_id,
            request.decision,
            reviewer=request.reviewer,
            note=request.note,
        )

    @application.post("/api/events", status_code=201)
    def ingest_event(request: IngestEventRequest):
        return service.ingest_event(request.model_dump())

    @application.get("/api/timeline")
    def timeline():
        return service.list_timeline()

    @application.get("/api/raw-events")
    def raw_events():
        return service.list_raw_events()

    @application.get("/api/decisions")
    def decisions():
        return service.list_decisions()

    return application


app = create_app()
