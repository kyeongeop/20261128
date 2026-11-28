"""FastAPI surface for the incident timeline query service."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import engine, export
from .errors import QueryError
from .store import EventStore

DB_PATH = os.environ.get("TIMELINE_DB", "timeline.db")


class EventIn(BaseModel):
    ts: str
    host: str
    service: str = ""
    level: str = "info"
    type: str = ""
    message: str = ""
    trace_id: str = ""
    duration_ms: float | None = None
    tags: list[str] = Field(default_factory=list)


def create_app(db_path: str | None = None) -> FastAPI:
    store = EventStore(db_path or DB_PATH)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        store.close()

    app = FastAPI(title="Incident Timeline Query", lifespan=lifespan)
    app.state.store = store

    @app.exception_handler(QueryError)
    async def query_error_handler(_: Request, exc: QueryError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": exc.to_dict()})

    def get_store() -> EventStore:
        return store

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "events": store.count()}

    @app.post("/api/events", status_code=201)
    def ingest(event: EventIn, db: EventStore = Depends(get_store)) -> dict:
        event_id = db.add_event(**event.model_dump())
        return {"id": event_id}

    @app.get("/api/query")
    def run_query(
        q: str = Query(..., description="timeline query string"),
        limit: int | None = Query(None, ge=1),
        format: Literal["json", "csv"] = "json",
        db: EventStore = Depends(get_store),
    ):
        result = engine.execute(db, q, limit)
        if format == "csv":
            return PlainTextResponse(
                export.to_csv(result),
                media_type="text/csv",
                headers={"Content-Disposition": "attachment; filename=timeline.csv"},
            )
        return {
            "query": result.query,
            "limit": result.limit,
            "matched": result.matched,
            "truncated": result.truncated,
            "chains": result.chains,
        }

    @app.get("/api/query/validate")
    def validate(q: str = Query(...)) -> dict:
        from .parser import parse

        parse(q)
        return {"valid": True}

    return app


app = create_app()
