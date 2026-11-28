"""FastAPI application: owner suggestions, imports and manual overrides."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException

from . import config, overrides
from .importer import import_vulnerabilities
from .loader import load_fixtures
from .schemas import (
    ImportResponse,
    OverrideRequest,
    OverrideResponse,
    SuggestionResponse,
    VulnerabilityRecord,
)
from .suggester import suggest_owner

DEFAULT_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def create_app(
    db_path: str | Path = config.DEFAULT_DB_PATH,
    fixtures_dir: str | Path = DEFAULT_FIXTURES,
    *,
    reload_fixtures: bool = False,
) -> FastAPI:
    """Application factory.

    Tests pass ``db_path=":memory:"``; a fresh fixture-loaded database is
    created on startup unless one already exists on disk.
    """
    app = FastAPI(title="Vulnerability Triage Workbench", version="0.1.0")
    db_file = Path(db_path)
    if reload_fixtures or db_path == ":memory:" or not db_file.exists():
        app.state.conn = load_fixtures(db_path, fixtures_dir)
    else:
        from .database import connect, init_db

        app.state.conn = connect(db_path)
        init_db(app.state.conn)

    def get_conn() -> sqlite3.Connection:
        return app.state.conn

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get(
        "/vulnerabilities/{external_key}/suggestion",
        response_model=SuggestionResponse,
    )
    def get_suggestion(
        external_key: str,
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> dict:
        try:
            return suggest_owner(conn, external_key)
        except KeyError:
            raise HTTPException(status_code=404, detail="vulnerability not found")

    @app.post("/imports", response_model=ImportResponse)
    def post_import(
        records: list[VulnerabilityRecord],
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> dict:
        return import_vulnerabilities(conn, [record.model_dump() for record in records])

    @app.put(
        "/vulnerabilities/{external_key}/owner",
        response_model=OverrideResponse,
    )
    def put_owner(
        external_key: str,
        payload: OverrideRequest,
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> dict:
        try:
            result = overrides.set_override(
                conn,
                external_key,
                payload.owner,
                reason=payload.reason,
                set_by=payload.set_by,
            )
        except KeyError:
            raise HTTPException(status_code=404, detail="vulnerability not found")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {
            "vulnerability_external_key": external_key,
            **result,
        }

    @app.delete("/vulnerabilities/{external_key}/owner")
    def delete_owner(
        external_key: str,
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> dict[str, bool]:
        try:
            removed = overrides.clear_override(conn, external_key)
        except KeyError:
            raise HTTPException(status_code=404, detail="vulnerability not found")
        return {"removed": removed}

    return app


app = create_app()
