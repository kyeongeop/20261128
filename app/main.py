"""FastAPI entrypoint for the incident timeline import wizard."""

from __future__ import annotations

import os

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile

from . import service
from .db import connect


def create_app(db_path: str | None = None) -> FastAPI:
    app = FastAPI(title="Incident Timeline - Multi-Source Import Wizard")
    app.state.db_path = db_path or os.environ.get("TIMELINE_DB", "timeline.db")

    def get_conn(request: Request):
        conn = connect(request.app.state.db_path)
        try:
            yield conn
        finally:
            conn.close()

    @app.post("/cases", status_code=201)
    def create_case(name: str = Form(...), conn=Depends(get_conn)):
        case_id = service.create_case(conn, name)
        return {"case_id": case_id, "name": name}

    @app.post("/imports/preview", status_code=201)
    async def preview(
        files: list[UploadFile] = File(...),
        default_timezone: str = Form("UTC"),
        default_year: int | None = Form(None),
        conn=Depends(get_conn),
    ):
        payloads = [(f.filename or "<unnamed>", await f.read()) for f in files]
        try:
            return service.preview_import(
                conn, payloads, default_timezone, default_year)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))

    @app.get("/imports/{session_id}/preview")
    def preview_timeline(session_id: int, conn=Depends(get_conn)):
        return {"session_id": session_id,
                "timeline": service.get_preview_timeline(conn, session_id),
                "errors": service.get_errors(conn, session_id)}

    @app.get("/imports/{session_id}/errors")
    def import_errors(session_id: int, conn=Depends(get_conn)):
        return {"session_id": session_id,
                "errors": service.get_errors(conn, session_id)}

    @app.post("/cases/{case_id}/imports/{session_id}/commit")
    def commit(case_id: int, session_id: int, conn=Depends(get_conn)):
        try:
            return service.commit_import(conn, session_id, case_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=exc.args[0])

    @app.get("/cases/{case_id}/timeline")
    def case_timeline(case_id: int, conn=Depends(get_conn)):
        return {"case_id": case_id,
                "timeline": service.get_case_timeline(conn, case_id)}

    return app


app = create_app()
