"""事故时间线应用入口。

启动：``uvicorn app.main:app``（或 ``python run.py``）。
"""

from __future__ import annotations

from fastapi import FastAPI

from app.database import init_db
from app.routers import cases, handovers


def create_app() -> FastAPI:
    app = FastAPI(
        title="事故时间线与案件交接清单 API",
        version="1.0.0",
        description="管理事故时间线，并在分析员换班时生成与确认案件交接清单。",
    )
    init_db()
    app.include_router(cases.router)
    app.include_router(handovers.router)

    @app.get("/health", tags=["meta"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
