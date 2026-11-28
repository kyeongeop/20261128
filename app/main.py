"""FastAPI 应用工厂。"""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .database import init_db
from .routers import assessments, events, hypotheses


STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="事故时间线：假设与证据关联",
        version="1.0.0",
        description=(
            "分析员可维护多个假设，并为每个事件标注支持、反驳或未知及理由；"
            "判断独立于原始事件存储，切换假设只改变展示。"
        ),
        lifespan=lifespan,
    )

    app.include_router(events.router)
    app.include_router(hypotheses.router)
    app.include_router(assessments.router)

    @app.get("/health", tags=["meta"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.mount(
        "/static",
        StaticFiles(directory=STATIC_DIR),
        name="static",
    )

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app
