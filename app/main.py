"""FastAPI 应用入口。

启动时建表并从仓库 fixture 写入默认脱敏规则；
测试通过 ``INCIDENT_DB_PATH`` 覆盖数据库位置。
"""

from __future__ import annotations
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from app import repositories
from app.db import connect, init_db
from app.routers import exports, incidents, rules

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
DEFAULT_RULES_FIXTURE = FIXTURES_DIR / "default_rules.json"
SAMPLE_INCIDENT_FIXTURE = FIXTURES_DIR / "sample_incident.json"


@asynccontextmanager
async def lifespan(app: FastAPI):
    connection = connect()
    init_db(connection)
    repositories.seed_default_rules(connection, DEFAULT_RULES_FIXTURE)
    connection.close()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="事故时间线导出脱敏服务",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.include_router(incidents.router)
    app.include_router(rules.router)
    app.include_router(exports.router)

    @app.get("/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok"}

    return app


app = create_app()
