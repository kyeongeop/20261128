"""FastAPI application factory for the vulnerability triage workbench."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from .api import exceptions, rules, vulnerabilities
from .db import DEFAULT_DB_PATH, init_db


def create_app(db_path: str | None = None) -> FastAPI:
    resolved_path = db_path or DEFAULT_DB_PATH

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_db(resolved_path)
        yield

    app = FastAPI(
        title="漏洞分诊工作台 - 修复时限策略",
        version="0.1.0",
        description=(
            "按可达性、资产暴露、数据等级与现有例外计算修复到期时间，"
            "规则变更仅影响新案件或显式批量重算。"
        ),
        lifespan=lifespan,
    )
    app.state.db_path = resolved_path

    @app.get("/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok"}

    app.include_router(rules.router)
    app.include_router(exceptions.router)
    app.include_router(vulnerabilities.router)
    return app


app = create_app()
