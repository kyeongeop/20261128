"""FastAPI 公共依赖。"""

from __future__ import annotations

from fastapi import Header


def current_analyst_id(
    x_analyst_id: int | None = Header(default=None, alias="X-Analyst-Id"),
) -> int:
    """通过请求头识别当前分析员。"""
    if x_analyst_id is None:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=401,
            detail="缺少请求头 X-Analyst-Id",
        )
    return x_analyst_id
