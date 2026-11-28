"""Risk-exception management endpoints."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException

from ..db import get_db
from ..policy import exceptions as exception_service
from ..schemas import ExceptionCreate, ExceptionOut, ExceptionUpdate

router = APIRouter(prefix="/api/exceptions", tags=["exceptions"])


def _exception_or_404(conn: sqlite3.Connection, exception_id: int) -> dict:
    item = exception_service.get_exception(conn, exception_id)
    if item is None:
        raise HTTPException(status_code=404, detail=f"例外 {exception_id} 不存在")
    return item


@router.get("", response_model=list[ExceptionOut])
def list_exceptions(conn: sqlite3.Connection = Depends(get_db)):
    return exception_service.list_exceptions(conn)


@router.post("", response_model=ExceptionOut, status_code=201)
def create_exception(
    payload: ExceptionCreate, conn: sqlite3.Connection = Depends(get_db)
):
    try:
        return exception_service.create_exception(conn, payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{exception_id}", response_model=ExceptionOut)
def get_exception(exception_id: int, conn: sqlite3.Connection = Depends(get_db)):
    return _exception_or_404(conn, exception_id)


@router.patch("/{exception_id}", response_model=ExceptionOut)
def update_exception(
    exception_id: int,
    payload: ExceptionUpdate,
    conn: sqlite3.Connection = Depends(get_db),
):
    _exception_or_404(conn, exception_id)
    try:
        return exception_service.update_exception(
            conn, exception_id, payload.model_dump(exclude_unset=True)
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/{exception_id}", status_code=204)
def delete_exception(exception_id: int, conn: sqlite3.Connection = Depends(get_db)):
    if not exception_service.delete_exception(conn, exception_id):
        raise HTTPException(status_code=404, detail=f"例外 {exception_id} 不存在")
