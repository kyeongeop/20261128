"""Token-based permission checks for the timeline API."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    name: str
    permissions: frozenset


def get_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="missing bearer token")
    conn: sqlite3.Connection = request.app.state.db
    row = conn.execute(
        "SELECT name, permissions FROM principals WHERE token = ?",
        (credentials.credentials,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="invalid token")
    return Principal(row["name"], frozenset(row["permissions"].split()))


def require(permission: str):
    def checker(principal: Principal = Depends(get_principal)) -> Principal:
        if permission not in principal.permissions:
            raise HTTPException(
                status_code=403,
                detail=f"missing permission: {permission}",
            )
        return principal

    return checker
