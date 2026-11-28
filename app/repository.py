"""Read-side queries returning serialized advisory dictionaries."""
from __future__ import annotations

import json
import sqlite3


def _load_children(conn: sqlite3.Connection, advisory_id: int) -> dict:
    packages = []
    for pkg in conn.execute(
        "SELECT * FROM advisory_packages WHERE advisory_id = ? ORDER BY id",
        (advisory_id,),
    ):
        ranges = [
            dict(rng)
            for rng in conn.execute(
                "SELECT introduced, fixed, last_affected, "
                'constraint_text AS "constraint" FROM affected_ranges '
                "WHERE package_id = ? ORDER BY id",
                (pkg["id"],),
            )
        ]
        package = dict(pkg)
        package.pop("id")
        package.pop("advisory_id")
        package["affected_ranges"] = ranges
        packages.append(package)

    references = [
        {"url": row["url"], "kind": row["kind"], "title": row["title"]}
        for row in conn.execute(
            "SELECT url, kind, title FROM advisory_references "
            "WHERE advisory_id = ? ORDER BY id",
            (advisory_id,),
        )
    ]
    return {"packages": packages, "references": references}


def serialize_advisory(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    data = dict(row)
    data["raw_record"] = json.loads(data["raw_record"])
    data.update(_load_children(conn, row["id"]))
    return data


def get_advisory(
    conn: sqlite3.Connection, source: str, source_ref: str
) -> dict | None:
    row = conn.execute(
        "SELECT * FROM advisories WHERE source = ? AND source_ref = ?",
        (source, source_ref),
    ).fetchone()
    if row is None:
        return None
    return serialize_advisory(conn, row)


def list_advisories(
    conn: sqlite3.Connection,
    *,
    cve_id: str | None = None,
    severity: str | None = None,
    limit: int = 100,
) -> list[dict]:
    sql = "SELECT * FROM advisories WHERE 1 = 1"
    params: list[object] = []
    if cve_id:
        sql += " AND cve_id = ?"
        params.append(cve_id.upper())
    if severity:
        sql += " AND severity = ?"
        params.append(severity.lower())
    sql += " ORDER BY imported_at DESC, id DESC LIMIT ?"
    params.append(limit)
    return [serialize_advisory(conn, row) for row in conn.execute(sql, params)]


def count_advisories(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0]
