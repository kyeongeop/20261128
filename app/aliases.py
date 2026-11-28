"""Alias propagation: group cases that refer to the same vulnerability.

Different databases assign different identifiers to the same vulnerability
(e.g. CVE / GHSA / CNVD). A case may carry several aliases. Two cases are
considered duplicates when they share an alias directly, or transitively
through a chain of cases (alias propagation / 别名传递).
"""
from __future__ import annotations

import sqlite3


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[int, int] = {}

    def find(self, x: int) -> int:
        self.parent.setdefault(x, x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def candidate_groups(conn: sqlite3.Connection) -> list[dict]:
    """Return groups of open cases linked by shared/transitive aliases.

    Each group lists its member cases and the propagated alias set with the
    sources that reported each alias.
    """
    rows = conn.execute(
        """
        SELECT ca.case_id, ca.alias, ca.source
        FROM case_aliases ca
        JOIN cases c ON c.id = ca.case_id
        WHERE c.status = 'open'
        ORDER BY ca.case_id, ca.alias
        """
    ).fetchall()

    uf = _UnionFind()
    alias_cases: dict[str, list[int]] = {}
    alias_sources: dict[str, set[str]] = {}
    for row in rows:
        uf.find(row["case_id"])
        bucket = alias_cases.setdefault(row["alias"], [])
        if bucket:
            uf.union(bucket[0], row["case_id"])
        bucket.append(row["case_id"])
        alias_sources.setdefault(row["alias"], set()).add(row["source"])

    groups: dict[int, dict] = {}
    for row in rows:
        root = uf.find(row["case_id"])
        group = groups.setdefault(root, {"case_ids": set(), "aliases": set()})
        group["case_ids"].add(row["case_id"])
        group["aliases"].add(row["alias"])

    result = []
    for group in groups.values():
        if len(group["case_ids"]) < 2:
            continue
        result.append(
            {
                "case_ids": sorted(group["case_ids"]),
                "aliases": [
                    {"alias": a, "sources": sorted(alias_sources[a])}
                    for a in sorted(group["aliases"])
                ],
            }
        )
    result.sort(key=lambda g: g["case_ids"])
    return result
