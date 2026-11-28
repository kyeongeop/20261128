"""Query engine: compiles the AST to SQL and matches event sequences."""

from __future__ import annotations

from dataclasses import dataclass

from . import ast_nodes as ast
from .errors import QuerySemanticError
from .parser import parse
from .store import EventStore, normalize_ts

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
# Safety cap on rows scanned per selector when matching sequences.
SCAN_CAP = 5000

NUMERIC_FIELDS = {"duration_ms"}


@dataclass
class QueryResult:
    query: str
    limit: int
    truncated: bool
    chains: list[list[dict]]

    @property
    def matched(self) -> int:
        return len(self.chains)


def clamp_limit(limit: int | None) -> int:
    if limit is None:
        return DEFAULT_LIMIT
    return max(1, min(limit, MAX_LIMIT))


def compile_expr(expr: ast.Expr, source: str) -> tuple[str, list]:
    """Compile a selector expression to a SQL WHERE fragment + params."""
    if isinstance(expr, ast.And):
        parts = [compile_expr(e, source) for e in expr.operands]
        return _join("AND", parts)
    if isinstance(expr, ast.Or):
        parts = [compile_expr(e, source) for e in expr.operands]
        return _join("OR", parts)
    if isinstance(expr, ast.Not):
        sql, params = compile_expr(expr.operand, source)
        return f"NOT ({sql})", params
    if isinstance(expr, ast.TagMatch):
        return (
            "EXISTS (SELECT 1 FROM json_each(events.tags) je WHERE je.value = ?)",
            [expr.tag],
        )
    if isinstance(expr, ast.TimeWindow):
        return _compile_window(expr, source)
    if isinstance(expr, ast.Comparison):
        return _compile_comparison(expr, source)
    raise TypeError(f"unsupported node: {expr!r}")


def _join(op: str, parts: list[tuple[str, list]]) -> tuple[str, list]:
    sql = f" {op} ".join(f"({sql})" for sql, _ in parts)
    params: list = [p for _, ps in parts for p in ps]
    return sql, params


def _compile_window(expr: ast.TimeWindow, source: str) -> tuple[str, list]:
    clauses: list[str] = []
    params: list = []
    try:
        if expr.start is not None:
            clauses.append("ts >= ?")
            params.append(normalize_ts(expr.start))
        if expr.end is not None:
            clauses.append("ts <= ?")
            params.append(normalize_ts(expr.end))
    except ValueError:
        raise QuerySemanticError(
            "invalid datetime in window; use ISO-8601, e.g. 2026-11-28T10:30:00Z",
            source,
            expr.column,
        ) from None
    return " AND ".join(clauses), params


def _compile_comparison(expr: ast.Comparison, source: str) -> tuple[str, list]:
    field, op, value = expr.field, expr.op, expr.value
    if field in NUMERIC_FIELDS:
        try:
            number = float(value)
        except ValueError:
            raise QuerySemanticError(
                f"field {field!r} expects a numeric value, got {value!r}",
                source,
                expr.column,
            ) from None
        sql_op = {":": "=", "=": "=", "!=": "!=", ">": ">", ">=": ">=", "<": "<", "<=": "<="}.get(op)
        if sql_op is None:
            raise QuerySemanticError(
                f"operator {op!r} is not supported for numeric field {field!r}",
                source,
                expr.column,
            )
        return f"{field} {sql_op} ?", [number]
    if op in {":", "="}:
        return f"{field} = ?", [value]
    if op == "!=":
        return f"{field} != ?", [value]
    if op == "~":
        return "LOWER(message) LIKE ? ESCAPE '\\'", [f"%{_escape_like(value.lower())}%"]
    raise QuerySemanticError(
        f"operator {op!r} is not supported for text field {field!r}",
        source,
        expr.column,
    )


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def execute(store: EventStore, query: str, limit: int | None = None) -> QueryResult:
    """Parse and run a query, returning at most ``limit`` result chains."""
    effective_limit = clamp_limit(limit)
    sequence = parse(query)
    candidate_sets = [
        store.fetch(*_where_for(selector, query), limit=SCAN_CAP)
        for selector in sequence.selectors
    ]
    chains = _match_chains(candidate_sets, effective_limit + 1)
    truncated = len(chains) > effective_limit
    return QueryResult(
        query=query,
        limit=effective_limit,
        truncated=truncated,
        chains=chains[:effective_limit],
    )


def _where_for(selector: ast.Expr, source: str) -> tuple[str, list]:
    sql, params = compile_expr(selector, source)
    return f"WHERE {sql}", params


def _match_chains(candidate_sets: list[list[dict]], cap: int) -> list[list[dict]]:
    """Greedily chain events with strictly increasing (ts, id).

    For each event in the first selector's candidates, pick the earliest
    matching event from each subsequent selector, producing one chain.
    """
    if not candidate_sets or any(not events for events in candidate_sets):
        return []
    chains: list[list[dict]] = []
    for first in candidate_sets[0]:
        chain = [first]
        for events in candidate_sets[1:]:
            nxt = _first_after(events, chain[-1])
            if nxt is None:
                break
            chain.append(nxt)
        if len(chain) == len(candidate_sets):
            chains.append(chain)
            if len(chains) >= cap:
                break
    return chains


def _first_after(events: list[dict], pivot: dict) -> dict | None:
    key = (pivot["ts"], pivot["id"])
    lo, hi = 0, len(events)
    while lo < hi:
        mid = (lo + hi) // 2
        if (events[mid]["ts"], events[mid]["id"]) > key:
            hi = mid
        else:
            lo = mid + 1
    return events[lo] if lo < len(events) else None
