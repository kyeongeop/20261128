"""Error types for the timeline query language.

Every syntax/semantic error carries the 1-based column in the original
query string plus a short fragment of the query around the error so the
UI can highlight exactly where parsing failed.
"""

from __future__ import annotations


def make_fragment(source: str, column: int, width: int = 40) -> str:
    """Return a snippet of ``source`` centered on ``column`` (1-based)."""
    column = max(1, min(column, max(1, len(source))))
    start = max(0, column - 1 - width // 2)
    end = min(len(source), start + width)
    start = max(0, end - width)
    fragment = source[start:end]
    if start > 0:
        fragment = "..." + fragment
    if end < len(source):
        fragment = fragment + "..."
    return fragment


class QueryError(Exception):
    """Base class for query-language errors with position info."""

    def __init__(self, message: str, source: str, column: int) -> None:
        self.message = message
        self.column = max(1, column)
        self.fragment = make_fragment(source, self.column)
        super().__init__(f"{message} (column {self.column})")

    def to_dict(self) -> dict:
        return {
            "message": self.message,
            "column": self.column,
            "fragment": self.fragment,
        }


class QuerySyntaxError(QueryError):
    """Raised by the lexer/parser when the query text is malformed."""


class QuerySemanticError(QueryError):
    """Raised when a parsed query references unknown fields or bad values."""
