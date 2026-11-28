"""Recursive-descent parser for the timeline query language.

Grammar:
    query     := selector ( "->" selector )*
    selector  := or_expr
    or_expr   := and_expr ( "OR" and_expr )*
    and_expr  := unary ( "AND" unary )*
    unary     := "NOT" unary | "(" or_expr ")" | predicate
    predicate := comparison | tag_match | time_window
"""

from __future__ import annotations

from . import ast_nodes as ast
from .errors import QuerySemanticError, QuerySyntaxError
from .lexer import Token, tokenize

FIELDS = {"host", "service", "level", "type", "message", "trace_id", "duration_ms"}
COMPARE_OPS = {":", "=", "!=", "~", ">", ">=", "<", "<="}


def parse(source: str) -> ast.Sequence:
    tokens = tokenize(source)
    parser = _Parser(source, tokens)
    query = parser.parse_query()
    parser.expect_eof()
    return query


class _Parser:
    def __init__(self, source: str, tokens: list[Token]) -> None:
        self.source = source
        self.tokens = tokens
        self.pos = 0

    @property
    def current(self) -> Token:
        return self.tokens[self.pos]

    def advance(self) -> Token:
        token = self.tokens[self.pos]
        if token.kind != "EOF":
            self.pos += 1
        return token

    def at_op(self, value: str) -> bool:
        return self.current.kind == "OP" and self.current.value == value

    def expect_op(self, value: str) -> Token:
        if not self.at_op(value):
            raise QuerySyntaxError(
                f"expected {value!r} but found {self._describe(self.current)}",
                self.source,
                self.current.column,
            )
        return self.advance()

    def expect_eof(self) -> None:
        if self.current.kind != "EOF":
            raise QuerySyntaxError(
                f"unexpected {self._describe(self.current)} after complete query",
                self.source,
                self.current.column,
            )

    @staticmethod
    def _describe(token: Token) -> str:
        if token.kind == "EOF":
            return "end of query"
        return f"{token.value!r}"

    def parse_query(self) -> ast.Sequence:
        selectors = [self.parse_selector()]
        while self.at_op("->"):
            self.advance()
            selectors.append(self.parse_selector())
        return ast.Sequence(selectors)

    def parse_selector(self) -> ast.Expr:
        return self.parse_or()

    def parse_or(self) -> ast.Expr:
        operands = [self.parse_and()]
        while self.at_op("OR"):
            self.advance()
            operands.append(self.parse_and())
        return operands[0] if len(operands) == 1 else ast.Or(operands)

    def parse_and(self) -> ast.Expr:
        operands = [self.parse_unary()]
        while self.at_op("AND"):
            self.advance()
            operands.append(self.parse_unary())
        return operands[0] if len(operands) == 1 else ast.And(operands)

    def parse_unary(self) -> ast.Expr:
        if self.at_op("NOT"):
            token = self.advance()
            return ast.Not(self.parse_unary(), token.column)
        if self.at_op("("):
            self.advance()
            expr = self.parse_or()
            self.expect_op(")")
            return expr
        return self.parse_predicate()

    def parse_predicate(self) -> ast.Expr:
        token = self.current
        if token.kind != "WORD":
            raise QuerySyntaxError(
                f"expected a field, 'tag' or 'window' but found {self._describe(token)}",
                self.source,
                token.column,
            )
        name = token.value.lower()
        if name == "tag":
            self.advance()
            self.expect_op(":")
            value = self.read_value("tag name")
            return ast.TagMatch(value, token.column)
        if name == "window":
            self.advance()
            self.expect_op(":")
            return self.parse_window(token.column)
        if name not in FIELDS:
            raise QuerySemanticError(
                f"unknown field {token.value!r}; allowed: {', '.join(sorted(FIELDS))}, tag, window",
                self.source,
                token.column,
            )
        self.advance()
        op_token = self.current
        if op_token.kind != "OP" or op_token.value not in COMPARE_OPS:
            raise QuerySyntaxError(
                f"expected one of {' '.join(sorted(COMPARE_OPS))} after field {name!r}",
                self.source,
                op_token.column,
            )
        self.advance()
        value = self.read_value(f"value for field {name!r}")
        return ast.Comparison(name, op_token.value, value, token.column)

    def parse_window(self, column: int) -> ast.TimeWindow:
        start: str | None = None
        end: str | None = None
        if not self.at_op(".."):
            start = self.read_datetime()
        self.expect_op("..")
        if self.current.kind in {"DATETIME", "STRING"}:
            end = self.read_datetime()
        if start is None and end is None:
            raise QuerySyntaxError(
                "window needs at least one bound, e.g. window:2026-11-28T10:00..2026-11-28T12:00",
                self.source,
                column,
            )
        return ast.TimeWindow(start, end, column)

    def read_datetime(self) -> str:
        token = self.current
        if token.kind not in {"DATETIME", "STRING"}:
            raise QuerySyntaxError(
                "expected an ISO-8601 datetime such as 2026-11-28T10:30:00Z",
                self.source,
                token.column,
            )
        self.advance()
        return token.value

    def read_value(self, what: str) -> str:
        token = self.current
        if token.kind not in {"WORD", "STRING", "NUMBER", "DATETIME"}:
            raise QuerySyntaxError(
                f"expected {what} but found {self._describe(token)}",
                self.source,
                token.column,
            )
        self.advance()
        return token.value
