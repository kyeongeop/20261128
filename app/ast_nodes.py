"""AST node definitions for the timeline query language."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Union


@dataclass(frozen=True)
class Comparison:
    """field <op> value, e.g. host:web-1, level!=debug, duration_ms>=250."""

    field: str
    op: str  # ":" "=" "!=" "~" ">" ">=" "<" "<="
    value: str
    column: int


@dataclass(frozen=True)
class TagMatch:
    """tag:<name> — event carries the given evidence tag."""

    tag: str
    column: int


@dataclass(frozen=True)
class TimeWindow:
    """window:<start>..<end> — either bound may be None (open range)."""

    start: str | None
    end: str | None
    column: int


@dataclass(frozen=True)
class Not:
    operand: "Expr"
    column: int


@dataclass(frozen=True)
class And:
    operands: list["Expr"] = field(default_factory=list)


@dataclass(frozen=True)
class Or:
    operands: list["Expr"] = field(default_factory=list)


Expr = Union[Comparison, TagMatch, TimeWindow, Not, And, Or]


@dataclass(frozen=True)
class Sequence:
    """Selectors joined by `->`: each must match a later event."""

    selectors: list[Expr]
