import pytest

from app import ast_nodes as ast
from app.errors import QuerySemanticError, QuerySyntaxError
from app.parser import parse


def test_single_comparison():
    seq = parse("host:web-1")
    assert seq.selectors == [ast.Comparison("host", ":", "web-1", 1)]


def test_and_or_precedence():
    seq = parse("host:a OR host:b AND level:error")
    (expr,) = seq.selectors
    assert isinstance(expr, ast.Or)
    assert isinstance(expr.operands[1], ast.And)


def test_not_and_parentheses():
    seq = parse("NOT (level:info OR level:debug)")
    (expr,) = seq.selectors
    assert isinstance(expr, ast.Not)
    assert isinstance(expr.operand, ast.Or)


def test_sequence_of_selectors():
    seq = parse("service:auth -> level:error -> tag:evidence")
    assert len(seq.selectors) == 3
    assert isinstance(seq.selectors[2], ast.TagMatch)


def test_window_open_bounds():
    (expr,) = parse("window:..2026-11-28T12:00:00Z").selectors
    assert expr.start is None and expr.end == "2026-11-28T12:00:00Z"
    (expr,) = parse("window:2026-11-28..").selectors
    assert expr.start == "2026-11-28" and expr.end is None


def test_unknown_field_is_semantic_error_with_column():
    with pytest.raises(QuerySemanticError) as excinfo:
        parse("host:web-1 AND pod:xyz")
    assert excinfo.value.column == 16
    assert "pod" in excinfo.value.fragment


@pytest.mark.parametrize(
    "query, column",
    [
        ("host:", 6),
        ("host:web-1 AND", 15),
        ("(level:error", 13),
        ("window:..", 1),
        ("level:error ->", 15),
        ("host web-1", 6),
    ],
)
def test_syntax_errors_report_column_and_fragment(query, column):
    with pytest.raises(QuerySyntaxError) as excinfo:
        parse(query)
    err = excinfo.value
    assert err.column == column
    assert err.fragment
    assert err.to_dict() == {
        "message": err.message,
        "column": column,
        "fragment": err.fragment,
    }
