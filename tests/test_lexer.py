import pytest

from app.errors import QuerySyntaxError
from app.lexer import tokenize


def kinds(source):
    return [(t.kind, t.value) for t in tokenize(source) if t.kind != "EOF"]


def test_simple_predicate():
    assert kinds("host:web-1") == [("WORD", "host"), ("OP", ":"), ("WORD", "web-1")]


def test_datetime_is_single_token():
    tokens = kinds("window:2026-11-28T10:00:00Z..2026-11-28T12:00:00Z")
    assert tokens[1] == ("OP", ":")
    assert tokens[2] == ("DATETIME", "2026-11-28T10:00:00Z")
    assert tokens[3] == ("OP", "..")
    assert tokens[4] == ("DATETIME", "2026-11-28T12:00:00Z")


def test_keywords_are_case_insensitive():
    assert kinds("a:1 and b:2 Or c:3")[3] == ("OP", "AND")
    assert kinds("a:1 and b:2 Or c:3")[7] == ("OP", "OR")


def test_quoted_string_with_spaces():
    assert kinds('message~"db timeout"')[2] == ("STRING", "db timeout")


def test_sequence_arrow():
    assert kinds("a:1 -> b:2")[3] == ("OP", "->")


def test_column_positions():
    tokens = tokenize("host:web-1 AND level:error")
    assert tokens[0].column == 1
    assert tokens[3].column == 12
    assert tokens[4].column == 16


def test_unterminated_string_reports_column():
    with pytest.raises(QuerySyntaxError) as excinfo:
        tokenize('host:"web-1')
    assert excinfo.value.column == 6
    assert "web-1" in excinfo.value.fragment


def test_unexpected_character():
    with pytest.raises(QuerySyntaxError) as excinfo:
        tokenize("host:web-1 # oops")
    assert excinfo.value.column == 12
