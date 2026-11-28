"""Tokenizer for the timeline query language.

Tokens carry their 1-based column so errors can be located precisely.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import QuerySyntaxError

KEYWORDS = {"AND", "OR", "NOT"}

# Multi-char operators first so the longest match wins.
OPERATORS = ["->", "..", "!=", ">=", "<=", ":", "=", "~", ">", "<", "(", ")"]

DATETIME_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
)


@dataclass(frozen=True)
class Token:
    kind: str  # "WORD" | "STRING" | "NUMBER" | "OP" | "EOF"
    value: str
    column: int  # 1-based column of the first character


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    pos = 0
    length = len(source)
    while pos < length:
        ch = source[pos]
        if ch.isspace():
            pos += 1
            continue
        column = pos + 1
        if ch in "\"'":
            tokens.append(_read_string(source, pos))
            pos = tokens[-1].column - 1 + _token_width(source, tokens[-1])
            continue
        op = next((o for o in OPERATORS if source.startswith(o, pos)), None)
        if op is not None:
            tokens.append(Token("OP", op, column))
            pos += len(op)
            continue
        if ch.isdigit():
            match = DATETIME_RE.match(source, pos)
            if match is not None:
                tokens.append(Token("DATETIME", match.group(0), column))
                pos = match.end()
                continue
            token = _read_number(source, pos)
            tokens.append(token)
            pos = token.column - 1 + len(token.value)
            continue
        if ch.isalpha() or ch in "_@.":
            token = _read_word(source, pos)
            tokens.append(token)
            pos = token.column - 1 + len(token.value)
            continue
        raise QuerySyntaxError(f"unexpected character {ch!r}", source, column)
    tokens.append(Token("EOF", "", length + 1))
    return tokens


def _read_string(source: str, pos: int) -> Token:
    quote = source[pos]
    column = pos + 1
    pos += 1
    chars: list[str] = []
    while pos < len(source) and source[pos] != quote:
        if source[pos] == "\\" and pos + 1 < len(source):
            pos += 1
        chars.append(source[pos])
        pos += 1
    if pos >= len(source):
        raise QuerySyntaxError("unterminated string literal", source, column)
    return Token("STRING", "".join(chars), column)


def _token_width(source: str, token: Token) -> int:
    # Recompute the raw width of a string token (quotes + escapes).
    start = token.column - 1
    quote = source[start]
    pos = start + 1
    while pos < len(source) and source[pos] != quote:
        pos += 2 if source[pos] == "\\" and pos + 1 < len(source) else 1
    return pos - start + 1


def _read_number(source: str, pos: int) -> Token:
    start = pos
    if source[pos] == "-":
        pos += 1
    while pos < len(source) and (source[pos].isdigit() or source[pos] == "."):
        pos += 1
    return Token("NUMBER", source[start:pos], start + 1)


def _read_word(source: str, pos: int) -> Token:
    start = pos
    while pos < len(source) and (source[pos].isalnum() or source[pos] in "_-.@/"):
        pos += 1
    word = source[start:pos]
    if word.upper() in KEYWORDS:
        return Token("OP", word.upper(), start + 1)
    return Token("WORD", word, start + 1)
