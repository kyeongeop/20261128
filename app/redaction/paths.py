"""JSON 路径与通配规则匹配。

路径由字符串键与整数下标组成，例如
``events.0.actor.email``。通配语义：

* ``*``  匹配恰好一个路径段；
* ``**`` 匹配零个或多个路径段；
* 其余段按字面量精确匹配。
"""

from __future__ import annotations

PathSegment = str | int


def path_to_string(path: tuple[PathSegment, ...]) -> str:
    return ".".join(str(segment) for segment in path)


def _glob_segments(glob: str) -> list[str]:
    return [segment for segment in glob.split(".") if segment != ""]


def path_matches_glob(path: tuple[PathSegment, ...], glob: str) -> bool:
    """判断实际路径是否命中通配表达式（纯函数，结果确定）。"""

    pattern = _glob_segments(glob)
    actual = [str(segment) for segment in path]
    return _match(pattern, actual)


def _match(pattern: list[str], actual: list[str]) -> bool:
    """递归匹配；同一路径/通配组合的结果始终一致。"""

    if not pattern:
        return not actual

    head = pattern[0]
    if head == "**":
        # ** 可吞掉 0..len(actual) 个段，逐个数试探保证确定。
        for consumed in range(len(actual) + 1):
            if _match(pattern[1:], actual[consumed:]):
                return True
        return False

    if not actual:
        return False
    if head == "*" or head == actual[0]:
        return _match(pattern[1:], actual[1:])
    return False
