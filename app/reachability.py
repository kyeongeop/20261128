"""静态调用可达性分析:基于 AST 调用图判定漏洞函数可达性。

结论分三级:
- reachable   可达:   存在从入口到漏洞函数的静态调用路径
- unreachable 不可达: 项目源码完全未引用漏洞所在包
- unknown     未知:   包被引用, 但静态分析无法确认也无法排除调用路径

判定只依据源码调用图, 绝不依据包版本号推断可达性。
"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

REACHABLE = "reachable"
UNREACHABLE = "unreachable"
UNKNOWN = "unknown"
VERDICTS = (REACHABLE, UNREACHABLE, UNKNOWN)

MODULE_LEVEL = "<module>"
_DYNAMIC_NAMES = {"getattr", "eval", "exec", "__import__", "globals", "locals"}


@dataclass
class VulnFunction:
    """漏洞函数清单中的一项。"""

    cve: str
    package: str
    function: str  # 点分隔限定名, 如 "vulnlib.danger.run"


@dataclass
class Finding:
    cve: str
    package: str
    function: str
    verdict: str
    path: list[str]
    reason: str


@dataclass
class _ModuleInfo:
    name: str
    aliases: dict[str, str] = field(default_factory=dict)  # 别名 -> 点分隔目标
    scopes: list[str] = field(default_factory=list)
    calls: dict[str, list[str]] = field(default_factory=dict)  # 作用域 -> 原始调用目标
    dynamic_scopes: set[str] = field(default_factory=set)


def _dotted_name(node: ast.expr) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        parts.reverse()
        return ".".join(parts)
    return None


class _ModuleVisitor(ast.NodeVisitor):
    def __init__(self, module: str) -> None:
        self.info = _ModuleInfo(name=module)
        self._stack: list[str] = [f"{module}.{MODULE_LEVEL}"]
        self.info.scopes.append(self._stack[0])

    @property
    def _scope(self) -> str:
        return self._stack[-1]

    def _record_call(self, target: str | None) -> None:
        if target is None:
            self.info.dynamic_scopes.add(self._scope)
            return
        head, _, _ = target.partition(".")
        if head in _DYNAMIC_NAMES or head == "importlib":
            self.info.dynamic_scopes.add(self._scope)
        self.info.calls.setdefault(self._scope, []).append(target)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            key = alias.asname or alias.name
            self.info.aliases[key] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base_parts: list[str] = []
        if node.level:
            base_parts = self.info.name.split(".")[: -node.level]
        if node.module:
            base_parts += node.module.split(".")
        for alias in node.names:
            key = alias.asname or alias.name
            target = ".".join([*base_parts, alias.name])
            self.info.aliases[key] = target
        self.generic_visit(node)

    def _push(self, name: str, node: ast.AST) -> None:
        parent = self._scope
        prefix = parent[: len(self.info.name)]
        suffix = parent[len(self.info.name):].replace(f".{MODULE_LEVEL}", "")
        qual = f"{prefix}{suffix}.{name}"
        self.info.scopes.append(qual)
        self._stack.append(qual)
        self.generic_visit(node)
        self._stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._push(node.name, node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._push(node.name, node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._push(node.name, node)

    def visit_Call(self, node: ast.Call) -> None:
        self._record_call(_dotted_name(node.func))
        self.generic_visit(node)


def _module_name(source_root: Path, path: Path) -> str:
    rel = path.relative_to(source_root).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


class CallGraph:
    """项目级调用图:节点为作用域或外部函数限定名,边为调用关系。"""

    def __init__(self) -> None:
        self.edges: dict[str, set[str]] = {}
        self.dynamic_scopes: set[str] = set()
        self.module_names: set[str] = set()
        self.external_packages: set[str] = set()
        self.all_targets: set[str] = set()

    def add_edge(self, src: str, dst: str) -> None:
        self.edges.setdefault(src, set()).add(dst)
        self.all_targets.add(dst)


def build_call_graph(source_root: str | Path) -> CallGraph:
    root = Path(source_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"源码目录不存在: {root}")
    modules: dict[str, _ModuleInfo] = {}
    for path in sorted(root.rglob("*.py")):
        name = _module_name(root, path)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        visitor = _ModuleVisitor(name)
        visitor.visit(tree)
        modules[name] = visitor.info

    graph = CallGraph()
    graph.module_names = set(modules)

    def longest_module_prefix(dotted: str) -> str | None:
        parts = dotted.split(".")
        for i in range(len(parts), 0, -1):
            candidate = ".".join(parts[:i])
            if candidate in modules:
                return candidate
        return None

    for name, info in modules.items():
        graph.dynamic_scopes |= info.dynamic_scopes
        module_scope = f"{name}.{MODULE_LEVEL}"
        local_defs = {s[len(name) + 1:] for s in info.scopes if s.startswith(f"{name}.")}
        for target in info.aliases.values():
            mod = longest_module_prefix(target)
            if mod and mod != name:
                graph.add_edge(module_scope, f"{mod}.{MODULE_LEVEL}")
            else:
                graph.external_packages.add(target.split(".")[0])
        for scope, targets in info.calls.items():
            for raw in targets:
                head, _, rest = raw.partition(".")
                resolved = raw
                if head in info.aliases:
                    alias_target = info.aliases[head]
                    resolved = f"{alias_target}.{rest}" if rest else alias_target
                elif raw in local_defs:
                    resolved = f"{name}.{raw}"
                graph.add_edge(scope, resolved)
                if longest_module_prefix(resolved) is None:
                    graph.external_packages.add(resolved.split(".")[0])
                init_scope = f"{resolved}.__init__"
                if init_scope in {s for m in modules.values() for s in m.scopes}:
                    graph.add_edge(scope, init_scope)
    return graph


def _seeds(graph: CallGraph, entry_points: list[str]) -> list[str]:
    seeds: list[str] = []
    for entry in entry_points:
        module, _, func = entry.partition(":")
        module_scope = f"{module}.{MODULE_LEVEL}"
        if module not in graph.module_names:
            raise ValueError(f"入口模块不存在于源码目录: {module}")
        seeds.append(module_scope)
        if func:
            seeds.append(f"{module}.{func}")
    return seeds


def _bfs(graph: CallGraph, seeds: list[str]) -> tuple[set[str], dict[str, str | None]]:
    parent: dict[str, str | None] = {s: None for s in seeds}
    queue: deque[str] = deque(seeds)
    while queue:
        node = queue.popleft()
        for nxt in sorted(graph.edges.get(node, ())):
            if nxt not in parent:
                parent[nxt] = node
                queue.append(nxt)
    return set(parent), parent


def _path_to(parent: dict[str, str | None], target: str) -> list[str]:
    path = [target]
    while parent[path[-1]] is not None:
        path.append(parent[path[-1]])  # type: ignore[arg-type]
    path.reverse()
    return path


def analyze(
    source_root: str | Path,
    entry_points: list[str],
    vulnerabilities: list[VulnFunction],
) -> list[Finding]:
    """对漏洞函数清单逐项给出可达性三级结论及调用路径。"""
    graph = build_call_graph(source_root)
    reachable, parent = _bfs(graph, _seeds(graph, entry_points))

    findings: list[Finding] = []
    for vuln in vulnerabilities:
        top_package = vuln.function.split(".")[0] or vuln.package
        if (
            top_package not in graph.external_packages
            and vuln.package not in graph.external_packages
        ):
            findings.append(
                Finding(
                    cve=vuln.cve,
                    package=vuln.package,
                    function=vuln.function,
                    verdict=UNREACHABLE,
                    path=[],
                    reason="项目源码未引用该包, 不存在任何调用路径",
                )
            )
            continue
        if vuln.function in reachable:
            findings.append(
                Finding(
                    cve=vuln.cve,
                    package=vuln.package,
                    function=vuln.function,
                    verdict=REACHABLE,
                    path=_path_to(parent, vuln.function),
                    reason="存在从入口到漏洞函数的静态调用路径",
                )
            )
            continue
        if vuln.function in graph.all_targets:
            reason = "函数被调用但调用点不在入口可达路径上, 需人工确认"
        elif graph.dynamic_scopes:
            reason = "包被引用且项目中存在动态调用, 静态分析无法确认路径"
        else:
            reason = "包被引用但未发现对该函数的静态调用, 无法排除间接触发"
        findings.append(
            Finding(
                cve=vuln.cve,
                package=vuln.package,
                function=vuln.function,
                verdict=UNKNOWN,
                path=[],
                reason=reason,
            )
        )
    return findings
