"""导出脱敏规则的数据模型。

规则分三类（对应需求中的字段级、正则和上下文例外）：

* ``FIELD``：字段级规则，按 JSON 路径（支持 ``*``/``**`` 通配）整体替换；
* ``REGEX``：正则规则，对字符串值内匹配到的片段逐个替换；
* 上下文例外通过 ``ContextException`` 描述，可附加在任意规则上，
  命中例外的字段路径（或具体值）不执行该规则。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class RuleType(str, Enum):
    FIELD = "field"
    REGEX = "regex"


@dataclass(frozen=True)
class ContextException:
    """上下文例外：满足条件时跳过所属规则。

    仅提供 ``path_glob`` 时表示该路径整体豁免；
    同时提供 ``equals`` 时仅在路径与值都匹配时豁免；
    同时提供 ``value_regex`` 时仅在路径匹配且值命中正则时豁免。
    """

    path_glob: str
    equals: str | None = None
    value_regex: str | None = None
    reason: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "ContextException":
        return cls(
            path_glob=str(data["path_glob"]),
            equals=data.get("equals"),
            value_regex=data.get("value_regex"),
            reason=str(data.get("reason", "")),
        )


@dataclass(frozen=True)
class ExportRule:
    """单条导出脱敏规则。"""

    id: str
    name: str
    rule_type: RuleType
    pattern: str
    replacement_label: str
    enabled: bool = True
    priority: int = 100
    exceptions: tuple[ContextException, ...] = field(default_factory=tuple)

    def compile(self) -> re.Pattern[str] | None:
        """编译正则；字段级规则无需编译，返回 ``None``。"""
        if self.rule_type is RuleType.REGEX:
            return re.compile(self.pattern)
        return None

    @classmethod
    def from_dict(cls, data: dict) -> "ExportRule":
        rule_type = RuleType(data["rule_type"])
        exceptions = tuple(
            ContextException.from_dict(item)
            for item in data.get("exceptions", [])
        )
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            rule_type=rule_type,
            pattern=str(data["pattern"]),
            replacement_label=str(data["replacement_label"]),
            enabled=bool(data.get("enabled", True)),
            priority=int(data.get("priority", 100)),
            exceptions=exceptions,
        )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "rule_type": self.rule_type.value,
            "pattern": self.pattern,
            "replacement_label": self.replacement_label,
            "enabled": self.enabled,
            "priority": self.priority,
            "exceptions": [
                {
                    "path_glob": item.path_glob,
                    "equals": item.equals,
                    "value_regex": item.value_regex,
                    "reason": item.reason,
                }
                for item in self.exceptions
            ],
        }


def rule_from_dict(data: dict) -> ExportRule:
    return ExportRule.from_dict(data)
