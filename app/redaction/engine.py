"""脱敏引擎：对事件数据执行字段级、正则与上下文例外替换。

确定性保证（同一输入 + 同一规则集合 => 同一输出）：

* 规则按 (priority, id) 固定排序，字典与列表按原始顺序遍历；
* 占位符编号按“首次发现顺序”分配，且同一 (label, 原值) 复用同一占位符；
* 引擎不读取时间、随机数或环境变量；
* 统计与例外样例均按确定顺序收集后再排序输出。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.redaction.paths import PathSegment, path_matches_glob, path_to_string
from app.redaction.rules import ContextException, ExportRule, RuleType


@dataclass
class RuleStat:
    rule_id: str
    rule_name: str
    rule_type: str
    replacements: int = 0
    exceptions: int = 0

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "rule_type": self.rule_type,
            "replacements": self.replacements,
            "exceptions": self.exceptions,
        }


@dataclass
class RedactionResult:
    redacted: object
    total_replacements: int
    total_exceptions: int
    rule_stats: list[RuleStat]
    exception_samples: list[dict] = field(default_factory=list)

    def to_report(self) -> dict:
        return {
            "total_replacements": self.total_replacements,
            "total_exceptions": self.total_exceptions,
            "rule_stats": [stat.to_dict() for stat in self.rule_stats],
            "exception_samples": self.exception_samples,
        }


class RedactionEngine:
    def __init__(self, rules: list[ExportRule]):
        ordered = sorted(
            (rule for rule in rules if rule.enabled),
            key=lambda rule: (rule.priority, rule.id),
        )
        self._field_rules = [
            rule for rule in ordered if rule.rule_type is RuleType.FIELD
        ]
        self._regex_rules = [
            rule for rule in ordered if rule.rule_type is RuleType.REGEX
        ]
        self._compiled: dict[str, re.Pattern[str]] = {
            rule.id: rule.compile() for rule in self._regex_rules
        }
        self._stats = {
            rule.id: RuleStat(
                rule_id=rule.id,
                rule_name=rule.name,
                rule_type=rule.rule_type.value,
            )
            for rule in ordered
        }

    def redact(self, data: object) -> RedactionResult:
        # 每次运行使用独立计数器与占位符表，保证可重复、无外部状态。
        self._counters: dict[str, int] = {}
        self._placeholders: dict[tuple[str, str], str] = {}
        self._exception_samples: list[dict] = []

        redacted = self._walk(data, ())

        rule_stats = [
            self._stats[rule.id]
            for rule in self._field_rules + self._regex_rules
        ]
        total_replacements = sum(stat.replacements for stat in rule_stats)
        total_exceptions = sum(stat.exceptions for stat in rule_stats)
        samples = sorted(
            self._exception_samples,
            key=lambda item: (item["path"], item["rule_id"], item["value"]),
        )
        return RedactionResult(
            redacted=redacted,
            total_replacements=total_replacements,
            total_exceptions=total_exceptions,
            rule_stats=rule_stats,
            exception_samples=samples,
        )

    # -------------------------------------------------- 遍历
    def _walk(self, value: object, path: tuple[PathSegment, ...]) -> object:
        if isinstance(value, dict):
            return {
                key: self._walk(item, path + (key,))
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._walk(item, path + (index,))
                for index, item in enumerate(value)
            ]
        if isinstance(value, str):
            return self._redact_string(value, path)
        return value

    def _redact_string(self, value: str, path: tuple[PathSegment, ...]) -> str:
        current = value
        for rule in self._field_rules:
            if path_matches_glob(path, rule.pattern):
                if self._is_exempt(rule, path, current):
                    continue
                current = self._placeholder_for(rule, current)
                self._stats[rule.id].replacements += 1
        for rule in self._regex_rules:
            if self._is_exempt(rule, path, current):
                continue
            current = self._apply_regex(rule, current, path)
        return current

    # -------------------------------------------------- 正则
    def _apply_regex(
        self, rule: ExportRule, value: str, path: tuple[PathSegment, ...]
    ) -> str:
        pattern = self._compiled[rule.id]

        def replace(match: re.Match[str]) -> str:
            matched_text = match.group(0)
            self._stats[rule.id].replacements += 1
            return self._placeholder_for(rule, matched_text)

        return pattern.sub(replace, value)

    # -------------------------------------------------- 例外
    def _is_exempt(
        self,
        rule: ExportRule,
        path: tuple[PathSegment, ...],
        value: str,
    ) -> bool:
        for exception in rule.exceptions:
            if not path_matches_glob(path, exception.path_glob):
                continue
            if exception.equals is not None and value != exception.equals:
                continue
            if exception.value_regex is not None:
                if re.fullmatch(exception.value_regex, value) is None:
                    continue
            self._stats[rule.id].exceptions += 1
            self._exception_samples.append(
                {
                    "rule_id": rule.id,
                    "path": path_to_string(path),
                    "value": value,
                    "reason": exception.reason,
                }
            )
            return True
        return False

    # -------------------------------------------------- 占位符
    def _placeholder_for(self, rule: ExportRule, original: str) -> str:
        key = (rule.replacement_label, original)
        cached = self._placeholders.get(key)
        if cached is not None:
            return cached
        number = self._counters.get(rule.replacement_label, 0) + 1
        self._counters[rule.replacement_label] = number
        placeholder = f"[{rule.replacement_label}-{number:03d}]"
        self._placeholders[key] = placeholder
        return placeholder
