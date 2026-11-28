"""脱敏引擎单元测试：字段级、正则、上下文例外与确定性。"""

from __future__ import annotations

from app.redaction import RedactionEngine
from app.redaction.rules import ContextException, ExportRule, RuleType


def test_field_rule_replaces_whole_value_at_glob_path() -> None:
    rule = ExportRule(
        id="f1",
        name="api key",
        rule_type=RuleType.FIELD,
        pattern="**.api_key",
        replacement_label="TOKEN",
    )
    data = {"outer": {"api_key": "secret-value", "other": "keep-me"}}

    result = RedactionEngine([rule]).redact(data)

    assert result.redacted["outer"]["api_key"] == "[TOKEN-001]"
    assert result.redacted["outer"]["other"] == "keep-me"
    assert result.total_replacements == 1
    assert result.rule_stats[0].rule_id == "f1"


def test_regex_rule_replaces_matches_inside_strings() -> None:
    rule = ExportRule(
        id="r1",
        name="email",
        rule_type=RuleType.REGEX,
        pattern=r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        replacement_label="EMAIL",
    )
    data = {"msg": "联系 alice@corp.internal 或 bob@corp.internal"}

    result = RedactionEngine([rule]).redact(data)

    assert result.redacted["msg"] == "联系 [EMAIL-001] 或 [EMAIL-002]"
    assert result.total_replacements == 2


def test_same_original_value_reuses_placeholder_number() -> None:
    rule = ExportRule(
        id="r1",
        name="email",
        rule_type=RuleType.REGEX,
        pattern=r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        replacement_label="EMAIL",
    )
    data = {"a": "alice@corp.internal", "b": "again alice@corp.internal"}

    result = RedactionEngine([rule]).redact(data)

    assert result.redacted["a"] == "[EMAIL-001]"
    assert result.redacted["b"] == "again [EMAIL-001]"


def test_context_exception_by_path_and_value_regex() -> None:
    rule = ExportRule(
        id="r1",
        name="email",
        rule_type=RuleType.REGEX,
        pattern=r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        replacement_label="EMAIL",
        exceptions=(
            ContextException(
                path_glob="allowed.*",
                value_regex=r".*@ext\.example\.com",
                reason="外部联系人保留",
            ),
        ),
    )
    data = {
        "allowed": ["analyst@ext.example.com"],
        "internal": "alice@corp.internal",
    }

    result = RedactionEngine([rule]).redact(data)

    assert result.redacted["allowed"] == ["analyst@ext.example.com"]
    assert result.redacted["internal"] == "[EMAIL-001]"
    assert result.total_exceptions == 1
    sample = result.exception_samples[0]
    assert sample["path"] == "allowed.0"
    assert sample["reason"] == "外部联系人保留"


def test_context_exception_equals_requires_exact_value() -> None:
    rule = ExportRule(
        id="f1",
        name="host",
        rule_type=RuleType.FIELD,
        pattern="**.host",
        replacement_label="HOST",
        exceptions=(
            ContextException(
                path_glob="host", equals="public-host.internal"
            ),
        ),
    )
    data = {"host": "public-host.internal", "other": {"host": "secret.internal"}}

    result = RedactionEngine([rule]).redact(data)

    assert result.redacted["host"] == "public-host.internal"
    assert result.redacted["other"]["host"] == "[HOST-001]"
    assert result.total_exceptions == 1


def test_disabled_rules_are_skipped() -> None:
    rule = ExportRule(
        id="r1",
        name="email",
        rule_type=RuleType.REGEX,
        pattern=r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        replacement_label="EMAIL",
        enabled=False,
    )
    data = {"msg": "alice@corp.internal"}

    result = RedactionEngine([rule]).redact(data)

    assert result.redacted == data
    assert result.total_replacements == 0
    assert result.rule_stats == []


def test_priority_ordering_is_deterministic() -> None:
    low = ExportRule(
        id="low",
        name="low",
        rule_type=RuleType.REGEX,
        pattern="abc",
        replacement_label="LOW",
        priority=200,
    )
    high = ExportRule(
        id="high",
        name="high",
        rule_type=RuleType.REGEX,
        pattern="abc",
        replacement_label="HIGH",
        priority=10,
    )
    result = RedactionEngine([low, high]).redact({"k": "abc"})
    assert result.redacted["k"] == "[HIGH-001]"


def test_repeated_runs_produce_identical_output() -> None:
    rules = [
        ExportRule(
            id="r1",
            name="email",
            rule_type=RuleType.REGEX,
            pattern=r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            replacement_label="EMAIL",
        ),
        ExportRule(
            id="r2",
            name="host",
            rule_type=RuleType.REGEX,
            pattern=r"[A-Za-z0-9-]+\.internal",
            replacement_label="HOST",
        ),
    ]
    data = {
        "events": [
            {"msg": "alice@corp.internal on db-01.internal"},
            {"msg": "bob@corp.internal on db-02.internal and db-01.internal"},
        ]
    }

    first = RedactionEngine(rules).redact(data)
    second = RedactionEngine(rules).redact(data)

    assert first.redacted == second.redacted
    assert first.to_report() == second.to_report()
