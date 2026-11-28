"""可达性分析引擎测试:三级结论与路径。"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.reachability import (
    REACHABLE,
    UNKNOWN,
    UNREACHABLE,
    VulnFunction,
    analyze,
)


def _verdicts(findings) -> dict[str, str]:
    return {f.cve: f.verdict for f in findings}


def test_three_level_verdicts(sample_root, sample_vulns):
    vulns = [VulnFunction(**v) for v in sample_vulns]
    findings = analyze(sample_root, ["main"], vulns)
    verdicts = _verdicts(findings)
    assert verdicts == {
        "CVE-2026-0001": REACHABLE,
        "CVE-2026-0002": UNKNOWN,
        "CVE-2026-0003": UNREACHABLE,
    }


def test_reachable_finding_has_full_path(sample_root, sample_vulns):
    vulns = [VulnFunction(**v) for v in sample_vulns]
    findings = analyze(sample_root, ["main"], vulns)
    reachable = next(f for f in findings if f.verdict == REACHABLE)
    assert reachable.path[0] == "main.<module>"
    assert reachable.path[-1] == "vulnlib.danger.run"
    assert "helper.process" in reachable.path


def test_unreachable_finding_has_no_path(sample_root, sample_vulns):
    vulns = [VulnFunction(**v) for v in sample_vulns]
    findings = analyze(sample_root, ["main"], vulns)
    unreachable = next(f for f in findings if f.verdict == UNREACHABLE)
    assert unreachable.path == []
    assert "未引用" in unreachable.reason


def test_version_match_alone_never_marks_reachable(tmp_path: Path):
    """包在漏洞清单中且版本匹配, 但源码未引用 -> 不可达, 不得宣称可达。"""
    (tmp_path / "main.py").write_text(
        "def handle():\n    return 1\n", encoding="utf-8"
    )
    vulns = [VulnFunction(cve="CVE-X", package="requests", function="requests.get")]
    findings = analyze(tmp_path, ["main"], vulns)
    assert findings[0].verdict == UNREACHABLE


def test_called_only_from_dead_code_is_unknown(tmp_path: Path):
    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "dead.py").write_text(
        "import vulnpkg\n\n\ndef unused():\n    vulnpkg.hit()\n",
        encoding="utf-8",
    )
    vulns = [VulnFunction(cve="CVE-Y", package="vulnpkg", function="vulnpkg.hit")]
    findings = analyze(tmp_path, ["main"], vulns)
    assert findings[0].verdict == UNKNOWN
    assert "不在入口可达路径" in findings[0].reason


def test_imported_but_never_called_is_unknown(tmp_path: Path):
    (tmp_path / "main.py").write_text(
        "import vulnpkg\n\nx = 1\n", encoding="utf-8"
    )
    vulns = [VulnFunction(cve="CVE-Z", package="vulnpkg", function="vulnpkg.hit")]
    findings = analyze(tmp_path, ["main"], vulns)
    assert findings[0].verdict == UNKNOWN


def test_function_entry_point(tmp_path: Path):
    (tmp_path / "main.py").write_text(
        "import vulnpkg\n\n\ndef handler():\n    vulnpkg.hit()\n",
        encoding="utf-8",
    )
    vulns = [VulnFunction(cve="CVE-W", package="vulnpkg", function="vulnpkg.hit")]
    findings = analyze(tmp_path, ["main:handler"], vulns)
    assert findings[0].verdict == REACHABLE
    assert findings[0].path[-2] == "main.handler"


def test_missing_entry_raises(sample_root, sample_vulns):
    vulns = [VulnFunction(**v) for v in sample_vulns]
    with pytest.raises(ValueError, match="入口模块不存在"):
        analyze(sample_root, ["nope"], vulns)
