"""Tests for inline `# khopesh: ignore`, `.khopeshignore`, `--exclude`, and `--baseline`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from khopesh.models import EngineCategory, Finding, Severity
from khopesh.suppression import (
    apply_baseline,
    filter_inline_suppressions,
    is_path_ignored,
    load_ignore_patterns,
    parse_inline_suppressions,
)


def _mk_finding(rule_id: str, file_path: str, line: int, snippet: str = "", cve: str = "") -> Finding:
    return Finding(
        rule_id=rule_id,
        title="Sample",
        severity=Severity.HIGH,
        category=EngineCategory.SAST,
        file_path=file_path,
        line=line,
        description="desc",
        remediation="fix",
        snippet=snippet,
        cve=cve,
    )


def test_aegisignore_and_exclude_patterns(tmp_path: Path) -> None:
    (tmp_path / ".khopeshignore").write_text(
        "# Ignore vendor and minified files\nvendor/\n*.min.js\ndocs/generated/*.py\n",
        encoding="utf-8",
    )
    patterns = load_ignore_patterns(tmp_path, extra_patterns=["legacy/**"])
    assert is_path_ignored("vendor/lib.py", patterns) is True
    assert is_path_ignored("src/vendor/lib.py", patterns) is True
    assert is_path_ignored("static/app.min.js", patterns) is True
    assert is_path_ignored("docs/generated/out.py", patterns) is True
    assert is_path_ignored("legacy/old/app.py", patterns) is True
    assert is_path_ignored("src/app.py", patterns) is False


def test_parse_inline_suppressions_same_line_and_next_line() -> None:
    code = "\n".join(
        [
            "x = eval(user)  # khopesh: ignore[KHOPESH-SAST-002]",
            "# khopesh: ignore-next-line[KHOPESH-SAST-*]",
            "os.system(cmd)",
            "// khopesh: ignore",
            "el.innerHTML = data;",
        ]
    )
    sup = parse_inline_suppressions(code)
    assert sup[1] == ["KHOPESH-SAST-002"]
    assert sup[3] == ["KHOPESH-SAST-*"]
    assert sup[5] == ["*"]


def test_filter_inline_suppressions_respects_rule_ids(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "eval(x)  # khopesh: ignore[KHOPESH-SAST-002]\n"
        "eval(y)  # khopesh: ignore[KHOPESH-SAST-999]\n"
        "# khopesh: ignore[KHOPESH-SAST-*]\n"
        "os.system(z)\n",
        encoding="utf-8",
    )
    findings = [
        _mk_finding("KHOPESH-SAST-002", "app.py", 1, "eval(x)"),
        _mk_finding("KHOPESH-SAST-002", "app.py", 2, "eval(y)"),
        _mk_finding("KHOPESH-SAST-003", "app.py", 4, "os.system(z)"),
    ]
    kept, suppressed = filter_inline_suppressions(findings, tmp_path)
    assert suppressed == 2
    assert len(kept) == 1
    assert kept[0].line == 2


def test_apply_baseline_survives_line_shifts(tmp_path: Path) -> None:
    baseline_doc = {
        "scanner": "Khopesh",
        "findings": [
            {
                "rule_id": "KHOPESH-SAST-001",
                "file_path": "db.py",
                "line": 10,
                "cve": "",
                "snippet": 'cur.execute(f"SELECT * FROM u WHERE id={uid}")',
            }
        ],
    }
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps(baseline_doc), encoding="utf-8")

    current = [
        # Same finding shifted down to line 18
        _mk_finding("KHOPESH-SAST-001", "db.py", 18, 'cur.execute(f"SELECT * FROM u WHERE id={uid}")'),
        # Brand new finding
        _mk_finding("KHOPESH-SAST-002", "api.py", 5, "eval(payload)"),
    ]
    kept, filtered = apply_baseline(current, baseline_file)
    assert filtered == 1
    assert len(kept) == 1
    assert kept[0].rule_id == "KHOPESH-SAST-002"


def test_apply_baseline_rejects_invalid_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"not_findings": true}', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid Khopesh baseline"):
        apply_baseline([], bad)
