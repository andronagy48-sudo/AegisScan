"""Integration & security regression tests for HTML XSS escaping, SARIF, CLI error paths, and benchmark corpus."""

from __future__ import annotations

import json
import re
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from aegisscan.cli import main
from aegisscan.models import EngineCategory, Finding, ScanReport, Severity
from aegisscan.orchestrator import run_scan
from aegisscan.reporters.html_reporter import safe_json_for_html_script, to_html_dashboard
from aegisscan.reporters.sarif_reporter import to_sarif_json
from aegisscan.reporters.text_reporter import format_terminal_summary, to_markdown_report


def test_html_dashboard_prevents_script_tag_breakout_xss() -> None:
    """Regression test for Issue #1: `</script>` in snippets/paths must NEVER break out of `<script>`."""
    xss_payload = "</script><script>window.__PWNED__ = true;</script><!--"
    report = ScanReport(
        target_path=f"/tmp/evil_{xss_payload}",
        scanned_at="2026-11-28T12:00:00Z",
        duration_seconds=0.12,
        files_scanned=1,
        findings=[
            Finding(
                rule_id="AEGIS-SAST-101",
                title=f"DOM XSS in {xss_payload}",
                severity=Severity.HIGH,
                category=EngineCategory.SAST,
                file_path=f"src/{xss_payload}.js",
                line=7,
                description="Test payload with closing script tag and line separators \u2028 \u2029.",
                remediation="Sanitize untrusted markup.",
                snippet=f"el.innerHTML = '{xss_payload}';",
            )
        ],
        engines_enabled=["SAST"],
        warnings=["Warning containing <script>alert(1)</script>"],
    )

    html_doc = to_html_dashboard(report)

    # 1. Strict CSP header must be embedded
    assert 'http-equiv="Content-Security-Policy"' in html_doc
    # 2. Exactly ONE `<script>` and ONE `</script>` tag must exist in the entire HTML document!
    assert len(re.findall(r"(?i)<script\b", html_doc)) == 1
    assert len(re.findall(r"(?i)</script>", html_doc)) == 1
    assert "window.__PWNED__" in html_doc  # Data preserved...
    assert "\\u003c/script\\u003e" in html_doc  # ...strictly unicode-escaped inside JSON!

    # 3. Verify `safe_json_for_html_script` output remains 100% valid JSON decoding back to exact original strings
    encoded = safe_json_for_html_script({"s": xss_payload})
    assert "</script>" not in encoded
    assert json.loads(encoded)["s"] == xss_payload


def test_cli_end_to_end_exports_all_formats_and_exit_gate(tmp_path: Path) -> None:
    app_dir = tmp_path / "vuln_app"
    app_dir.mkdir()
    (app_dir / "app.py").write_text(
        "import os\n"
        "def ping(host):\n"
        "    os.system('ping ' + host)\n",
        encoding="utf-8",
    )

    html_out = tmp_path / "out.html"
    sarif_out = tmp_path / "out.sarif"
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"

    code = main(
        [
            "scan",
            str(app_dir),
            "--offline",
            "--no-color",
            "--html", str(html_out),
            "--sarif", str(sarif_out),
            "--json", str(json_out),
            "--md", str(md_out),
            "--fail-on", "high",
        ]
    )
    assert code == 1
    assert "AEGIS-SAST-002" in html_out.read_text(encoding="utf-8")
    assert "AEGIS-SAST-002" in md_out.read_text(encoding="utf-8")

    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) == 1
    assert json.loads(json_out.read_text(encoding="utf-8"))["summary"]["total"] == 1


def test_warnings_propagated_across_terminal_markdown_and_html() -> None:
    rep = ScanReport(
        target_path="demo",
        scanned_at="2026-11-28T00:00:00Z",
        duration_seconds=0.05,
        files_scanned=2,
        findings=[],
        engines_enabled=["SCA"],
        warnings=["Live OSV.dev advisory lookup failed (offline); using offline DB."],
    )
    assert "WARNING: Live OSV.dev" in format_terminal_summary(rep, color=False)
    assert "## Scan Warnings" in to_markdown_report(rep)
    assert "Scan Warnings" in to_html_dashboard(rep)
    assert json.loads(to_sarif_json(rep))["runs"][0]["results"] == []


def test_cli_error_paths_and_argument_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # No subcommand -> prints help and exits 0
    assert main([]) == 0
    # Non-existent scan target (not an IP/domain) -> exit 2
    assert main(["scan", str(tmp_path / "does_not_exist_xyz")]) == 2
    # Non-existent PCAP path -> exit 2
    assert main(["pcap", str(tmp_path / "missing.pcap")]) == 2
    # Invalid port specification in netscan -> exit 2
    assert main(["netscan", "192.168.1.1", "--ports", "99999"]) == 2
    # Unreachable URL in headers subcommand -> exit 2
    def _fail_headers(*a: Any, **kw: Any) -> Any:
        raise urllib.error.URLError("unreachable")

    monkeypatch.setattr("aegisscan.cli.audit_url_headers", _fail_headers)
    assert main(["headers", "https://unreachable.invalid"]) == 2

    # Invalid engine name -> argparse SystemExit(2)
    with pytest.raises(SystemExit) as exc_info:
        main(["scan", ".", "--engines", "invalid_engine"])
    assert exc_info.value.code == 2


def test_mixed_corpus_catches_seeded_vulns_while_clean_codebase_passes(tmp_path: Path) -> None:
    """Verify scanner detects seeded multi-engine issues AND produces 0 false positives on clean code."""
    seeded = tmp_path / "seeded"
    seeded.mkdir()
    (seeded / "vuln.py").write_text(
        "import sqlite3\n"
        "def query_user(conn: sqlite3.Connection, name: str) -> list:\n"
        '    sql = f"SELECT * FROM accounts WHERE username = \'{name}\'"\n'
        "    return conn.execute(sql).fetchall()\n",
        encoding="utf-8",
    )
    (seeded / "poetry.lock").write_text('[[package]]\nname = "pyyaml"\nversion = "5.3.1"\n', encoding="utf-8")

    seeded_report = run_scan(seeded, offline=True)
    assert {f.rule_id for f in seeded_report.findings} == {"AEGIS-SAST-006", "AEGIS-SCA-001"}
    assert seeded_report.security_score < 70

    pkg_dir = Path(__file__).resolve().parent.parent / "aegisscan"
    self_report = run_scan(pkg_dir, offline=True)
    assert self_report.findings == []
