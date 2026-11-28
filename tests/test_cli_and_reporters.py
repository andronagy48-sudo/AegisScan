"""Integration tests for CLI, orchestrator, SARIF 2.1.0, HTML, and self-scan cleanliness."""

import json
from pathlib import Path

from aegisscan.cli import main
from aegisscan.orchestrator import run_scan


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
    assert code == 1  # HIGH finding triggers --fail-on high

    assert html_out.exists() and "AEGIS-SAST-002" in html_out.read_text(encoding="utf-8")
    assert md_out.exists() and "AEGIS-SAST-002" in md_out.read_text(encoding="utf-8")

    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) == 1

    json_data = json.loads(json_out.read_text(encoding="utf-8"))
    assert json_data["summary"]["total"] == 1


def test_aegisscan_own_codebase_is_100_percent_clean() -> None:
    pkg_dir = Path(__file__).resolve().parent.parent / "aegisscan"
    report = run_scan(pkg_dir, offline=True)
    assert report.findings == [], f"Unexpected self-scan findings: {report.findings}"
    assert report.security_score == 100
    assert report.grade == "A"
