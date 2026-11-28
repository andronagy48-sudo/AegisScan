"""Tests for CISA KEV / FIRST EPSS prioritization, CycloneDX SBOM export, and IPv6 / large CIDR netscan."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegisscan.engines.netscan_engine import (
    _format_http_host,
    _is_ipv6_address,
    is_network_target,
    parse_network_targets,
)
from aegisscan.engines.sca_engine import DependencyRef
from aegisscan.models import EngineCategory, Finding, ScanReport, Severity
from aegisscan.reporters.html_reporter import to_html_dashboard
from aegisscan.reporters.sarif_reporter import to_sarif_json
from aegisscan.reporters.sbom_reporter import to_cyclonedx_json
from aegisscan.reporters.text_reporter import format_terminal_summary, to_markdown_report
from aegisscan.threat_intel import (
    clear_threat_intel_caches,
    enrich_findings_with_threat_intel,
    finding_priority_key,
)


def test_kev_and_epss_enrichment_and_priority_sort(tmp_path: Path) -> None:
    clear_threat_intel_caches()
    kev_file = tmp_path / "kev.json"
    kev_file.write_text(
        json.dumps(
            {
                "catalog_version": "2026.11.28",
                "generated_at": "2026-11-28T00:00:00Z",
                "cves": {
                    "CVE-2021-41773": {
                        "date_added": "2021-11-03",
                        "ransomware": "Known",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    epss_file = tmp_path / "epss.json"
    epss_file.write_text(
        json.dumps(
            {
                "model_version": "v2025.03.14",
                "generated_at": "2026-11-28T00:00:00Z",
                "scores": {
                    "CVE-2021-41773": [0.94432, 0.99962],
                    "CVE-2024-6387": [0.12345, 0.91000],
                },
            }
        ),
        encoding="utf-8",
    )

    f_non_kev = Finding(
        rule_id="AEGIS-SCAN-CVE-22-CVE-2024-6387",
        title="OpenSSH RegreSSHion",
        severity=Severity.CRITICAL,
        category=EngineCategory.NETWORK,
        file_path="10.0.0.1",
        line=22,
        description="desc",
        remediation="fix",
        cve="CVE-2024-6387",
        cvss=8.1,
    )
    f_kev = Finding(
        rule_id="AEGIS-SCAN-CVE-80-CVE-2021-41773",
        title="Apache Path Traversal",
        severity=Severity.HIGH,
        category=EngineCategory.NETWORK,
        file_path="10.0.0.1",
        line=80,
        description="desc",
        remediation="fix",
        cve="CVE-2021-41773",
        cvss=7.5,
    )

    findings = [f_non_kev, f_kev]
    enrich_findings_with_threat_intel(
        findings,
        offline=True,
        kev_path=str(kev_file),
        epss_path=str(epss_file),
    )

    assert f_kev.kev is True
    assert f_kev.kev_date_added == "2021-11-03"
    assert f_kev.kev_ransomware == "Known"
    assert f_kev.epss == pytest.approx(0.94432)
    assert f_non_kev.kev is False
    assert f_non_kev.epss == pytest.approx(0.12345)

    ordered = sorted(findings, key=finding_priority_key)
    assert ordered[0].cve == "CVE-2021-41773"

    # Verify all reporters render KEV & EPSS cleanly
    report = ScanReport(
        target_path="10.0.0.1",
        scanned_at="2026-11-28T00:00:00Z",
        duration_seconds=0.1,
        files_scanned=2,
        findings=ordered,
        engines_enabled=["NETWORK"],
        suppressed_count=1,
        baseline_filtered_count=2,
    )
    assert "[CISA KEV]" in format_terminal_summary(report, color=False)
    assert "EPSS 94.4%" in format_terminal_summary(report, color=False)
    assert "CISA KEV" in to_markdown_report(report)
    assert "CISA KEV" in to_html_dashboard(report)
    sarif = json.loads(to_sarif_json(report))
    assert "cisa-kev" in sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert sarif["runs"][0]["results"][0]["properties"]["kev"] is True


def test_cyclonedx_sbom_export() -> None:
    deps = [
        DependencyRef("requests", "2.19.0", "PyPI", "requirements.txt", 1, "=="),
        DependencyRef("@scope/pkg", "1.2.3", "npm", "package-lock.json", 1, "lock"),
    ]
    finding = Finding(
        rule_id="AEGIS-SCA-001",
        title="Vulnerable dependency: requests 2.19.0 (CVE-2018-18074)",
        severity=Severity.HIGH,
        category=EngineCategory.SCA,
        file_path="requirements.txt",
        line=1,
        description="Header leak",
        remediation="Upgrade requests",
        cve="CVE-2018-18074",
        cvss=7.5,
        snippet="requests (2.19.0)",
        kev=True,
        epss=0.42,
    )
    bom = json.loads(to_cyclonedx_json("demo-app", deps, [finding]))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    purls = {c["purl"] for c in bom["components"]}
    assert "pkg:pypi/requests@2.19.0" in purls
    assert "pkg:npm/%40scope/pkg@1.2.3" in purls
    assert bom["vulnerabilities"][0]["id"] == "CVE-2018-18074"
    assert bom["vulnerabilities"][0]["affects"][0]["ref"] == "pkg:pypi/requests@2.19.0"


def test_ipv6_and_larger_cidr_support() -> None:
    assert is_network_target("::1") is True
    assert is_network_target("[::1]") is True
    assert is_network_target("2001:db8::/126") is True
    assert _is_ipv6_address("::1") is True
    assert _format_http_host("::1", 8080) == "[::1]:8080"
    assert _format_http_host("127.0.0.1", 8080) == "127.0.0.1:8080"

    v6_hosts = parse_network_targets("2001:db8::/126")
    assert len(v6_hosts) == 3
    assert v6_hosts[0] == "2001:db8::1"

    # /22 has 1024 addresses (previously rejected by /24 limit, now allowed up to /16)
    v4_larger = parse_network_targets("10.10.0.0/22")
    assert len(v4_larger) == 1022

    # /15 exceeds /16 max_hosts=65536 and must raise ValueError
    with pytest.raises(ValueError, match="maximum allowed"):
        parse_network_targets("10.0.0.0/15")


def test_cli_sbom_baseline_exclude_and_update_db_validation(tmp_path: Path) -> None:
    from aegisscan.cli import main

    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("pyyaml==5.3\n", encoding="utf-8")
    (proj / "app.py").write_text(
        "eval(user_input)\n"
        "eval(suppressed_input)  # aegis: ignore[AEGIS-SAST-001]\n",
        encoding="utf-8",
    )
    (proj / "ignored.py").write_text("eval(should_be_excluded)\n", encoding="utf-8")

    report1 = tmp_path / "r1.json"
    sbom_out = tmp_path / "bom.cdx.json"
    rc = main(
        [
            "scan",
            str(proj),
            "--offline",
            "--no-color",
            "--exclude",
            "ignored.py",
            "--json",
            str(report1),
            "--sbom",
            str(sbom_out),
            "--fail-on",
            "high",
        ]
    )
    assert rc == 1
    r1_data = json.loads(report1.read_text(encoding="utf-8"))
    assert r1_data["summary"]["suppressed_count"] == 1
    assert all(f["file_path"] != "ignored.py" for f in r1_data["findings"])
    bom_data = json.loads(sbom_out.read_text(encoding="utf-8"))
    assert bom_data["bomFormat"] == "CycloneDX"
    assert any(c["name"] == "pyyaml" for c in bom_data["components"])

    # Re-scanning with --baseline should filter all existing findings and exit 0
    rc_base = main(
        [
            "scan",
            str(proj),
            "--offline",
            "--no-color",
            "--exclude",
            "ignored.py",
            "--baseline",
            str(report1),
            "--fail-on",
            "low",
        ]
    )
    assert rc_base == 0

    # Dedicated `sbom` subcommand
    sbom2 = tmp_path / "bom2.cdx.json"
    assert main(["sbom", str(proj), "--offline", "-o", str(sbom2)]) == 0
    assert json.loads(sbom2.read_text(encoding="utf-8"))["specVersion"] == "1.5"

    # Invalid update-db source returns exit code 2
    assert main(["update-db", "--sources", "invalid_src"]) == 2
