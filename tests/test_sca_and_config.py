"""Tests for Dependency SCA & Container/Config engines."""

import json
from pathlib import Path

from aegisscan.engines.config_engine import scan_file_config
from aegisscan.engines.sca_engine import parse_dependencies, scan_dependencies_sca
from aegisscan.models import Severity


def test_sca_parses_requirements_and_package_json_offline(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("pyyaml==5.3.1\nflask==3.0.3\n", encoding="utf-8")

    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps({"dependencies": {"lodash": "^4.17.20", "next": "14.2.5"}}),
        encoding="utf-8",
    )

    deps = parse_dependencies(req, "requirements.txt") + parse_dependencies(pkg, "package.json")
    assert len(deps) == 4

    findings = scan_dependencies_sca(deps, offline=True)
    cves = {f.cve for f in findings}
    assert "CVE-2020-14343" in cves
    assert "CVE-2021-23337" in cves


def test_dockerfile_and_compose_misconfigurations(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "FROM python:latest\n"
        "ADD https://example.com/install.sh /tmp/install.sh\n"
        "EXPOSE 445\n"
        "CMD [\"python\", \"app.py\"]\n",
        encoding="utf-8",
    )
    df_findings = scan_file_config(df, "Dockerfile")
    df_ids = {f.rule_id for f in df_findings}
    assert {"AEGIS-CFG-001", "AEGIS-CFG-002", "AEGIS-CFG-003", "AEGIS-CFG-004"}.issubset(df_ids)

    comp = tmp_path / "docker-compose.yml"
    comp.write_text(
        "services:\n"
        "  worker:\n"
        "    image: alpine:3.20\n"
        "    privileged: true\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    comp_findings = scan_file_config(comp, "docker-compose.yml")
    assert len(comp_findings) == 2
    assert all(f.severity == Severity.CRITICAL for f in comp_findings)
