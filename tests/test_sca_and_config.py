"""Tests for Lockfile/Range/OSV SCA engine & Container/Web Config Hardening engine."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from khopesh.engines.config_engine import scan_file_config
from khopesh.engines.sca_engine import OFFLINE_ADVISORIES, parse_dependencies, scan_dependencies_sca
from khopesh.models import Severity


def test_offline_advisory_db_expanded_size() -> None:
    total_rules = sum(len(v) for v in OFFLINE_ADVISORIES.values())
    assert total_rules >= 40


def test_sca_parses_requirements_specifiers_and_floors(tmp_path: Path) -> None:
    req = tmp_path / "requirements-prod.txt"
    req.write_text(
        "# Production deps\n"
        "pyyaml==5.3.1\n"
        "requests>=2.25.0  # floor allows < 2.32.0\n"
        "flask>=99.0.0     # safe floor\n"
        "pillow~=10.1.0\n",
        encoding="utf-8",
    )
    deps = parse_dependencies(req, "requirements-prod.txt")
    assert len(deps) == 4

    findings = scan_dependencies_sca(deps, offline=True)
    by_rule_cve = {(f.rule_id, f.cve): f for f in findings}
    assert ("KHOPESH-SCA-001", "CVE-2020-14343") in by_rule_cve
    assert by_rule_cve[("KHOPESH-SCA-001", "CVE-2020-14343")].severity == Severity.CRITICAL
    assert ("KHOPESH-SCA-003", "CVE-2024-35195") in by_rule_cve  # >=2.25.0 floor flagged as MEDIUM
    assert ("KHOPESH-SCA-001", "CVE-2023-50447") in by_rule_cve  # pillow~=10.1.0
    assert not any("flask" in f.title.lower() for f in findings)


def test_sca_parses_pyproject_poetry_and_uv_lockfiles(tmp_path: Path) -> None:
    pyproj = tmp_path / "pyproject.toml"
    pyproj.write_text(
        '[project]\ndependencies = ["django==4.2.10"]\n'
        '[tool.poetry.dependencies]\npython = "^3.11"\nwerkzeug = "3.0.1"\n',
        encoding="utf-8",
    )
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\nname = "aiohttp"\nversion = "3.9.1"\n\n'
        '[[package]]\nname = "starlette"\nversion = "0.35.0"\n',
        encoding="utf-8",
    )
    pip_lock = tmp_path / "Pipfile.lock"
    pip_lock.write_text(
        json.dumps({"default": {"tornado": {"version": "==6.4.0"}}, "develop": {}}),
        encoding="utf-8",
    )

    deps = (
        parse_dependencies(pyproj, "pyproject.toml")
        + parse_dependencies(uv_lock, "uv.lock")
        + parse_dependencies(pip_lock, "Pipfile.lock")
    )
    findings = scan_dependencies_sca(deps, offline=True)
    cves = {f.cve for f in findings}
    assert "CVE-2024-42005" in cves  # Django 4.2.10 SQLi
    assert "CVE-2024-34069" in cves  # Werkzeug 3.0.1
    assert "CVE-2024-23334" in cves  # aiohttp 3.9.1
    assert "CVE-2024-47874" in cves  # starlette 0.35.0
    assert "CVE-2024-52804" in cves  # tornado 6.4.0


def test_sca_parses_npm_package_lock_yarn_and_pnpm_lockfiles(tmp_path: Path) -> None:
    pkg_lock = tmp_path / "package-lock.json"
    pkg_lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/next": {"version": "14.2.3"},
                },
            }
        ),
        encoding="utf-8",
    )
    yarn_lock = tmp_path / "yarn.lock"
    yarn_lock.write_text(
        'minimist@^1.2.0:\n  version "1.2.5"\n  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz"\n',
        encoding="utf-8",
    )
    pnpm_lock = tmp_path / "pnpm-lock.yaml"
    pnpm_lock.write_text(
        "lockfileVersion: '6.0'\npackages:\n  /jsonwebtoken@8.5.1:\n    resolution: {integrity: sha512-xyz}\n",
        encoding="utf-8",
    )

    deps = (
        parse_dependencies(pkg_lock, "package-lock.json")
        + parse_dependencies(yarn_lock, "yarn.lock")
        + parse_dependencies(pnpm_lock, "pnpm-lock.yaml")
    )
    findings = scan_dependencies_sca(deps, offline=True)
    cves = {f.cve for f in findings}
    assert "CVE-2021-23337" in cves  # lodash
    assert "CVE-2025-29927" in cves  # next 14.2.3
    assert "CVE-2021-44906" in cves  # minimist 1.2.5
    assert "CVE-2022-23529" in cves  # jsonwebtoken 8.5.1


def test_osv_online_parses_varying_severities_and_cvss(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("custom-lib==1.0.0\n", encoding="utf-8")
    deps = parse_dependencies(req, "requirements.txt")

    fake_osv_response = {
        "results": [
            {
                "vulns": [
                    {
                        "id": "GHSA-crit-0001",
                        "aliases": ["CVE-2025-0001"],
                        "summary": "Critical RCE",
                        "severity": [{"type": "CVSS_V3", "score": "9.8"}],
                    },
                    {
                        "id": "GHSA-low-0002",
                        "aliases": ["CVE-2025-0002"],
                        "summary": "Minor info leak",
                        "database_specific": {"severity": "LOW"},
                    },
                    {
                        "id": "GHSA-vec-0003",
                        "aliases": ["CVE-2025-0003"],
                        "summary": "Vector-scored medium issue",
                        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"}],
                    },
                ]
            }
        ]
    }

    class _FakeHTTPResp(io.BytesIO):
        def __enter__(self) -> _FakeHTTPResp:
            return self

        def __exit__(self, *args: Any) -> None:
            self.close()

    monkeypatch.setattr(
        "khopesh.engines.sca_engine.urllib.request.urlopen",
        lambda *a, **kw: _FakeHTTPResp(json.dumps(fake_osv_response).encode("utf-8")),
    )

    warnings: list[str] = []
    findings = scan_dependencies_sca(deps, offline=False, warnings_out=warnings)
    assert warnings == []
    by_cve = {f.cve: f for f in findings}
    assert by_cve["CVE-2025-0001"].severity == Severity.CRITICAL
    assert by_cve["CVE-2025-0002"].severity == Severity.LOW
    assert by_cve["CVE-2025-0003"].severity == Severity.MEDIUM


def test_osv_network_failure_emits_explicit_warning_instead_of_silent_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("unknown-pkg==0.1.0\n", encoding="utf-8")
    deps = parse_dependencies(req, "requirements.txt")

    def _fail_urlopen(*args: Any, **kwargs: Any) -> Any:
        raise urllib.error.URLError("Name or service not known")

    monkeypatch.setattr("khopesh.engines.sca_engine.urllib.request.urlopen", _fail_urlopen)

    warnings: list[str] = []
    findings = scan_dependencies_sca(deps, offline=False, warnings_out=warnings)
    assert findings == []
    assert len(warnings) == 1
    assert "Live OSV.dev advisory lookup failed" in warnings[0]


def test_dockerfile_compose_and_web_config_rules(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        "FROM python:latest\n"
        "ADD https://example.com/install.sh /tmp/install.sh\n"
        "EXPOSE 445\n"
        'CMD ["python", "app.py"]\n',
        encoding="utf-8",
    )
    df_ids = {f.rule_id for f in scan_file_config(df, "Dockerfile")}
    assert {"KHOPESH-CFG-001", "KHOPESH-CFG-002", "KHOPESH-CFG-003", "KHOPESH-CFG-004"}.issubset(df_ids)

    # Hardened Dockerfile with pinned tag and non-root USER produces 0 findings
    df_clean = tmp_path / "Dockerfile.prod"
    df_clean.write_text(
        "FROM python:3.12.6-slim\nRUN useradd -r app\nUSER app\nCMD [\"python\", \"-m\", \"app\"]\n",
        encoding="utf-8",
    )
    assert scan_file_config(df_clean, "Dockerfile.prod") == []

    comp = tmp_path / "docker-compose.yml"
    comp.write_text(
        "services:\n  worker:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    assert len(scan_file_config(comp, "docker-compose.yml")) == 2

    web_cfg = tmp_path / "nginx.conf"
    web_cfg.write_text(
        "add_header Content-Security-Policy \"default-src 'self' 'unsafe-eval'\";\n"
        "add_header Access-Control-Allow-Origin *;\n",
        encoding="utf-8",
    )
    web_ids = {f.rule_id for f in scan_file_config(web_cfg, "nginx.conf")}
    assert web_ids == {"KHOPESH-CFG-007", "KHOPESH-CFG-008"}
