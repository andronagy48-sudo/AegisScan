"""Tests for the Hybrid CVE Intelligence Engine (260+ Offline JSON DB + Live NIST NVD v2.0 CPE API)."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from khopesh.cli import main
from khopesh.cve_intel import (
    get_database_stats,
    load_cve_database,
    match_offline_service_cves,
    query_nvd_cpe_live,
)


def test_builtin_json_cve_database_scale_and_integrity() -> None:
    stats = get_database_stats()
    assert stats["service_signatures"] >= 115
    assert stats["package_signatures"] >= 145
    assert stats["total_signatures"] >= 260
    assert stats["covered_products"] >= 70

    services, packages = load_cve_database()
    assert all(s.cve.startswith("CVE-") and 0.0 <= s.cvss <= 10.0 for s in services)
    valid_prefixes = ("CVE-", "GHSA-", "PYSEC-", "OSV-", "MAL-")
    assert all(a.cve.startswith(valid_prefixes) for advs in packages.values() for a in advs)


def test_match_offline_service_cves_across_products() -> None:
    tomcat = match_offline_service_cves("Apache Tomcat", "9.0.30")
    assert any(a.cve == "CVE-2020-1938" for a in tomcat)  # Ghostcat

    jenkins = match_offline_service_cves("Jenkins", "2.400")
    assert any(a.cve == "CVE-2024-23897" for a in jenkins)

    grafana = match_offline_service_cves("Grafana", "8.2.0")
    assert any(a.cve == "CVE-2021-43798" for a in grafana)

    postgres = match_offline_service_cves("PostgreSQL", "16.2")
    assert any(a.cve == "CVE-2024-10979" for a in postgres)


def test_live_nvd_cpe_query_parses_cvss_and_caches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_cache = tmp_path / "nvd_cache.json"
    monkeypatch.setattr("khopesh.cve_intel.CACHE_FILE", fake_cache)

    fake_nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2025-99999",
                    "descriptions": [{"lang": "en", "value": "Remote stack overflow in custom nginx module."}],
                    "metrics": {
                        "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]
                    },
                }
            }
        ]
    }

    calls = 0

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: Any) -> None:
            self.close()

    def _mock_urlopen(*args: Any, **kwargs: Any) -> _FakeResp:
        nonlocal calls
        calls += 1
        return _FakeResp(json.dumps(fake_nvd_payload).encode("utf-8"))

    monkeypatch.setattr("khopesh.cve_intel.urllib.request.urlopen", _mock_urlopen)

    warnings: list[str] = []
    res1 = query_nvd_cpe_live("nginx", "1.18.0", warnings_out=warnings)
    assert warnings == []
    assert len(res1) == 1
    assert res1[0].cve == "CVE-2025-99999"
    assert res1[0].severity.value == "CRITICAL"
    assert calls == 1

    # Second call hits the 24h local cache without making another HTTP request!
    res2 = query_nvd_cpe_live("nginx", "1.18.0", warnings_out=warnings)
    assert len(res2) == 1
    assert calls == 1


def test_live_nvd_failure_records_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("khopesh.cve_intel.CACHE_FILE", tmp_path / "empty_cache.json")

    def _fail(*args: Any, **kwargs: Any) -> Any:
        raise urllib.error.URLError("NVD timeout")

    monkeypatch.setattr("khopesh.cve_intel.urllib.request.urlopen", _fail)
    warnings: list[str] = []
    assert query_nvd_cpe_live("OpenSSH", "9.0p1", warnings_out=warnings) == []
    assert len(warnings) == 1
    assert "NIST NVD API" in warnings[0]


def test_cli_db_info_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["db-info"]) == 0
    captured = capsys.readouterr().out
    assert "Hybrid CVE Intelligence Engine" in captured
    assert "250,000+ NVD CVEs online" in captured
