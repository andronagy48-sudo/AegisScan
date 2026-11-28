"""Unit tests for aegisscan.intel_updater using realistic offline fixture payloads."""

from __future__ import annotations

import gzip
import io
import json
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from aegisscan import intel_updater
from aegisscan.cve_intel import clear_caches, load_cve_database

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "intel"


def _load_fixture_bytes(name: str) -> bytes:
    return (FIXTURES_DIR / name).read_bytes()


def _make_fake_fetcher(
    *,
    fail_substrings: set[str] | None = None,
    recorded_calls: list[tuple[str, bytes | None, dict[str, str]]] | None = None,
) -> intel_updater.Fetcher:
    fail_set = fail_substrings or set()
    epss_gz = gzip.compress(_load_fixture_bytes("epss_scores.csv"))
    empty_nvd = json.dumps({"resultsPerPage": 2000, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}).encode("utf-8")
    empty_osv = json.dumps({"vulns": []}).encode("utf-8")

    def fake_fetch(url: str, data: bytes | None, headers: dict[str, str]) -> bytes:
        if recorded_calls is not None:
            recorded_calls.append((url, data, dict(headers)))

        for bad in fail_set:
            if bad in url:
                raise urllib.error.URLError(f"Simulated network failure for {bad}")

        if "services.nvd.nist.gov" in url:
            if "cpe:2.3:a:openbsd:openssh" in url:
                if "startIndex=2" in url:
                    return _load_fixture_bytes("nvd_openssh_page2.json")
                return _load_fixture_bytes("nvd_openssh_page1.json")
            if "cpe:2.3:a:f5:nginx" in url:
                return _load_fixture_bytes("nvd_nginx_f5.json")
            if "cpe:2.3:a:nginx:nginx" in url:
                return _load_fixture_bytes("nvd_nginx_legacy.json")
            return empty_nvd

        if "api.osv.dev/v1/query" in url:
            body = json.loads(data.decode("utf-8")) if data else {}
            pkg = body.get("package", {})
            pkg_name = str(pkg.get("name", "")).lower()
            eco = str(pkg.get("ecosystem", ""))
            token = body.get("page_token")
            if eco == "PyPI" and pkg_name == "pyyaml":
                if token == "tok-page-2":
                    return _load_fixture_bytes("osv_pyyaml_page2.json")
                return _load_fixture_bytes("osv_pyyaml_page1.json")
            if eco == "npm" and pkg_name == "lodash":
                return _load_fixture_bytes("osv_lodash.json")
            if eco == "PyPI" and pkg_name == "custom-extra-pkg":
                return json.dumps(
                    {
                        "vulns": [
                            {
                                "id": "GHSA-extra-0001",
                                "aliases": ["CVE-2025-12345"],
                                "summary": "Extra package test vuln",
                                "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                                "affected": [
                                    {
                                        "package": {"name": "Custom_Extra_Pkg", "ecosystem": "PyPI"},
                                        "ranges": [
                                            {
                                                "type": "ECOSYSTEM",
                                                "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                ).encode("utf-8")
            return empty_osv

        if "known_exploited_vulnerabilities.json" in url:
            return _load_fixture_bytes("cisa_kev.json")

        if "epss_scores-current.csv.gz" in url:
            return epss_gz

        raise AssertionError(f"Unexpected URL requested: {url}")

    return fake_fetch


def test_full_update_pipeline_and_schemas(tmp_path: Path) -> None:
    calls: list[tuple[str, bytes | None, dict[str, str]]] = []
    sleeps: list[float] = []
    logs: list[str] = []

    counts = intel_updater.run_update(
        tmp_path,
        {"nvd", "osv", "kev", "epss"},
        nvd_api_key="test-key-123",
        fetcher=_make_fake_fetcher(recorded_calls=calls),
        log=logs.append,
        sleep=sleeps.append,
        extra_packages={"PyPI": ["Custom_Extra_Pkg"]},
    )

    # Sleep delay uses key cadence (0.7s) and apiKey header is sent to NVD
    assert sleeps and all(s == intel_updater.NVD_DELAY_WITH_KEY for s in sleeps)
    nvd_calls = [c for c in calls if "services.nvd.nist.gov" in c[0]]
    assert nvd_calls and all(c[2].get("apiKey") == "test-key-123" for c in nvd_calls)

    # Check counts
    assert counts["network_services"] == 5  # 4 OpenSSH + 1 merged nginx
    assert counts["packages"] == 5  # 3 pyyaml + 1 lodash + 1 custom-extra-pkg
    assert counts["kev"] == 3
    assert counts["epss"] == 4  # CVE-2021-41773 (KEV), CVE-2024-6387 (NVD+KEV), CVE-2020-14343 (OSV), CVE-2023-99999 (KEV)
    assert counts["dropped_curated"] > 0
    assert any("Dropped curated CVEs" in line for line in logs)

    # Verify cve_database.json schema v2.0.0
    db = json.loads((tmp_path / "cve_database.json").read_text(encoding="utf-8"))
    assert db["schema_version"] == "2.0.0"
    assert db["provenance"] == "authoritative"
    assert db["generated_at"].endswith("Z")
    assert "network_services" in db["sources"]
    assert "packages" in db["sources"]

    svc_by_cve = {(s["product"], s["cve"]): s for s in db["network_services"]}
    assert ("OpenSSH", "CVE-2020-99999") not in svc_by_cve  # Rejected skipped

    # OpenSSH RegreSSHion: deduped ranges, first-sentence <= 180 chars, no remediation field
    regresshion = svc_by_cve[("OpenSSH", "CVE-2024-6387")]
    assert regresshion["cvss"] == 8.1
    assert regresshion["severity"] == "HIGH"
    assert regresshion["source"] == "nvd"
    assert "remediation" not in regresshion
    assert len(regresshion["title"]) <= 180
    assert "Second sentence" not in regresshion["title"]
    assert regresshion["ranges"] == [
        {"introduced": "8.5p1", "introduced_exclusive": False, "fixed": "9.8p1", "last_affected": None}
    ]
    assert regresshion["versions"] == []

    # CVSS v4.0 preferred over v3.1, introduced_exclusive true
    ssh_rce = svc_by_cve[("OpenSSH", "CVE-2023-38408")]
    assert ssh_rce["cvss"] == 9.8
    assert ssh_rce["severity"] == "CRITICAL"
    assert ssh_rce["ranges"] == [
        {"introduced": "5.5", "introduced_exclusive": True, "fixed": "9.3p2", "last_affected": None}
    ]

    # CVSS v2 fallback + concrete version with update (8.7p1) + wildcard skipped + open NVD range skipped
    ssh_v2 = svc_by_cve[("OpenSSH", "CVE-2021-41617")]
    assert ssh_v2["cvss"] == 7.0
    assert ssh_v2["severity"] == "HIGH"
    assert ssh_v2["versions"] == ["8.7p1"]
    assert ssh_v2["ranges"] == []

    # No metrics fallback + last_affected
    ssh_nometrics = svc_by_cve[("OpenSSH", "CVE-2024-00001")]
    assert ssh_nometrics["cvss"] is None
    assert ssh_nometrics["severity"] == "MEDIUM"
    assert ssh_nometrics["ranges"] == [
        {"introduced": None, "introduced_exclusive": False, "fixed": None, "last_affected": "9.6p1"}
    ]

    # EXTRA_CPES merged f5:nginx and nginx:nginx into one record
    nginx_rec = svc_by_cve[("nginx", "CVE-2021-23017")]
    assert len(nginx_rec["ranges"]) == 2

    # Verify OSV packages
    pkg_by_osv = {(p["ecosystem"], p["package"], p["osv_id"]): p for p in db["packages"]}
    assert ("PyPI", "pyyaml", "GHSA-withdrawn-0001") not in pkg_by_osv  # Withdrawn skipped
    assert ("PyPI", "pyyaml", "PYSEC-2024-9003") not in pkg_by_osv  # introduced=0 with no fix skipped

    pyyaml_rce = pkg_by_osv[("PyPI", "pyyaml", "GHSA-8q59-q68h-6hv4")]
    assert pyyaml_rce["cve"] == "CVE-2020-14343"
    assert pyyaml_rce["cvss"] == 9.8
    assert pyyaml_rce["severity"] == "CRITICAL"
    assert pyyaml_rce["ranges"] == [
        {"introduced": None, "introduced_exclusive": False, "fixed": "5.4", "last_affected": None}
    ]
    assert pyyaml_rce["versions"] == []  # Versions omitted when ranges exist

    pyyaml_ver_only = pkg_by_osv[("PyPI", "pyyaml", "PYSEC-2024-9001")]
    assert pyyaml_ver_only["cve"] == "PYSEC-2024-9001"
    assert pyyaml_ver_only["severity"] == "MEDIUM"
    assert pyyaml_ver_only["ranges"] == []
    assert pyyaml_ver_only["versions"] == ["6.0.0", "6.0.1"]

    pyyaml_unfixed = pkg_by_osv[("PyPI", "pyyaml", "PYSEC-2024-9002")]
    assert pyyaml_unfixed["ranges"] == [
        {"introduced": "5.1", "introduced_exclusive": False, "fixed": None, "last_affected": "5.3.1"},
        {"introduced": "6.0", "introduced_exclusive": False, "fixed": None, "last_affected": None},
    ]

    lodash_rec = pkg_by_osv[("npm", "lodash", "GHSA-35jh-r3h4-6jhm")]
    assert lodash_rec["cve"] == "CVE-2021-23337"
    assert lodash_rec["severity"] == "HIGH"

    extra_rec = pkg_by_osv[("PyPI", "custom-extra-pkg", "GHSA-extra-0001")]
    assert extra_rec["cve"] == "CVE-2025-12345"

    # Verify kev.json
    kev = json.loads((tmp_path / "kev.json").read_text(encoding="utf-8"))
    assert kev["source"] == "CISA Known Exploited Vulnerabilities Catalog"
    assert kev["catalog_version"] == "2026.11.28"
    assert kev["count"] == 3
    assert kev["cves"]["CVE-2021-41773"]["ransomware"] == "Known"

    # Verify epss.json filtered to DB + KEV CVEs only
    epss = json.loads((tmp_path / "epss.json").read_text(encoding="utf-8"))
    assert epss["source"] == "FIRST EPSS"
    assert epss["model_version"] == "v2025.03.14"
    assert epss["score_date"] == "2026-11-28T00:00:00+0000"
    assert epss["count"] == 4
    assert epss["scores"]["CVE-2021-41773"] == [0.94432, 0.99962]
    assert "CVE-2023-99999" in epss["scores"]
    assert "CVE-1999-0001" not in epss["scores"]

    # Verify cve_intel.load_cve_database can load the generated v2 DB cleanly
    clear_caches()
    services, packages = load_cve_database(str(tmp_path / "cve_database.json"))
    assert len(services) == 5
    assert ("PyPI", "pyyaml") in packages
    clear_caches()

    # No stray temp files left behind
    assert not list(tmp_path.glob("*.tmp"))


def test_nvd_without_api_key_uses_unauthenticated_delay(tmp_path: Path) -> None:
    calls: list[tuple[str, bytes | None, dict[str, str]]] = []
    sleeps: list[float] = []

    intel_updater.run_update(
        tmp_path,
        {"nvd"},
        nvd_api_key=None,
        fetcher=_make_fake_fetcher(recorded_calls=calls),
        log=lambda _msg: None,
        sleep=sleeps.append,
    )

    assert sleeps and all(s == intel_updater.NVD_DELAY_NO_KEY for s in sleeps)
    assert all("apiKey" not in c[2] for c in calls)


def test_partial_failure_preserves_existing_sections(tmp_path: Path) -> None:
    # Seed existing files in output_dir
    existing_db = {
        "schema_version": "2.0.0",
        "generated_at": "2026-01-01T00:00:00Z",
        "provenance": "authoritative",
        "sources": {"network_services": "existing-nvd", "packages": "existing-osv"},
        "network_services": [
            {
                "product": "OpenSSH",
                "cve": "CVE-2024-6387",
                "cvss": 8.1,
                "severity": "HIGH",
                "title": "Existing OpenSSH entry",
                "source": "nvd",
                "ranges": [{"introduced": "8.5p1", "introduced_exclusive": False, "fixed": "9.8p1", "last_affected": None}],
                "versions": [],
            }
        ],
        "packages": [
            {
                "ecosystem": "PyPI",
                "package": "pyyaml",
                "cve": "CVE-2020-14343",
                "osv_id": "GHSA-8q59-q68h-6hv4",
                "aliases": ["CVE-2020-14343"],
                "cvss": 9.8,
                "severity": "CRITICAL",
                "summary": "Existing PyYAML entry",
                "source": "osv",
                "ranges": [{"introduced": None, "introduced_exclusive": False, "fixed": "5.4", "last_affected": None}],
                "versions": [],
            }
        ],
    }
    (tmp_path / "cve_database.json").write_text(json.dumps(existing_db), encoding="utf-8")
    (tmp_path / "kev.json").write_text(json.dumps({"count": 1, "cves": {"CVE-2021-41773": {}}}), encoding="utf-8")
    (tmp_path / "epss.json").write_text(json.dumps({"count": 1, "scores": {"CVE-2021-41773": [0.9, 0.99]}}), encoding="utf-8")

    logs: list[str] = []
    # Fail NVD, KEV, EPSS; let OSV succeed
    counts = intel_updater.run_update(
        tmp_path,
        {"nvd", "osv", "kev", "epss"},
        fetcher=_make_fake_fetcher(fail_substrings={"services.nvd.nist.gov", "known_exploited_vulnerabilities", "epss_scores"}),
        log=logs.append,
        sleep=lambda _s: None,
    )

    # Existing network_services preserved, packages updated, KEV and EPSS preserved
    db = json.loads((tmp_path / "cve_database.json").read_text(encoding="utf-8"))
    assert len(db["network_services"]) == 1
    assert db["network_services"][0]["title"] == "Existing OpenSSH entry"
    assert db["sources"]["network_services"] == "existing-nvd"
    assert len(db["packages"]) == 4  # 3 pyyaml + 1 lodash
    assert counts["kev"] == 1
    assert counts["epss"] == 1
    assert any("NVD update failed completely" in line for line in logs)
    assert any("KEV update failed" in line for line in logs)
    assert any("EPSS update failed" in line for line in logs)


def test_osv_total_failure_preserves_packages(tmp_path: Path) -> None:
    logs: list[str] = []
    counts = intel_updater.run_update(
        tmp_path,
        {"osv"},
        fetcher=_make_fake_fetcher(fail_substrings={"api.osv.dev"}),
        log=logs.append,
        sleep=lambda _s: None,
    )
    assert not (tmp_path / "cve_database.json").exists()
    assert counts["packages"] > 0  # Preserved from packaged curated DB
    assert any("OSV update failed completely" in line for line in logs)


def test_atomic_write_cleans_up_temp_on_error(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    target.write_text('{"ok": true}\n', encoding="utf-8")

    with pytest.raises(TypeError):
        intel_updater._atomic_write_json(target, {"bad": object()})

    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert not list(tmp_path.glob("*.tmp"))


def test_run_update_rejects_unknown_source(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unknown intelligence source"):
        intel_updater.run_update(tmp_path, {"nvd", "bogus"}, fetcher=_make_fake_fetcher(), sleep=lambda _s: None)


def test_default_fetcher_retries_on_rate_limit_and_sets_user_agent() -> None:
    attempts = 0
    seen_headers: list[dict[str, str]] = []
    sleeps: list[float] = []

    class _FakeResp:
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def read(self) -> bytes:
            return b'{"ok": true}'

    def fake_urlopen(req: Any, timeout: float = 0) -> _FakeResp:
        nonlocal attempts
        attempts += 1
        seen_headers.append(dict(req.header_items()))
        assert timeout == intel_updater.DEFAULT_TIMEOUT_SECONDS
        if attempts < 3:
            raise urllib.error.HTTPError(
                req.full_url,
                429,
                "Too Many Requests",
                hdrs={"Retry-After": "1"},  # type: ignore[arg-type]
                fp=io.BytesIO(b""),
            )
        return _FakeResp()

    with (
        patch.object(intel_updater.urllib.request, "urlopen", side_effect=fake_urlopen),
        patch.object(intel_updater.time, "sleep", side_effect=sleeps.append),
    ):
        res = intel_updater.default_fetcher("https://example.test/api", b'{"a":1}', {"X-Test": "1"})

    assert res == b'{"ok": true}'
    assert attempts == 3
    assert len(sleeps) == 2
    assert seen_headers[0]["User-agent"] == intel_updater.USER_AGENT
    assert seen_headers[0]["X-test"] == "1"


def test_default_fetcher_does_not_retry_404() -> None:
    attempts = 0

    def fake_urlopen(req: Any, timeout: float = 0) -> Any:
        nonlocal attempts
        attempts += 1
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", hdrs=None, fp=io.BytesIO(b""))  # type: ignore[arg-type]

    with (
        patch.object(intel_updater.urllib.request, "urlopen", side_effect=fake_urlopen),
        patch.object(intel_updater.time, "sleep") as mock_sleep,
        pytest.raises(urllib.error.HTTPError),
    ):
        intel_updater.default_fetcher("https://example.test/missing", None, {})

    assert attempts == 1
    mock_sleep.assert_not_called()


def test_main_cli_success_and_invalid_sources(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fake_fetch = _make_fake_fetcher()
    with (
        patch.object(intel_updater, "default_fetcher", side_effect=fake_fetch),
        patch.object(intel_updater.time, "sleep", lambda _s: None),
    ):
        rc = intel_updater.main(["--output-dir", str(tmp_path), "--sources", "kev,epss"])

    assert rc == 0
    captured = capsys.readouterr()
    assert "Update complete:" in captured.out
    assert (tmp_path / "kev.json").exists()
    assert (tmp_path / "epss.json").exists()

    rc_bad = intel_updater.main(["--output-dir", str(tmp_path), "--sources", "invalid_src"])
    assert rc_bad == 2
    captured_bad = capsys.readouterr()
    assert "ERROR: Invalid --sources" in captured_bad.err
