"""Authoritative vulnerability intelligence updater for Khopesh.

Downloads and normalizes vulnerability data from official public sources:
- NIST NVD CVE API 2.0 (network services via CPE virtualMatchString)
- OSV.dev /v1/query (PyPI and npm packages)
- CISA Known Exploited Vulnerabilities (KEV) Catalog
- FIRST Exploit Prediction Scoring System (EPSS)

All network I/O is routed through an injectable ``Fetcher`` callable so the
entire pipeline can be tested deterministically offline using fixture payloads.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from khopesh.cve_intel import CPE_PRODUCT_MAP, DATA_FILE, PACKAGE_DATA_DIR, USER_DATA_DIR
from khopesh.engines.sca_engine import _normalize_pypi_name, _parse_osv_severity_and_cvss

Fetcher = Callable[[str, bytes | None, dict[str, str]], bytes]

USER_AGENT = "Khopesh-IntelUpdater/1.2"
DEFAULT_TIMEOUT_SECONDS = 60
MAX_RETRIES = 4
RETRYABLE_HTTP_CODES = frozenset({403, 429, 500, 502, 503, 504})

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"

NVD_RESULTS_PER_PAGE = 2000
NVD_DELAY_NO_KEY = 6.5
NVD_DELAY_WITH_KEY = 0.7
MAX_VERSIONS_PER_RECORD = 200
MAX_TITLE_LENGTH = 180

VALID_SOURCES = frozenset({"nvd", "osv", "kev", "epss"})

# Additional CPE tuples for products that NVD has filed under multiple vendors.
EXTRA_CPES: dict[str, list[tuple[str, str, str]]] = {
    "nginx": [("a", "nginx", "nginx")],
    "mysql": [("a", "mysql", "mysql")],
    "rabbitmq": [("a", "pivotal_software", "rabbitmq")],
    "elasticsearch": [("a", "elasticsearch", "elasticsearch")],
    "redis": [("a", "redislabs", "redis")],
}

# Built-in curated list of widely used PyPI packages (names only).
POPULAR_PYPI_PACKAGES: tuple[str, ...] = (
    "aiohttp",
    "ansible",
    "anyio",
    "arrow",
    "attrs",
    "authlib",
    "babel",
    "beautifulsoup4",
    "bleach",
    "boto3",
    "botocore",
    "celery",
    "certifi",
    "cffi",
    "click",
    "cryptography",
    "django",
    "djangorestframework",
    "dnspython",
    "ecdsa",
    "fastapi",
    "filelock",
    "flask",
    "fonttools",
    "gevent",
    "gitpython",
    "gradio",
    "grpcio",
    "gunicorn",
    "h11",
    "h2",
    "httplib2",
    "httpx",
    "idna",
    "ipython",
    "jinja2",
    "joblib",
    "jupyter-core",
    "jupyterlab",
    "keras",
    "langchain",
    "lxml",
    "mako",
    "markdown",
    "markupsafe",
    "matplotlib",
    "mlflow",
    "notebook",
    "numpy",
    "onnx",
    "openai",
    "opencv-python",
    "orjson",
    "packaging",
    "pandas",
    "paramiko",
    "pillow",
    "pip",
    "protobuf",
    "psycopg2",
    "pydantic",
    "pygments",
    "pyjwt",
    "pymongo",
    "pyopenssl",
    "pypdf",
    "pytest",
    "python-jose",
    "python-multipart",
    "pyyaml",
    "redis",
    "requests",
    "rsa",
    "scikit-learn",
    "scipy",
    "scrapy",
    "sentry-sdk",
    "setuptools",
    "sqlalchemy",
    "starlette",
    "streamlit",
    "tensorflow",
    "torch",
    "tornado",
    "transformers",
    "twisted",
    "urllib3",
    "uvicorn",
    "waitress",
    "websockets",
    "werkzeug",
    "wheel",
)

# Built-in curated list of widely used npm packages (names only).
POPULAR_NPM_PACKAGES: tuple[str, ...] = (
    "@angular/core",
    "@babel/core",
    "@babel/traverse",
    "@nuxt/kit",
    "@sveltejs/kit",
    "ajv",
    "apollo-server",
    "axios",
    "body-parser",
    "braces",
    "chokidar",
    "cookie",
    "cors",
    "cross-spawn",
    "debug",
    "dompurify",
    "dotenv",
    "ejs",
    "esbuild",
    "eslint",
    "express",
    "fastify",
    "follow-redirects",
    "form-data",
    "glob",
    "got",
    "graphql",
    "handlebars",
    "helmet",
    "http-proxy-middleware",
    "immer",
    "ip",
    "jquery",
    "js-yaml",
    "json5",
    "jsonwebtoken",
    "koa",
    "lodash",
    "marked",
    "micromatch",
    "minimatch",
    "minimist",
    "moment",
    "mongoose",
    "multer",
    "nanoid",
    "next",
    "node-fetch",
    "node-forge",
    "nodemailer",
    "nth-check",
    "nuxt",
    "passport",
    "path-to-regexp",
    "pg",
    "postcss",
    "prisma",
    "pug",
    "qs",
    "react",
    "react-dom",
    "react-router-dom",
    "redis",
    "rollup",
    "sanitize-html",
    "semver",
    "send",
    "sequelize",
    "serve-static",
    "sharp",
    "socket.io",
    "svelte",
    "tar",
    "tough-cookie",
    "tslib",
    "typescript",
    "undici",
    "vite",
    "vue",
    "webpack",
    "webpack-dev-server",
    "word-wrap",
    "ws",
    "xml2js",
    "yargs",
    "zod",
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_SEVERITY_LEVELS = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _severity_label_from_score(score: float | None) -> str:
    if score is None:
        return "MEDIUM"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _first_sentence(text: str, max_len: int = MAX_TITLE_LENGTH) -> str:
    normalized = " ".join(text.split())
    if not normalized:
        return ""
    sentence = _SENTENCE_SPLIT_RE.split(normalized, maxsplit=1)[0].strip()
    if len(sentence) <= max_len:
        return sentence
    return sentence[: max_len - 3].rstrip() + "..."


def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            json.dump(payload, handle, indent=2, ensure_ascii=True)
            handle.write("\n")
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _read_json_file(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _load_existing_db(output_dir: Path) -> dict[str, Any]:
    existing = _read_json_file(output_dir / "cve_database.json")
    if existing is not None:
        return existing
    packaged = _read_json_file(DATA_FILE)
    if packaged is not None:
        return packaged
    return {"network_services": [], "packages": []}


def _build_product_display_map(existing_db: dict[str, Any]) -> dict[str, str]:
    """Build lowercase -> display-name map from packaged and existing CVE databases."""
    display_map: dict[str, str] = {}
    packaged = _read_json_file(DATA_FILE)
    for db in (packaged, existing_db):
        if not isinstance(db, dict):
            continue
        for item in db.get("network_services", []):
            if isinstance(item, dict):
                prod = _opt_str(item.get("product"))
                if prod:
                    display_map[prod.lower()] = prod
    for key in CPE_PRODUCT_MAP:
        display_map.setdefault(key, key)
    return display_map


def default_fetcher(url: str, data: bytes | None, headers: dict[str, str]) -> bytes:
    """Fetch a URL via urllib with User-Agent, 60s timeout, and retry backoff on 403/429/5xx."""
    merged_headers: dict[str, str] = {"User-Agent": USER_AGENT}
    merged_headers.update(headers)
    method = "POST" if data is not None else "GET"

    last_exc: Exception | None = None
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, headers=merged_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT_SECONDS) as resp:
                raw: bytes = resp.read()
                return raw
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code not in RETRYABLE_HTTP_CODES or attempt == MAX_RETRIES - 1:
                raise
            retry_after = exc.headers.get("Retry-After") if exc.headers else None
            delay = float(2 ** (attempt + 1))
            if retry_after is not None:
                try:
                    delay = max(delay, float(retry_after))
                except ValueError:
                    pass
            time.sleep(min(delay, 60.0))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt == MAX_RETRIES - 1:
                raise
            time.sleep(float(2 ** (attempt + 1)))

    assert last_exc is not None
    raise last_exc


def _extract_nvd_cvss(cve_obj: dict[str, Any]) -> tuple[float | None, str]:
    metrics = cve_obj.get("metrics")
    if not isinstance(metrics, dict):
        return None, "MEDIUM"

    for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        raw_list = metrics.get(metric_key)
        if not isinstance(raw_list, list) or not raw_list:
            continue
        candidates = [m for m in raw_list if isinstance(m, dict)]
        if not candidates:
            continue
        chosen = next((m for m in candidates if str(m.get("type", "")).lower() == "primary"), candidates[0])
        cvss_data = chosen.get("cvssData")
        if not isinstance(cvss_data, dict):
            continue
        raw_score = cvss_data.get("baseScore")
        if raw_score is None:
            continue
        try:
            score = float(raw_score)
        except (TypeError, ValueError):
            continue

        raw_sev = str(cvss_data.get("baseSeverity") or chosen.get("baseSeverity") or "").upper().strip()
        if raw_sev == "MODERATE":
            raw_sev = "MEDIUM"
        severity = raw_sev if raw_sev in _SEVERITY_LEVELS else _severity_label_from_score(score)
        return score, severity

    return None, "MEDIUM"


def _extract_nvd_title(cve_obj: dict[str, Any], display_product: str, cve_id: str) -> str:
    descriptions = cve_obj.get("descriptions")
    if isinstance(descriptions, list):
        for entry in descriptions:
            if isinstance(entry, dict) and str(entry.get("lang", "")).lower() == "en":
                val = _opt_str(entry.get("value"))
                if val:
                    return _first_sentence(val, MAX_TITLE_LENGTH)
    return f"{display_product} vulnerability {cve_id}"


def _dedupe_ranges(ranges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str | None, bool, str | None, str | None]] = set()
    out: list[dict[str, Any]] = []
    for r in ranges:
        key = (
            r.get("introduced"),
            bool(r.get("introduced_exclusive", False)),
            r.get("fixed"),
            r.get("last_affected"),
        )
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def _dedupe_versions(versions: list[str], limit: int = MAX_VERSIONS_PER_RECORD) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in versions:
        if v not in seen:
            seen.add(v)
            out.append(v)
            if len(out) >= limit:
                break
    return out


def _parse_cpe_criteria(criteria: str) -> tuple[str, str, str, str, str] | None:
    parts = criteria.split(":")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    update = parts[6] if len(parts) > 6 else "*"
    return parts[2].lower(), parts[3].lower(), parts[4].lower(), parts[5], update


def _format_cpe_concrete_version(version: str, update: str) -> str | None:
    ver = version.strip()
    if ver in ("", "*", "-"):
        return None
    upd = update.strip()
    if upd not in ("", "*", "-"):
        return f"{ver}{upd}"
    return ver


def _fetch_nvd_services(
    display_map: dict[str, str],
    fetcher: Fetcher,
    nvd_api_key: str | None,
    log: Callable[[str], None],
    sleep: Callable[[float], None],
) -> tuple[list[dict[str, Any]], bool]:
    """Query NIST NVD CVE API 2.0 for every product in CPE_PRODUCT_MAP (+ EXTRA_CPES)."""
    headers: dict[str, str] = {"apiKey": nvd_api_key} if nvd_api_key else {}
    delay = NVD_DELAY_WITH_KEY if nvd_api_key else NVD_DELAY_NO_KEY

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    request_count = 0
    succeeded_queries = 0
    failed_queries = 0
    skipped_wildcards = 0

    total_cpes = sum(1 + len(EXTRA_CPES.get(k, [])) for k in CPE_PRODUCT_MAP)
    log(
        f"NVD: querying {total_cpes} CPEs across {len(CPE_PRODUCT_MAP)} products "
        f"(delay={delay:.1f}s/req; pass --nvd-api-key for faster sync)..."
    )
    cpe_idx = 0

    for prod_key, primary_cpe in CPE_PRODUCT_MAP.items():
        display_name = display_map.get(prod_key, prod_key)
        cpes = [primary_cpe, *EXTRA_CPES.get(prod_key, [])]

        for part, vendor, cpe_prod in cpes:
            cpe_idx += 1
            log(f"  NVD [{cpe_idx}/{total_cpes}] {display_name} ({vendor}:{cpe_prod})...")
            start_index = 0
            while True:
                if request_count > 0:
                    sleep(delay)
                request_count += 1

                url = (
                    f"{NVD_API_URL}?virtualMatchString=cpe:2.3:{part}:{vendor}:{cpe_prod}"
                    f"&resultsPerPage={NVD_RESULTS_PER_PAGE}&startIndex={start_index}"
                )
                try:
                    raw_bytes = fetcher(url, None, headers)
                    payload = json.loads(raw_bytes.decode("utf-8"))
                except (OSError, urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                    failed_queries += 1
                    log(f"WARNING: NVD query failed for {display_name} ({vendor}:{cpe_prod}, startIndex={start_index}): {exc}")
                    break

                if not isinstance(payload, dict):
                    failed_queries += 1
                    log(f"WARNING: NVD returned non-object payload for {display_name} ({vendor}:{cpe_prod})")
                    break

                succeeded_queries += 1
                vulns = payload.get("vulnerabilities")
                if not isinstance(vulns, list):
                    vulns = []

                for wrap in vulns:
                    if not isinstance(wrap, dict):
                        continue
                    cve_obj = wrap.get("cve")
                    if not isinstance(cve_obj, dict):
                        continue
                    cve_id = str(cve_obj.get("id", "")).strip()
                    if not cve_id.startswith("CVE-"):
                        continue
                    if str(cve_obj.get("vulnStatus", "")).strip().lower() == "rejected":
                        continue

                    new_ranges: list[dict[str, Any]] = []
                    new_versions: list[str] = []

                    configs = cve_obj.get("configurations")
                    if isinstance(configs, list):
                        for cfg in configs:
                            if not isinstance(cfg, dict):
                                continue
                            nodes = cfg.get("nodes")
                            if not isinstance(nodes, list):
                                continue
                            for node in nodes:
                                if not isinstance(node, dict):
                                    continue
                                matches = node.get("cpeMatch")
                                if not isinstance(matches, list):
                                    continue
                                for cm in matches:
                                    if not isinstance(cm, dict) or cm.get("vulnerable") is not True:
                                        continue
                                    parsed = _parse_cpe_criteria(str(cm.get("criteria", "")))
                                    if parsed is None:
                                        continue
                                    m_part, m_vendor, m_prod, m_ver, m_upd = parsed
                                    if m_part != part.lower() or m_vendor != vendor.lower() or m_prod != cpe_prod.lower():
                                        continue

                                    start_inc = _opt_str(cm.get("versionStartIncluding"))
                                    start_exc = _opt_str(cm.get("versionStartExcluding"))
                                    end_exc = _opt_str(cm.get("versionEndExcluding"))
                                    end_inc = _opt_str(cm.get("versionEndIncluding"))
                                    has_bounds = any(b is not None for b in (start_inc, start_exc, end_exc, end_inc))

                                    if not has_bounds:
                                        concrete = _format_cpe_concrete_version(m_ver, m_upd)
                                        if concrete is None:
                                            skipped_wildcards += 1
                                        else:
                                            new_versions.append(concrete)
                                    else:
                                        if end_exc is None and end_inc is None:
                                            # NVD range without upper bound would flag all newer releases.
                                            continue
                                        introduced = start_exc if start_exc is not None else start_inc
                                        new_ranges.append(
                                            {
                                                "introduced": introduced,
                                                "introduced_exclusive": start_exc is not None,
                                                "fixed": end_exc,
                                                "last_affected": end_inc,
                                            }
                                        )

                    if not new_ranges and not new_versions:
                        continue

                    rec_key = (display_name, cve_id)
                    existing = merged.get(rec_key)
                    if existing is None:
                        score, severity = _extract_nvd_cvss(cve_obj)
                        merged[rec_key] = {
                            "product": display_name,
                            "cve": cve_id,
                            "cvss": score,
                            "severity": severity,
                            "title": _extract_nvd_title(cve_obj, display_name, cve_id),
                            "source": "nvd",
                            "ranges": new_ranges,
                            "versions": new_versions,
                        }
                    else:
                        existing["ranges"].extend(new_ranges)
                        existing["versions"].extend(new_versions)

                total_results = int(payload.get("totalResults", 0) or 0)
                if not vulns or start_index + len(vulns) >= total_results:
                    break
                start_index += len(vulns)

    if succeeded_queries == 0 and failed_queries > 0:
        return [], False

    records: list[dict[str, Any]] = []
    for rec_key in sorted(merged):
        rec = merged[rec_key]
        rec["ranges"] = _dedupe_ranges(rec["ranges"])
        rec["versions"] = _dedupe_versions(rec["versions"], MAX_VERSIONS_PER_RECORD)
        if rec["ranges"] or rec["versions"]:
            records.append(rec)

    log(
        f"NVD: collected {len(records)} service advisories "
        f"(queries={succeeded_queries}, failed={failed_queries}, skipped_wildcards={skipped_wildcards})."
    )
    return records, True


def _normalize_pkg_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return _normalize_pypi_name(name)
    return name.strip().lower()


def _build_osv_package_list(
    existing_db: dict[str, Any],
    extra_packages: dict[str, list[str]] | None,
) -> list[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()

    for item in existing_db.get("packages", []):
        if isinstance(item, dict):
            eco = _opt_str(item.get("ecosystem"))
            pkg = _opt_str(item.get("package"))
            if eco and pkg:
                pairs.add((eco, _normalize_pkg_name(eco, pkg)))

    for name in POPULAR_PYPI_PACKAGES:
        pairs.add(("PyPI", _normalize_pkg_name("PyPI", name)))
    for name in POPULAR_NPM_PACKAGES:
        pairs.add(("npm", _normalize_pkg_name("npm", name)))

    if extra_packages:
        for eco, names in extra_packages.items():
            eco_clean = eco.strip()
            if not eco_clean:
                continue
            for name in names:
                if name.strip():
                    pairs.add((eco_clean, _normalize_pkg_name(eco_clean, name)))

    return sorted(pairs)


def _convert_osv_ranges(raw_ranges: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_ranges, list):
        return []
    out: list[dict[str, Any]] = []
    for rng in raw_ranges:
        if not isinstance(rng, dict):
            continue
        rng_type = str(rng.get("type", "")).upper().strip()
        if rng_type not in ("ECOSYSTEM", "SEMVER"):
            continue
        events = rng.get("events")
        if not isinstance(events, list):
            continue

        current_intro: str | None = None
        has_open_intro = False

        for ev in events:
            if not isinstance(ev, dict):
                continue
            if "introduced" in ev:
                if has_open_intro and current_intro is not None:
                    out.append(
                        {
                            "introduced": current_intro,
                            "introduced_exclusive": False,
                            "fixed": None,
                            "last_affected": None,
                        }
                    )
                raw_intro = _opt_str(ev.get("introduced"))
                current_intro = None if (raw_intro is None or raw_intro == "0") else raw_intro
                has_open_intro = True
            elif "fixed" in ev:
                fixed_val = _opt_str(ev.get("fixed"))
                if fixed_val is not None:
                    out.append(
                        {
                            "introduced": current_intro,
                            "introduced_exclusive": False,
                            "fixed": fixed_val,
                            "last_affected": None,
                        }
                    )
                has_open_intro = False
                current_intro = None
            elif "last_affected" in ev:
                la_val = _opt_str(ev.get("last_affected"))
                if la_val is not None:
                    out.append(
                        {
                            "introduced": current_intro,
                            "introduced_exclusive": False,
                            "fixed": None,
                            "last_affected": la_val,
                        }
                    )
                has_open_intro = False
                current_intro = None

        if has_open_intro and current_intro is not None:
            out.append(
                {
                    "introduced": current_intro,
                    "introduced_exclusive": False,
                    "fixed": None,
                    "last_affected": None,
                }
            )

    return _dedupe_ranges(out)


def _fetch_osv_packages(
    existing_db: dict[str, Any],
    extra_packages: dict[str, list[str]] | None,
    fetcher: Fetcher,
    log: Callable[[str], None],
) -> tuple[list[dict[str, Any]], bool]:
    """Query OSV.dev /v1/query for every tracked (ecosystem, package) pair."""
    targets = _build_osv_package_list(existing_db, extra_packages)
    headers = {"Content-Type": "application/json"}
    log(f"OSV: querying {len(targets)} PyPI & npm packages...")

    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    succeeded = 0
    failed = 0

    for idx, (ecosystem, pkg_name) in enumerate(targets, start=1):
        if idx == 1 or idx % 25 == 0 or idx == len(targets):
            log(f"  OSV [{idx}/{len(targets)}] {ecosystem}/{pkg_name}...")
        page_token: str | None = None
        while True:
            body_obj: dict[str, Any] = {"package": {"name": pkg_name, "ecosystem": ecosystem}}
            if page_token:
                body_obj["page_token"] = page_token
            body_bytes = json.dumps(body_obj).encode("utf-8")

            try:
                raw_bytes = fetcher(OSV_QUERY_URL, body_bytes, headers)
                payload = json.loads(raw_bytes.decode("utf-8"))
            except (OSError, urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                failed += 1
                log(f"WARNING: OSV query failed for {ecosystem}/{pkg_name}: {exc}")
                break

            if not isinstance(payload, dict):
                failed += 1
                log(f"WARNING: OSV returned non-object payload for {ecosystem}/{pkg_name}")
                break

            succeeded += 1
            vulns = payload.get("vulns")
            if isinstance(vulns, list):
                for vuln in vulns:
                    if not isinstance(vuln, dict):
                        continue
                    if vuln.get("withdrawn"):
                        continue
                    osv_id = _opt_str(vuln.get("id"))
                    if not osv_id:
                        continue

                    raw_aliases = vuln.get("aliases")
                    aliases = [str(a).strip() for a in raw_aliases if isinstance(a, str) and a.strip()] if isinstance(raw_aliases, list) else []
                    cve_id = osv_id if osv_id.startswith("CVE-") else next((a for a in aliases if a.startswith("CVE-")), osv_id)

                    affected_list = vuln.get("affected")
                    if not isinstance(affected_list, list):
                        continue

                    pkg_ranges: list[dict[str, Any]] = []
                    pkg_versions: list[str] = []
                    for aff in affected_list:
                        if not isinstance(aff, dict):
                            continue
                        pkg_obj = aff.get("package")
                        if not isinstance(pkg_obj, dict):
                            continue
                        aff_eco = _opt_str(pkg_obj.get("ecosystem"))
                        aff_name = _opt_str(pkg_obj.get("name"))
                        if not aff_eco or not aff_name:
                            continue
                        if aff_eco.lower() != ecosystem.lower():
                            continue
                        if _normalize_pkg_name(ecosystem, aff_name) != pkg_name:
                            continue

                        pkg_ranges.extend(_convert_osv_ranges(aff.get("ranges")))
                        raw_vers = aff.get("versions")
                        if isinstance(raw_vers, list):
                            for v in raw_vers:
                                v_str = _opt_str(v)
                                if v_str:
                                    pkg_versions.append(v_str)

                    deduped_ranges = _dedupe_ranges(pkg_ranges)
                    deduped_versions: list[str] = [] if deduped_ranges else _dedupe_versions(pkg_versions, MAX_VERSIONS_PER_RECORD)
                    if not deduped_ranges and not deduped_versions:
                        continue

                    sev_enum, cvss = _parse_osv_severity_and_cvss(vuln)
                    summary_raw = _opt_str(vuln.get("summary"))
                    if not summary_raw:
                        details_raw = _opt_str(vuln.get("details"))
                        summary_raw = _first_sentence(details_raw, MAX_TITLE_LENGTH) if details_raw else f"Known vulnerability {cve_id} in {pkg_name}."

                    rec_key = (ecosystem, pkg_name, osv_id)
                    existing = merged.get(rec_key)
                    if existing is None:
                        merged[rec_key] = {
                            "ecosystem": ecosystem,
                            "package": pkg_name,
                            "cve": cve_id,
                            "osv_id": osv_id,
                            "aliases": aliases,
                            "cvss": cvss,
                            "severity": sev_enum.value,
                            "summary": summary_raw,
                            "source": "osv",
                            "ranges": deduped_ranges,
                            "versions": deduped_versions,
                        }
                    else:
                        existing["ranges"] = _dedupe_ranges(existing["ranges"] + deduped_ranges)
                        if existing["ranges"]:
                            existing["versions"] = []
                        else:
                            existing["versions"] = _dedupe_versions(existing["versions"] + deduped_versions, MAX_VERSIONS_PER_RECORD)

            next_token = _opt_str(payload.get("next_page_token"))
            if not next_token:
                break
            page_token = next_token

    if succeeded == 0 and failed > 0:
        return [], False

    records = [merged[k] for k in sorted(merged)]
    log(f"OSV: collected {len(records)} package advisories across {len(targets)} packages (queries={succeeded}, failed={failed}).")
    return records, True


def _fetch_kev(
    fetcher: Fetcher,
    generated_at: str,
    log: Callable[[str], None],
) -> dict[str, Any] | None:
    try:
        raw_bytes = fetcher(CISA_KEV_URL, None, {})
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        log(f"WARNING: CISA KEV download failed: {exc}")
        return None

    if not isinstance(payload, dict):
        log("WARNING: CISA KEV returned non-object payload.")
        return None

    cves: dict[str, dict[str, str]] = {}
    vulns = payload.get("vulnerabilities")
    if isinstance(vulns, list):
        for item in vulns:
            if not isinstance(item, dict):
                continue
            cve_id = _opt_str(item.get("cveID"))
            if not cve_id:
                continue
            cves[cve_id] = {
                "date_added": str(item.get("dateAdded") or ""),
                "due_date": str(item.get("dueDate") or ""),
                "ransomware": str(item.get("knownRansomwareCampaignUse") or "Unknown"),
                "name": str(item.get("vulnerabilityName") or ""),
                "vendor": str(item.get("vendorProject") or ""),
                "product": str(item.get("product") or ""),
            }

    result: dict[str, Any] = {
        "source": "CISA Known Exploited Vulnerabilities Catalog",
        "catalog_version": str(payload.get("catalogVersion") or ""),
        "date_released": str(payload.get("dateReleased") or ""),
        "generated_at": generated_at,
        "count": len(cves),
        "cves": cves,
    }
    log(f"KEV: collected {len(cves)} known exploited vulnerabilities.")
    return result


def _collect_relevant_cves(db_payload: dict[str, Any], kev_payload: dict[str, Any] | None) -> set[str]:
    relevant: set[str] = set()
    for item in db_payload.get("network_services", []):
        if isinstance(item, dict):
            cve = _opt_str(item.get("cve"))
            if cve and cve.startswith("CVE-"):
                relevant.add(cve)
    for item in db_payload.get("packages", []):
        if isinstance(item, dict):
            cve = _opt_str(item.get("cve"))
            if cve and cve.startswith("CVE-"):
                relevant.add(cve)
            aliases = item.get("aliases")
            if isinstance(aliases, list):
                for alias in aliases:
                    a_str = _opt_str(alias)
                    if a_str and a_str.startswith("CVE-"):
                        relevant.add(a_str)
    if isinstance(kev_payload, dict):
        kev_cves = kev_payload.get("cves")
        if isinstance(kev_cves, dict):
            for cve in kev_cves:
                if isinstance(cve, str) and cve.startswith("CVE-"):
                    relevant.add(cve)
    return relevant


def _parse_epss_comment(comment_line: str) -> tuple[str, str]:
    model_version = ""
    score_date = ""
    stripped = comment_line.lstrip("#").strip()
    for part in stripped.split(","):
        if ":" not in part:
            continue
        key, val = part.split(":", 1)
        key_clean = key.strip().lower()
        val_clean = val.strip()
        if key_clean == "model_version":
            model_version = val_clean
        elif key_clean == "score_date":
            score_date = val_clean
    return model_version, score_date


def _fetch_epss(
    fetcher: Fetcher,
    relevant_cves: set[str],
    generated_at: str,
    log: Callable[[str], None],
) -> dict[str, Any] | None:
    try:
        raw_bytes = fetcher(FIRST_EPSS_URL, None, {})
        text = gzip.decompress(raw_bytes).decode("utf-8")
    except (OSError, urllib.error.URLError, UnicodeDecodeError) as exc:
        log(f"WARNING: FIRST EPSS download/decompression failed: {exc}")
        return None

    lines = text.splitlines()
    model_version = ""
    score_date = ""
    data_start = 0
    if lines and lines[0].startswith("#"):
        model_version, score_date = _parse_epss_comment(lines[0])
        data_start = 1

    scores: dict[str, list[float]] = {}
    reader = csv.DictReader(io.StringIO("\n".join(lines[data_start:])))
    for row in reader:
        cve_id = _opt_str(row.get("cve"))
        if not cve_id or cve_id not in relevant_cves:
            continue
        try:
            epss_val = float(str(row.get("epss", "")).strip())
            pct_val = float(str(row.get("percentile", "")).strip())
        except ValueError:
            continue
        scores[cve_id] = [epss_val, pct_val]

    result: dict[str, Any] = {
        "source": "FIRST EPSS",
        "model_version": model_version,
        "score_date": score_date,
        "generated_at": generated_at,
        "count": len(scores),
        "scores": scores,
    }
    log(f"EPSS: retained {len(scores)} scores matching local DB/KEV CVEs.")
    return result


def _compute_dropped_curated(
    prev_db: dict[str, Any],
    new_services: list[dict[str, Any]],
    new_packages: list[dict[str, Any]],
    nvd_refreshed: bool,
    osv_refreshed: bool,
) -> list[str]:
    dropped: set[str] = set()
    if nvd_refreshed:
        prev_svc = {
            str(item["cve"])
            for item in prev_db.get("network_services", [])
            if isinstance(item, dict) and item.get("cve")
        }
        curr_svc = {str(item["cve"]) for item in new_services if item.get("cve")}
        dropped.update(prev_svc - curr_svc)

    if osv_refreshed:
        prev_pkg = {
            str(item["cve"])
            for item in prev_db.get("packages", [])
            if isinstance(item, dict) and item.get("cve")
        }
        curr_pkg: set[str] = set()
        for item in new_packages:
            cve = _opt_str(item.get("cve"))
            if cve:
                curr_pkg.add(cve)
            aliases = item.get("aliases")
            if isinstance(aliases, list):
                for alias in aliases:
                    a_str = _opt_str(alias)
                    if a_str:
                        curr_pkg.add(a_str)
        dropped.update(prev_pkg - curr_pkg)

    return sorted(dropped)


def run_update(
    output_dir: Path,
    sources: set[str],
    *,
    nvd_api_key: str | None = None,
    fetcher: Fetcher | None = None,
    log: Callable[[str], None] = print,
    sleep: Callable[[float], None] = time.sleep,
    extra_packages: dict[str, list[str]] | None = None,
) -> dict[str, int]:
    """Refresh selected authoritative vulnerability intelligence sources into ``output_dir``."""
    unknown = sources - VALID_SOURCES
    if unknown:
        raise ValueError(f"Unknown intelligence source(s): {', '.join(sorted(unknown))}")

    output_dir.mkdir(parents=True, exist_ok=True)
    active_fetcher = fetcher or default_fetcher
    generated_at = _utc_now_iso()

    prev_db = _load_existing_db(output_dir)
    display_map = _build_product_display_map(prev_db)

    prev_services = list(prev_db.get("network_services", [])) if isinstance(prev_db.get("network_services"), list) else []
    prev_packages = list(prev_db.get("packages", [])) if isinstance(prev_db.get("packages"), list) else []
    prev_sources = dict(prev_db.get("sources", {})) if isinstance(prev_db.get("sources"), dict) else {}

    new_services: list[dict[str, Any]] = prev_services
    new_packages: list[dict[str, Any]] = prev_packages
    nvd_refreshed = False
    osv_refreshed = False

    if "nvd" in sources:
        fetched_services, ok = _fetch_nvd_services(display_map, active_fetcher, nvd_api_key, log, sleep)
        if ok:
            new_services = fetched_services
            nvd_refreshed = True
            prev_sources["network_services"] = "NIST NVD CVE API 2.0 (virtualMatchString per CPE)"
        else:
            log("WARNING: NVD update failed completely; preserving existing network_services section.")

    if "osv" in sources:
        fetched_packages, ok = _fetch_osv_packages(prev_db, extra_packages, active_fetcher, log)
        if ok:
            new_packages = fetched_packages
            osv_refreshed = True
            prev_sources["packages"] = "OSV.dev /v1/query"
        else:
            log("WARNING: OSV update failed completely; preserving existing packages section.")

    db_payload: dict[str, Any] = {
        "schema_version": "2.0.0",
        "generated_at": generated_at,
        "provenance": "authoritative",
        "sources": prev_sources,
        "description": "Khopesh vulnerability database generated from authoritative sources (NIST NVD CVE API 2.0 and OSV.dev).",
        "network_services": new_services,
        "packages": new_packages,
    }

    if nvd_refreshed or osv_refreshed:
        _atomic_write_json(output_dir / "cve_database.json", db_payload)

    dropped_curated = _compute_dropped_curated(prev_db, new_services, new_packages, nvd_refreshed, osv_refreshed)
    if dropped_curated:
        preview = ", ".join(dropped_curated[:50])
        suffix = f" ... (+{len(dropped_curated) - 50} more)" if len(dropped_curated) > 50 else ""
        log(f"Dropped curated CVEs ({len(dropped_curated)}): {preview}{suffix}")

    kev_payload: dict[str, Any] | None = None
    if "kev" in sources:
        kev_payload = _fetch_kev(active_fetcher, generated_at, log)
        if kev_payload is not None:
            _atomic_write_json(output_dir / "kev.json", kev_payload)
        else:
            log("WARNING: KEV update failed; preserving existing kev.json if present.")
            kev_payload = _read_json_file(output_dir / "kev.json") or _read_json_file(PACKAGE_DATA_DIR / "kev.json")
    else:
        kev_payload = _read_json_file(output_dir / "kev.json") or _read_json_file(PACKAGE_DATA_DIR / "kev.json")

    epss_payload: dict[str, Any] | None = None
    if "epss" in sources:
        relevant_cves = _collect_relevant_cves(db_payload, kev_payload)
        epss_payload = _fetch_epss(active_fetcher, relevant_cves, generated_at, log)
        if epss_payload is not None:
            _atomic_write_json(output_dir / "epss.json", epss_payload)
        else:
            log("WARNING: EPSS update failed; preserving existing epss.json if present.")
            epss_payload = _read_json_file(output_dir / "epss.json") or _read_json_file(PACKAGE_DATA_DIR / "epss.json")
    else:
        epss_payload = _read_json_file(output_dir / "epss.json") or _read_json_file(PACKAGE_DATA_DIR / "epss.json")

    kev_count = int(kev_payload.get("count", 0)) if isinstance(kev_payload, dict) else 0
    epss_count = int(epss_payload.get("count", 0)) if isinstance(epss_payload, dict) else 0

    return {
        "network_services": len(new_services),
        "packages": len(new_packages),
        "kev": kev_count,
        "epss": epss_count,
        "dropped_curated": len(dropped_curated),
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for updating Khopesh's vulnerability intelligence databases."""
    parser = argparse.ArgumentParser(
        prog="khopesh-intel-updater",
        description="Download and normalize Khopesh CVE, KEV, and EPSS databases from authoritative sources.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=USER_DATA_DIR,
        help=f"Directory to write generated JSON databases (default: {USER_DATA_DIR}).",
    )
    parser.add_argument(
        "--sources",
        type=str,
        default="nvd,osv,kev,epss",
        help="Comma-separated list of sources to refresh: nvd,osv,kev,epss (default: all).",
    )
    parser.add_argument(
        "--nvd-api-key",
        type=str,
        default=os.environ.get("NVD_API_KEY"),
        help="NIST NVD API key (defaults to NVD_API_KEY environment variable).",
    )

    args = parser.parse_args(argv)
    sources = {s.strip().lower() for s in args.sources.split(",") if s.strip()}
    if not sources or (sources - VALID_SOURCES):
        invalid = sorted(sources - VALID_SOURCES)
        print(f"ERROR: Invalid --sources value(s): {', '.join(invalid) or '(empty)'}. Valid: nvd, osv, kev, epss.", file=sys.stderr)
        return 2

    counts = run_update(
        args.output_dir,
        sources,
        nvd_api_key=args.nvd_api_key,
    )
    print(
        f"Update complete: network_services={counts['network_services']}, "
        f"packages={counts['packages']}, kev={counts['kev']}, "
        f"epss={counts['epss']}, dropped_curated={counts['dropped_curated']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
