"""Hybrid CVE Intelligence Engine: Built-in JSON CVE Database + Live NIST NVD v2.0 CPE API + Disk Cache."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from aegisscan.models import Severity
from aegisscan.versioning import is_version_affected

DATA_FILE = Path(__file__).resolve().parent / "data" / "cve_database.json"
CACHE_FILE = Path.home() / ".aegisscan" / "nvd_cpe_cache.json"
CACHE_TTL_SECONDS = 86400  # 24 hours

# Official NIST CPE 2.3 (part, vendor, product) mapping for network services
CPE_PRODUCT_MAP: dict[str, tuple[str, str, str]] = {
    "openssh": ("a", "openbsd", "openssh"),
    "dropbear": ("a", "dropbear_ssh_project", "dropbear_ssh"),
    "apache httpd": ("a", "apache", "http_server"),
    "apache tomcat": ("a", "apache", "tomcat"),
    "nginx": ("a", "f5", "nginx"),
    "openresty": ("a", "openresty", "openresty"),
    "lighttpd": ("a", "lighttpd", "lighttpd"),
    "caddy": ("a", "caddyserver", "caddy"),
    "microsoft-iis": ("a", "microsoft", "internet_information_services"),
    "jetty": ("a", "eclipse", "jetty"),
    "php": ("a", "php", "php"),
    "werkzeug": ("a", "palletsprojects", "werkzeug"),
    "gunicorn": ("a", "gunicorn", "gunicorn"),
    "squid": ("a", "squid-cache", "squid"),
    "haproxy": ("a", "haproxy", "haproxy"),
    "traefik": ("a", "traefik", "traefik"),
    "vsftpd": ("a", "vsftpd_project", "vsftpd"),
    "proftpd": ("a", "proftpd", "proftpd"),
    "pure-ftpd": ("a", "pureftpd", "pure-ftpd"),
    "exim": ("a", "exim", "exim"),
    "postfix": ("a", "postfix", "postfix"),
    "dovecot": ("a", "dovecot", "dovecot"),
    "mysql": ("a", "oracle", "mysql"),
    "mariadb": ("a", "mariadb", "mariadb"),
    "postgresql": ("a", "postgresql", "postgresql"),
    "redis": ("a", "redis", "redis"),
    "memcached": ("a", "memcached", "memcached"),
    "mongodb": ("a", "mongodb", "mongodb"),
    "elasticsearch": ("a", "elastic", "elasticsearch"),
    "rabbitmq": ("a", "vmware", "rabbitmq"),
    "mosquitto": ("a", "eclipse", "mosquitto"),
    "samba": ("a", "samba", "samba"),
    "jenkins": ("a", "jenkins", "jenkins"),
    "grafana": ("a", "grafana", "grafana"),
    "openssl": ("a", "openssl", "openssl"),
}


@dataclass(slots=True)
class ServiceAdvisory:
    product: str
    introduced: str | None
    fixed: str
    cve: str
    cvss: float
    severity: Severity
    title: str
    remediation: str


@dataclass(slots=True)
class PackageAdvisory:
    ecosystem: str
    package: str
    introduced: str | None
    fixed: str
    cve: str
    cvss: float
    summary: str


def severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


@lru_cache(maxsize=4)
def load_cve_database(custom_path: str | None = None) -> tuple[list[ServiceAdvisory], dict[tuple[str, str], list[PackageAdvisory]]]:
    """Load the structured JSON CVE database into memory (cached)."""
    target = Path(custom_path) if custom_path else DATA_FILE
    raw = json.loads(target.read_text(encoding="utf-8"))

    services: list[ServiceAdvisory] = []
    for item in raw.get("network_services", []):
        cvss = float(item["cvss"])
        sev_str = str(item.get("severity", "")).upper()
        sev = Severity(sev_str) if sev_str in Severity.__members__ else severity_from_cvss(cvss)
        services.append(
            ServiceAdvisory(
                product=str(item["product"]),
                introduced=str(item["introduced"]) if item.get("introduced") else None,
                fixed=str(item["fixed"]),
                cve=str(item["cve"]),
                cvss=cvss,
                severity=sev,
                title=str(item["title"]),
                remediation=str(item["remediation"]),
            )
        )

    packages: dict[tuple[str, str], list[PackageAdvisory]] = {}
    for item in raw.get("packages", []):
        eco = str(item["ecosystem"])
        pkg = str(item["package"]).lower()
        adv = PackageAdvisory(
            ecosystem=eco,
            package=pkg,
            introduced=str(item["introduced"]) if item.get("introduced") else None,
            fixed=str(item["fixed"]),
            cve=str(item["cve"]),
            cvss=float(item["cvss"]),
            summary=str(item["summary"]),
        )
        packages.setdefault((eco, pkg), []).append(adv)

    return services, packages


def get_database_stats(custom_path: str | None = None) -> dict[str, int]:
    services, packages = load_cve_database(custom_path)
    pkg_adv_count = sum(len(v) for v in packages.values())
    unique_cves = {s.cve for s in services} | {a.cve for advs in packages.values() for a in advs}
    unique_products = {s.product.lower() for s in services} | {k[1] for k in packages}
    return {
        "service_signatures": len(services),
        "package_signatures": pkg_adv_count,
        "total_signatures": len(services) + pkg_adv_count,
        "unique_cves": len(unique_cves),
        "covered_products": len(unique_products),
        "nvd_cpe_mappings": len(CPE_PRODUCT_MAP),
    }


def match_offline_service_cves(product: str, version: str) -> list[ServiceAdvisory]:
    """Match a fingerprinted `(product, version)` against the local JSON CVE database."""
    if not product or not version:
        return []
    services, _ = load_cve_database()
    prod_low = product.lower()
    matched: list[ServiceAdvisory] = []
    seen: set[str] = set()
    for adv in services:
        if adv.product.lower() == prod_low and is_version_affected(version, adv.introduced, adv.fixed):
            if adv.cve not in seen:
                seen.add(adv.cve)
                matched.append(adv)
    return matched


def _read_nvd_cache() -> dict[str, Any]:
    try:
        if CACHE_FILE.exists():
            data = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _write_nvd_cache(cache: dict[str, Any]) -> None:
    try:
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        CACHE_FILE.write_text(json.dumps(cache), encoding="utf-8")
    except OSError:
        pass


def query_nvd_cpe_live(
    product: str,
    version: str,
    timeout: float = 4.5,
    warnings_out: list[str] | None = None,
) -> list[ServiceAdvisory]:
    """Query the live NIST NVD REST API v2.0 (250,000+ CVEs) by CPE 2.3 for `(product, version)`."""
    if not product or not version:
        return []

    cpe_tuple = CPE_PRODUCT_MAP.get(product.lower())
    if cpe_tuple is None:
        return []

    part, vendor, cpe_prod = cpe_tuple
    clean_ver = version.strip().split()[0]
    cpe_uri = f"cpe:2.3:{part}:{vendor}:{cpe_prod}:{clean_ver}:*:*:*:*:*:*:*"

    now = time.time()
    cache = _read_nvd_cache()
    cached_entry = cache.get(cpe_uri)
    if isinstance(cached_entry, dict) and (now - float(cached_entry.get("ts", 0))) < CACHE_TTL_SECONDS:
        raw_items = cached_entry.get("items", [])
    else:
        url = (
            "https://services.nvd.nist.gov/rest/json/cves/2.0?"
            + urllib.parse.urlencode({"cpeName": cpe_uri, "resultsPerPage": 25})
        )
        req = urllib.request.Request(url, headers={"User-Agent": "AegisScan-CVE-Engine/1.1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            if warnings_out is not None:
                msg = (
                    f"Live NIST NVD API query for `{product} {version}` unavailable ({exc}); "
                    "using built-in offline CVE database."
                )
                if msg not in warnings_out:
                    warnings_out.append(msg)
            return []

        raw_items = []
        for vuln_wrap in payload.get("vulnerabilities", []):
            cve_obj = vuln_wrap.get("cve", {}) if isinstance(vuln_wrap, dict) else {}
            cve_id = str(cve_obj.get("id", ""))
            if not cve_id.startswith("CVE-"):
                continue

            desc_list = cve_obj.get("descriptions", [])
            desc_en = next(
                (str(d.get("value", "")) for d in desc_list if isinstance(d, dict) and d.get("lang") == "en"),
                f"NIST NVD vulnerability {cve_id} affecting {product} {version}.",
            )

            cvss_val = 7.5
            metrics = cve_obj.get("metrics", {})
            if isinstance(metrics, dict):
                for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    m_list = metrics.get(metric_key)
                    if isinstance(m_list, list) and m_list and isinstance(m_list[0], dict):
                        cvss_data = m_list[0].get("cvssData", {})
                        if isinstance(cvss_data, dict) and cvss_data.get("baseScore") is not None:
                            cvss_val = float(cvss_data["baseScore"])
                            break

            raw_items.append({"cve": cve_id, "cvss": cvss_val, "desc": desc_en[:240]})

        cache[cpe_uri] = {"ts": now, "items": raw_items}
        _write_nvd_cache(cache)

    advisories: list[ServiceAdvisory] = []
    for it in raw_items[:12]:
        if not isinstance(it, dict):
            continue
        score = float(it.get("cvss", 7.5))
        cve_id = str(it.get("cve", ""))
        desc = str(it.get("desc", ""))
        advisories.append(
            ServiceAdvisory(
                product=product,
                introduced=None,
                fixed="latest-patched",
                cve=cve_id,
                cvss=score,
                severity=severity_from_cvss(score),
                title=f"{product} {version} affected by {cve_id} (NIST NVD): {desc[:95]}",
                remediation=(
                    f"1. Upgrade `{product}` from `{version}` to the latest vendor-patched release addressing `{cve_id}`.\n"
                    f"2. Review official advisory details at https://nvd.nist.gov/vuln/detail/{cve_id} and restrict network access."
                ),
            )
        )
    return advisories
