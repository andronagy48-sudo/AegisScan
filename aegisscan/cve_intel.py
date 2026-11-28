"""Hybrid CVE Intelligence Engine: bundled JSON CVE database + live NIST NVD v2.0 CPE API + disk cache.

The bundled database ships in `aegisscan/data/cve_database.json`. Users can refresh it from the official
sources (NIST NVD, OSV.dev, CISA KEV, FIRST EPSS) with `aegisscan update-db`, which writes to
`~/.aegisscan/data/`. At load time the newest copy (by `generated_at`) wins.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from aegisscan.models import Severity
from aegisscan.versioning import is_version_in_range, is_version_listed

PACKAGE_DATA_DIR = Path(__file__).resolve().parent / "data"
USER_DATA_DIR = Path.home() / ".aegisscan" / "data"
DATA_FILE = PACKAGE_DATA_DIR / "cve_database.json"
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


@dataclass(frozen=True, slots=True)
class AffectedRange:
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    introduced_exclusive: bool = False

    def contains(self, version: str) -> bool:
        return is_version_in_range(version, self.introduced, self.fixed, self.last_affected, self.introduced_exclusive)


def _matches(version: str, ranges: tuple[AffectedRange, ...], versions: tuple[str, ...]) -> bool:
    if versions and is_version_listed(version, list(versions)):
        return True
    return any(r.contains(version) for r in ranges)


def _fix_label(ranges: tuple[AffectedRange, ...], version: str | None = None) -> str:
    """Human-readable fixed version: the fix of the range containing `version`, else the highest fix."""
    if version is not None:
        for r in ranges:
            if r.contains(version) and r.fixed:
                return r.fixed
    fixes = [r.fixed for r in ranges if r.fixed]
    return fixes[-1] if fixes else "a vendor-patched release"


@dataclass(slots=True)
class ServiceAdvisory:
    product: str
    cve: str
    cvss: float
    severity: Severity
    title: str
    remediation: str
    ranges: tuple[AffectedRange, ...] = ()
    versions: tuple[str, ...] = ()
    source: str = "curated"

    @property
    def fixed(self) -> str:
        return _fix_label(self.ranges)

    def fixed_for(self, version: str) -> str:
        return _fix_label(self.ranges, version)

    def matches(self, version: str) -> bool:
        return _matches(version, self.ranges, self.versions)


@dataclass(slots=True)
class PackageAdvisory:
    ecosystem: str
    package: str
    cve: str
    cvss: float
    summary: str
    ranges: tuple[AffectedRange, ...] = ()
    versions: tuple[str, ...] = ()
    severity: Severity | None = None
    source: str = "curated"
    aliases: tuple[str, ...] = field(default=())

    @property
    def fixed(self) -> str:
        return _fix_label(self.ranges)

    def fixed_for(self, version: str) -> str:
        return _fix_label(self.ranges, version)

    def matches(self, version: str) -> bool:
        return _matches(version, self.ranges, self.versions)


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


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _parse_ranges(item: dict[str, Any]) -> tuple[AffectedRange, ...]:
    """Read schema v2 `ranges` or legacy v1 top-level `introduced` / `fixed` fields."""
    raw_ranges = item.get("ranges")
    out: list[AffectedRange] = []
    if isinstance(raw_ranges, list):
        for r in raw_ranges:
            if not isinstance(r, dict):
                continue
            out.append(
                AffectedRange(
                    introduced=_opt_str(r.get("introduced")),
                    fixed=_opt_str(r.get("fixed")),
                    last_affected=_opt_str(r.get("last_affected")),
                    introduced_exclusive=bool(r.get("introduced_exclusive", False)),
                )
            )
    elif item.get("fixed") or item.get("last_affected"):
        out.append(
            AffectedRange(
                introduced=_opt_str(item.get("introduced")),
                fixed=_opt_str(item.get("fixed")),
                last_affected=_opt_str(item.get("last_affected")),
            )
        )
    return tuple(out)


def _parse_severity(raw: Any, cvss: float | None) -> Severity:
    sev_str = str(raw or "").upper()
    if sev_str == "MODERATE":
        sev_str = "MEDIUM"
    return Severity(sev_str) if sev_str in Severity.__members__ else severity_from_cvss(cvss)


def _opt_float(value: Any) -> float | None:
    try:
        return None if value is None else float(value)
    except (TypeError, ValueError):
        return None


def _default_service_remediation(product: str, cve: str, ranges: tuple[AffectedRange, ...]) -> str:
    return (
        f"1. Upgrade `{product}` to `{_fix_label(ranges)}` or newer (vendor or distribution security update) to remediate `{cve}`.\n"
        f"2. Until patched, restrict network access to the service and review https://nvd.nist.gov/vuln/detail/{cve}."
    )


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def resolve_data_file(name: str) -> Path:
    """Return the newest available copy of a data file (user refresh in ~/.aegisscan/data vs bundled)."""
    bundled = PACKAGE_DATA_DIR / name
    user = USER_DATA_DIR / name
    if not user.exists():
        return bundled
    if not bundled.exists():
        return user
    user_data = _read_json(user)
    if user_data is None:
        return bundled
    bundled_data = _read_json(bundled) or {}
    user_ts = str(user_data.get("generated_at") or "")
    bundled_ts = str(bundled_data.get("generated_at") or "")
    return user if user_ts and user_ts >= bundled_ts else bundled


@lru_cache(maxsize=4)
def _load_raw_database(custom_path: str | None = None) -> dict[str, Any]:
    target = Path(custom_path) if custom_path else resolve_data_file("cve_database.json")
    return json.loads(target.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


@lru_cache(maxsize=4)
def load_cve_database(custom_path: str | None = None) -> tuple[list[ServiceAdvisory], dict[tuple[str, str], list[PackageAdvisory]]]:
    """Load the structured JSON CVE database (schema v1 or v2) into memory (cached)."""
    raw = _load_raw_database(custom_path)

    services: list[ServiceAdvisory] = []
    for item in raw.get("network_services", []):
        if not isinstance(item, dict) or not item.get("cve") or not item.get("product"):
            continue
        cvss = _opt_float(item.get("cvss"))
        ranges = _parse_ranges(item)
        versions = tuple(str(v) for v in item.get("versions", []) if v)
        if not ranges and not versions:
            continue
        product = str(item["product"])
        cve = str(item["cve"])
        services.append(
            ServiceAdvisory(
                product=product,
                cve=cve,
                cvss=cvss if cvss is not None else 0.0,
                severity=_parse_severity(item.get("severity"), cvss),
                title=str(item.get("title") or f"{product} vulnerability {cve}"),
                remediation=str(item.get("remediation") or _default_service_remediation(product, cve, ranges)),
                ranges=ranges,
                versions=versions,
                source=str(item.get("source") or "curated"),
            )
        )

    packages: dict[tuple[str, str], list[PackageAdvisory]] = {}
    for item in raw.get("packages", []):
        if not isinstance(item, dict) or not item.get("package") or not item.get("ecosystem"):
            continue
        eco = str(item["ecosystem"])
        pkg = str(item["package"]).lower()
        cvss = _opt_float(item.get("cvss"))
        ranges = _parse_ranges(item)
        versions = tuple(str(v) for v in item.get("versions", []) if v)
        if not ranges and not versions:
            continue
        cve = str(item.get("cve") or item.get("osv_id") or "")
        adv = PackageAdvisory(
            ecosystem=eco,
            package=pkg,
            cve=cve,
            cvss=cvss if cvss is not None else 0.0,
            summary=str(item.get("summary") or f"Known vulnerability {cve} in {pkg}."),
            ranges=ranges,
            versions=versions,
            severity=_parse_severity(item.get("severity"), cvss) if (item.get("severity") or cvss is not None) else None,
            source=str(item.get("source") or "curated"),
            aliases=tuple(str(a) for a in item.get("aliases", []) if a),
        )
        packages.setdefault((eco, pkg), []).append(adv)

    return services, packages


def clear_caches() -> None:
    """Drop in-memory database caches (call after `aegisscan update-db`)."""
    _load_raw_database.cache_clear()
    load_cve_database.cache_clear()


def get_database_metadata(custom_path: str | None = None) -> dict[str, str]:
    raw = _load_raw_database(custom_path)
    provenance = str(raw.get("provenance") or "curated")
    return {
        "schema_version": str(raw.get("schema_version") or "1"),
        "generated_at": str(raw.get("generated_at") or ""),
        "provenance": provenance,
        "path": str(Path(custom_path) if custom_path else resolve_data_file("cve_database.json")),
    }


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
        if adv.product.lower() == prod_low and adv.cve not in seen and adv.matches(version):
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
    """Query the live NIST NVD REST API v2.0 by exact CPE 2.3 name for `(product, version)`."""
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
            + urllib.parse.urlencode({"cpeName": cpe_uri, "resultsPerPage": 50})
        )
        req = urllib.request.Request(url, headers={"User-Agent": "AegisScan-CVE-Engine/1.2"})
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
            if not cve_id.startswith("CVE-") or str(cve_obj.get("vulnStatus", "")).lower() == "rejected":
                continue

            desc_list = cve_obj.get("descriptions", [])
            desc_en = next(
                (str(d.get("value", "")) for d in desc_list if isinstance(d, dict) and d.get("lang") == "en"),
                f"NIST NVD vulnerability {cve_id} affecting {product} {version}.",
            )

            cvss_val: float | None = None
            metrics = cve_obj.get("metrics", {})
            if isinstance(metrics, dict):
                for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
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
    for it in raw_items[:25]:
        if not isinstance(it, dict):
            continue
        score = _opt_float(it.get("cvss"))
        cve_id = str(it.get("cve", ""))
        desc = str(it.get("desc", ""))
        advisories.append(
            ServiceAdvisory(
                product=product,
                cve=cve_id,
                cvss=score if score is not None else 0.0,
                severity=severity_from_cvss(score),
                title=f"{product} {version} affected by {cve_id} (NIST NVD): {desc[:95]}",
                remediation=(
                    f"1. Upgrade `{product}` from `{version}` to the latest vendor-patched release addressing `{cve_id}`.\n"
                    f"2. Review official advisory details at https://nvd.nist.gov/vuln/detail/{cve_id} and restrict network access."
                ),
                source="nvd-live",
            )
        )
    return advisories
