"""CISA KEV (Known Exploited Vulnerabilities) & FIRST EPSS risk prioritization engine."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from functools import lru_cache
from pathlib import Path
from typing import Any

from aegisscan.cve_intel import resolve_data_file
from aegisscan.models import Finding

EPSS_LIVE_CACHE_FILE = Path.home() / ".aegisscan" / "epss_live_cache.json"
EPSS_CACHE_TTL_SECONDS = 86400  # 24 hours


def _read_json_dict(path: Path) -> dict[str, Any]:
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except (OSError, json.JSONDecodeError):
        pass
    return {}


@lru_cache(maxsize=4)
def load_kev_catalog(custom_path: str | None = None) -> tuple[dict[str, dict[str, str]], dict[str, str]]:
    """Load local `kev.json` catalog (populated by `aegisscan update-db`)."""
    path = Path(custom_path) if custom_path else resolve_data_file("kev.json")
    raw = _read_json_dict(path)
    cves_raw = raw.get("cves", {})
    cves: dict[str, dict[str, str]] = {}
    if isinstance(cves_raw, dict):
        for k, v in cves_raw.items():
            if isinstance(v, dict):
                cves[str(k).upper()] = {str(ek): str(ev) for ek, ev in v.items()}
    meta = {
        "catalog_version": str(raw.get("catalog_version") or ""),
        "generated_at": str(raw.get("generated_at") or ""),
        "path": str(path) if path.exists() else "",
    }
    return cves, meta


@lru_cache(maxsize=4)
def load_epss_scores(custom_path: str | None = None) -> tuple[dict[str, tuple[float, float]], dict[str, str]]:
    """Load local `epss.json` score map (populated by `aegisscan update-db`)."""
    path = Path(custom_path) if custom_path else resolve_data_file("epss.json")
    raw = _read_json_dict(path)
    scores_raw = raw.get("scores", {})
    scores: dict[str, tuple[float, float]] = {}
    if isinstance(scores_raw, dict):
        for k, v in scores_raw.items():
            if isinstance(v, list) and len(v) >= 2:
                try:
                    scores[str(k).upper()] = (float(v[0]), float(v[1]))
                except (TypeError, ValueError):
                    continue
    meta = {
        "model_version": str(raw.get("model_version") or ""),
        "score_date": str(raw.get("score_date") or ""),
        "generated_at": str(raw.get("generated_at") or ""),
        "path": str(path) if path.exists() else "",
    }
    return scores, meta


def clear_threat_intel_caches() -> None:
    load_kev_catalog.cache_clear()
    load_epss_scores.cache_clear()


def get_threat_intel_stats() -> dict[str, Any]:
    kev_map, kev_meta = load_kev_catalog()
    epss_map, epss_meta = load_epss_scores()
    return {
        "kev_count": len(kev_map),
        "kev_version": kev_meta["catalog_version"],
        "kev_updated": kev_meta["generated_at"],
        "epss_count": len(epss_map),
        "epss_model": epss_meta["model_version"],
        "epss_updated": epss_meta["generated_at"],
    }


def query_epss_live(
    cves: list[str],
    timeout: float = 4.0,
    warnings_out: list[str] | None = None,
) -> dict[str, tuple[float, float]]:
    """Query the public FIRST EPSS REST API for a batch of CVE IDs with 24h local caching."""
    unique_cves = sorted({c.upper() for c in cves if c.upper().startswith("CVE-")})
    if not unique_cves:
        return {}

    now = time.time()
    cache = _read_json_dict(EPSS_LIVE_CACHE_FILE)
    resolved: dict[str, tuple[float, float]] = {}
    missing: list[str] = []

    for cve_id in unique_cves:
        entry = cache.get(cve_id)
        if isinstance(entry, dict) and (now - float(entry.get("ts", 0))) < EPSS_CACHE_TTL_SECONDS:
            try:
                resolved[cve_id] = (float(entry["epss"]), float(entry["pct"]))
                continue
            except (KeyError, TypeError, ValueError):
                pass
        missing.append(cve_id)

    if missing:
        # Query in chunks of 40 CVEs to keep URL length safe
        for idx in range(0, len(missing), 40):
            chunk = missing[idx : idx + 40]
            url = "https://api.first.org/data/v1/epss?" + urllib.parse.urlencode({"cve": ",".join(chunk)})
            req = urllib.request.Request(url, headers={"User-Agent": "AegisScan-ThreatIntel/1.2"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                if warnings_out is not None:
                    msg = f"Live FIRST EPSS API unavailable ({exc}); run `aegisscan update-db` for offline KEV/EPSS enrichment."
                    if msg not in warnings_out:
                        warnings_out.append(msg)
                break

            for row in payload.get("data", []):
                if not isinstance(row, dict):
                    continue
                cid = str(row.get("cve", "")).upper()
                try:
                    ep = float(row["epss"])
                    pct = float(row["percentile"])
                except (KeyError, TypeError, ValueError):
                    continue
                resolved[cid] = (ep, pct)
                cache[cid] = {"ts": now, "epss": ep, "pct": pct}

        try:
            EPSS_LIVE_CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
            EPSS_LIVE_CACHE_FILE.write_text(json.dumps(cache), encoding="utf-8")
        except OSError:
            pass

    return resolved


def enrich_findings_with_threat_intel(
    findings: list[Finding],
    *,
    offline: bool = False,
    warnings_out: list[str] | None = None,
    kev_path: str | None = None,
    epss_path: str | None = None,
) -> None:
    """Attach CISA KEV status and FIRST EPSS exploitation probability to CVE findings in-place."""
    if not findings:
        return

    kev_map, _ = load_kev_catalog(kev_path)
    epss_map, _ = load_epss_scores(epss_path)

    missing_epss: list[str] = []
    for f in findings:
        cve_id = f.cve.strip().upper()
        if not cve_id.startswith("CVE-"):
            continue

        kev_entry = kev_map.get(cve_id)
        if kev_entry is not None:
            f.kev = True
            f.kev_date_added = kev_entry.get("date_added", "")
            f.kev_ransomware = kev_entry.get("ransomware", "")

        ep_tuple = epss_map.get(cve_id)
        if ep_tuple is not None:
            f.epss = round(ep_tuple[0], 5)
            f.epss_percentile = round(ep_tuple[1], 5)
        elif not offline:
            missing_epss.append(cve_id)

    if missing_epss and not offline:
        live_epss = query_epss_live(missing_epss, warnings_out=warnings_out)
        for f in findings:
            cve_id = f.cve.strip().upper()
            if f.epss is None and cve_id in live_epss:
                f.epss = round(live_epss[cve_id][0], 5)
                f.epss_percentile = round(live_epss[cve_id][1], 5)


def finding_priority_key(f: Finding) -> tuple[int, int, float, float, str, int, str]:
    """Risk-first sort key: CISA KEV first, then Severity, then EPSS, then CVSS, then location."""
    return (
        0 if f.kev else 1,
        -f.severity.rank,
        -(f.epss if f.epss is not None else -1.0),
        -(f.cvss if f.cvss is not None else -1.0),
        f.file_path,
        f.line,
        f.rule_id,
    )
