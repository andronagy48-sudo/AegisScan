"""Network service fingerprinting & CVE recall benchmark for AegisScan with optional Nmap comparison."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aegisscan.engines.netscan_engine import scan_network_targets  # noqa: E402


@dataclass(slots=True)
class TargetSpec:
    port: int
    image: str
    expected_service: str
    expected_product: str
    expected_version: str | None
    must_detect_cves: list[str]
    notes: str = ""


@dataclass(slots=True)
class PortResult:
    port: int
    image: str
    open_detected: bool
    detected_service: str
    detected_product: str
    detected_version: str
    product_matched: bool
    version_matched: bool | None
    cves_detected: list[str] = field(default_factory=list)
    must_cves_matched: list[str] = field(default_factory=list)
    must_cves_missed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "image": self.image,
            "open_detected": self.open_detected,
            "detected_service": self.detected_service,
            "detected_product": self.detected_product,
            "detected_version": self.detected_version,
            "product_matched": self.product_matched,
            "version_matched": self.version_matched,
            "cves_detected": self.cves_detected,
            "must_cves_matched": self.must_cves_matched,
            "must_cves_missed": self.must_cves_missed,
        }


def load_ground_truth(path: Path) -> tuple[str, list[TargetSpec]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    host = str(raw.get("host", "127.0.0.1"))
    targets = [
        TargetSpec(
            port=int(t["port"]),
            image=str(t["image"]),
            expected_service=str(t["expected_service"]),
            expected_product=str(t["expected_product"]),
            expected_version=(str(t["expected_version"]) if t.get("expected_version") is not None else None),
            must_detect_cves=[str(c) for c in t.get("must_detect_cves", [])],
            notes=str(t.get("notes", "")),
        )
        for t in raw.get("targets", [])
    ]
    return host, targets


def _split_product_version(version_field: str) -> tuple[str, str]:
    text = version_field.strip()
    if not text:
        return "", ""
    parts = text.rsplit(" ", 1)
    if len(parts) == 2 and any(ch.isdigit() for ch in parts[1]):
        return parts[0].strip(), parts[1].strip()
    return text, ""


def _product_matches(expected: str, detected: str) -> bool:
    exp = expected.strip().lower()
    det = detected.strip().lower()
    if not det:
        return False
    if exp == det or exp in det or det in exp:
        return True
    # Common Nmap vs AegisScan naming equivalence (e.g., "Apache httpd" vs "Apache httpd", "PostgreSQL DB" vs "PostgreSQL")
    exp_tokens = set(exp.split())
    det_tokens = set(det.split())
    return bool(exp_tokens & det_tokens - {"server", "db", "http"})


def _summarize_pass(
    label: str,
    targets: list[TargetSpec],
    port_results: list[PortResult],
    duration_seconds: float,
) -> dict[str, Any]:
    total = len(targets)
    open_count = sum(1 for r in port_results if r.open_detected)
    prod_hits = sum(1 for r in port_results if r.product_matched)

    ver_targets = [r for r in port_results if r.version_matched is not None]
    ver_hits = sum(1 for r in ver_targets if r.version_matched is True)

    must_total = sum(len(t.must_detect_cves) for t in targets)
    must_hits = sum(len(r.must_cves_matched) for r in port_results)

    return {
        "label": label,
        "duration_seconds": round(duration_seconds, 3),
        "targets_total": total,
        "ports_open_detected": open_count,
        "service_detection_hits": prod_hits,
        "service_detection_rate": round(prod_hits / total, 4) if total else 0.0,
        "version_targets_total": len(ver_targets),
        "exact_version_hits": ver_hits,
        "exact_version_accuracy": round(ver_hits / len(ver_targets), 4) if ver_targets else 0.0,
        "must_detect_cves_total": must_total,
        "must_detect_cves_hits": must_hits,
        "must_detect_cve_recall": round(must_hits / must_total, 4) if must_total else 0.0,
        "per_port": [r.to_dict() for r in port_results],
    }


def run_aegisscan_pass(
    host: str,
    targets: list[TargetSpec],
    timeout: float,
    offline: bool,
) -> dict[str, Any]:
    ports = [t.port for t in targets]
    report = scan_network_targets(host, ports=ports, timeout=timeout, offline=offline)

    open_by_port: dict[int, dict[str, Any]] = {}
    for prof in report.host_profiles:
        if prof.get("ip") == host:
            for svc in prof.get("open_services", []):
                open_by_port[int(svc["port"])] = svc

    cves_by_port: dict[int, set[str]] = {t.port: set() for t in targets}
    for f in report.findings:
        if f.cve and f.line in cves_by_port:
            cves_by_port[f.line].add(f.cve)

    results: list[PortResult] = []
    for t in targets:
        svc_entry = open_by_port.get(t.port)
        if svc_entry is None:
            results.append(
                PortResult(
                    port=t.port,
                    image=t.image,
                    open_detected=False,
                    detected_service="",
                    detected_product="",
                    detected_version="",
                    product_matched=False,
                    version_matched=(False if t.expected_version is not None else None),
                    must_cves_missed=list(t.must_detect_cves),
                )
            )
            continue

        det_svc = str(svc_entry.get("service", ""))
        det_prod, det_ver = _split_product_version(str(svc_entry.get("version", "")))
        prod_ok = _product_matches(t.expected_product, det_prod)
        ver_ok: bool | None = None
        if t.expected_version is not None:
            ver_ok = det_ver == t.expected_version

        det_cves = sorted(cves_by_port.get(t.port, set()))
        matched_cves = [c for c in t.must_detect_cves if c in det_cves]
        missed_cves = [c for c in t.must_detect_cves if c not in det_cves]

        results.append(
            PortResult(
                port=t.port,
                image=t.image,
                open_detected=True,
                detected_service=det_svc,
                detected_product=det_prod,
                detected_version=det_ver,
                product_matched=prod_ok,
                version_matched=ver_ok,
                cves_detected=det_cves,
                must_cves_matched=matched_cves,
                must_cves_missed=missed_cves,
            )
        )

    label = "AegisScan (offline)" if offline else "AegisScan (online NVD)"
    return _summarize_pass(label, targets, results, report.duration_seconds)


def run_nmap_comparison(host: str, targets: list[TargetSpec]) -> tuple[str | None, dict[str, Any] | None]:
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return None, None

    ver_proc = subprocess.run([nmap_bin, "--version"], capture_output=True, text=True, check=False)
    ver_line = (ver_proc.stdout or ver_proc.stderr).splitlines()[0].strip() if (ver_proc.stdout or ver_proc.stderr) else "nmap"

    ports_csv = ",".join(str(t.port) for t in targets)
    cmd = [nmap_bin, "-sV", "-Pn", "-p", ports_csv, "-oX", "-", host]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if not proc.stdout.strip():
        return ver_line, None

    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError:
        return ver_line, None

    duration = 0.0
    finished = root.find("./runstats/finished")
    if finished is not None and finished.get("elapsed"):
        try:
            duration = float(finished.get("elapsed", "0"))
        except ValueError:
            duration = 0.0

    nmap_ports: dict[int, tuple[bool, str, str, str]] = {}
    for port_el in root.findall(".//port"):
        port_id = int(port_el.get("portid", "0"))
        state_el = port_el.find("state")
        is_open = state_el is not None and state_el.get("state") == "open"
        svc_el = port_el.find("service")
        svc_name = svc_el.get("name", "") if svc_el is not None else ""
        product = svc_el.get("product", "") if svc_el is not None else ""
        version = svc_el.get("version", "") if svc_el is not None else ""
        nmap_ports[port_id] = (is_open, svc_name, product, version)

    results: list[PortResult] = []
    for t in targets:
        is_open, svc_name, product, version = nmap_ports.get(t.port, (False, "", "", ""))
        prod_ok = is_open and _product_matches(t.expected_product, product or svc_name)
        ver_ok: bool | None = None
        if t.expected_version is not None:
            ver_ok = is_open and (version == t.expected_version or version.startswith(t.expected_version))
        results.append(
            PortResult(
                port=t.port,
                image=t.image,
                open_detected=is_open,
                detected_service=svc_name,
                detected_product=product,
                detected_version=version,
                product_matched=prod_ok,
                version_matched=ver_ok,
                must_cves_missed=list(t.must_detect_cves),
            )
        )

    summary = _summarize_pass(f"Nmap ({ver_line})", targets, results, duration)
    summary["must_detect_cve_recall"] = None  # Standard `nmap -sV` does not perform CVE lookup
    return ver_line, summary


def _fmt_pct(val: float | None) -> str:
    if val is None:
        return "N/A"
    return f"{val * 100:.1f}%"


def render_markdown(
    host: str,
    targets: list[TargetSpec],
    passes: list[dict[str, Any]],
) -> str:
    lines: list[str] = [
        "# AegisScan Network Fingerprinting & CVE Benchmark Results",
        "",
        f"- **Generated:** {datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"- **Target Host:** `{host}` ({len(targets)} pinned container services)",
        "",
        "## Summary Comparison",
        "",
        "| Tool / Mode | Open Ports | Service Detection | Exact Version Accuracy | Must-Detect CVE Recall | Duration |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for p in passes:
        open_str = f"{p['ports_open_detected']}/{p['targets_total']}"
        svc_str = f"{p['service_detection_hits']}/{p['targets_total']} ({_fmt_pct(p['service_detection_rate'])})"
        ver_str = f"{p['exact_version_hits']}/{p['version_targets_total']} ({_fmt_pct(p['exact_version_accuracy'])})"
        cve_recall = p["must_detect_cve_recall"]
        cve_str = (
            "N/A"
            if cve_recall is None
            else f"{p['must_detect_cves_hits']}/{p['must_detect_cves_total']} ({_fmt_pct(cve_recall)})"
        )
        lines.append(
            f"| {p['label']} | {open_str} | {svc_str} | {ver_str} | {cve_str} | {p['duration_seconds']:.2f}s |"
        )

    primary = passes[0]
    lines.extend(
        [
            "",
            f"## Per-Port Breakdown ({primary['label']})",
            "",
            "| Port | Image | Expected Product / Version | Detected Product / Version | Product Match | Version Match | Must-Detect CVEs |",
            "| ---: | --- | --- | --- | --- | --- | --- |",
        ]
    )
    gt_by_port = {t.port: t for t in targets}
    for r in primary["per_port"]:
        gt = gt_by_port[r["port"]]
        exp_str = f"{gt.expected_product} {gt.expected_version or '(none)'}"
        det_str = (
            f"{r['detected_product'] or r['detected_service'] or '(closed)'} {r['detected_version']}".strip()
            if r["open_detected"]
            else "(closed/unreachable)"
        )
        ver_match_str = "N/A" if r["version_matched"] is None else ("YES" if r["version_matched"] else "NO")
        prod_match_str = "YES" if r["product_matched"] else "NO"
        if gt.must_detect_cves:
            cve_cell = f"{len(r['must_cves_matched'])}/{len(gt.must_detect_cves)}"
            if r["must_cves_missed"]:
                cve_cell += f" (missed: {', '.join(r['must_cves_missed'])})"
        else:
            cve_cell = "N/A"
        lines.append(
            f"| {r['port']} | `{r['image']}` | {exp_str} | {det_str} | {prod_match_str} | {ver_match_str} | {cve_cell} |"
        )

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AegisScan network fingerprinting & CVE benchmark.")
    parser.add_argument(
        "--ground-truth",
        type=Path,
        default=Path(__file__).resolve().parent / "ground_truth.json",
        help="Path to ground_truth.json.",
    )
    parser.add_argument("--host", type=str, default=None, help="Override target host (default from ground_truth.json).")
    parser.add_argument("--timeout", type=float, default=2.5, help="Per-port TCP probe timeout in seconds.")
    parser.add_argument("--online", action="store_true", help="Also run an online NVD pass (offline=False).")
    parser.add_argument("--no-nmap", action="store_true", help="Skip optional nmap -sV comparison.")
    parser.add_argument("--markdown", type=Path, default=None, help="Write Markdown summary to FILE.")
    parser.add_argument("--json", type=Path, default=None, help="Write JSON results to FILE.")
    args = parser.parse_args(argv)

    gt_host, targets = load_ground_truth(args.ground_truth)
    host = args.host or gt_host

    passes: list[dict[str, Any]] = [
        run_aegisscan_pass(host, targets, timeout=args.timeout, offline=True),
    ]
    if args.online:
        passes.append(run_aegisscan_pass(host, targets, timeout=args.timeout, offline=False))

    nmap_version: str | None = None
    if not args.no_nmap:
        nmap_version, nmap_pass = run_nmap_comparison(host, targets)
        if nmap_pass is not None:
            passes.append(nmap_pass)

    md = render_markdown(host, targets, passes)
    print(md)

    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(md, encoding="utf-8")

    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host": host,
            "nmap_version": nmap_version,
            "passes": passes,
        }
        args.json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
