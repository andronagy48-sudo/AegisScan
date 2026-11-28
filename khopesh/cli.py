"""Command-line interface for Khopesh."""

from __future__ import annotations

import argparse
import os
import sys
import urllib.error
from pathlib import Path

from khopesh import __version__
from khopesh.cve_intel import USER_DATA_DIR, clear_caches, get_database_metadata, get_database_stats
from khopesh.engines.headers_engine import audit_url_headers
from khopesh.engines.local_net_engine import audit_local_host
from khopesh.engines.netscan_engine import (
    MAX_HOSTS_PER_SCAN,
    is_network_target,
    parse_ports,
    scan_network_targets,
)
from khopesh.engines.sca_engine import DependencyRef
from khopesh.intel_updater import run_update
from khopesh.models import EngineCategory, ScanReport, Severity
from khopesh.orchestrator import collect_project_dependencies, run_scan
from khopesh.reporters.html_reporter import to_html_dashboard
from khopesh.reporters.sarif_reporter import to_sarif_json
from khopesh.reporters.sbom_reporter import to_cyclonedx_json
from khopesh.reporters.text_reporter import (
    format_terminal_summary,
    to_json_report,
    to_markdown_report,
)
from khopesh.suppression import apply_baseline
from khopesh.threat_intel import clear_threat_intel_caches, get_threat_intel_stats


def _parse_engines(raw: str) -> set[EngineCategory]:
    selected: set[EngineCategory] = set()
    for part in raw.split(","):
        key = part.strip().upper()
        if not key:
            continue
        try:
            selected.add(EngineCategory(key))
        except ValueError as exc:
            valid = ", ".join(e.value.lower() for e in EngineCategory)
            raise argparse.ArgumentTypeError(f"Unknown engine '{part}'. Choose from: {valid}") from exc
    return selected


def _add_report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--html", metavar="FILE", help="Write interactive HTML dashboard report to FILE")
    p.add_argument("--sarif", metavar="FILE", help="Write SARIF v2.1.0 report to FILE (for GitHub Code Scanning)")
    p.add_argument("--json", metavar="FILE", help="Write structured JSON report to FILE")
    p.add_argument("--md", metavar="FILE", help="Write Markdown report to FILE")
    p.add_argument(
        "--baseline",
        metavar="FILE",
        default=None,
        help="Path to a previous Khopesh JSON report; only report new findings not in the baseline",
    )
    p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="none",
        help="Exit with code 1 if any finding meets or exceeds this severity (useful for CI/CD gates)",
    )
    p.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")


def _emit_report_and_gate(
    report: ScanReport,
    args: argparse.Namespace,
    *,
    apply_post_baseline: bool = False,
) -> int:
    if apply_post_baseline and getattr(args, "baseline", None):
        bpath = Path(args.baseline)
        if not bpath.is_file():
            print(f"Error: baseline file does not exist: {bpath}", file=sys.stderr)
            return 2
        try:
            kept, filtered = apply_baseline(report.findings, bpath)
        except (OSError, ValueError) as exc:
            print(f"Error: failed to read baseline '{bpath}': {exc}", file=sys.stderr)
            return 2
        report.findings = kept
        report.baseline_filtered_count = filtered

    print(format_terminal_summary(report, color=not args.no_color))

    if args.html:
        Path(args.html).write_text(to_html_dashboard(report), encoding="utf-8")
        print(f"[+] HTML dashboard saved to: {args.html}")
    if args.sarif:
        Path(args.sarif).write_text(to_sarif_json(report), encoding="utf-8")
        print(f"[+] SARIF v2.1.0 report saved to: {args.sarif}")
    if args.json:
        Path(args.json).write_text(to_json_report(report), encoding="utf-8")
        print(f"[+] JSON report saved to: {args.json}")
    if args.md:
        Path(args.md).write_text(to_markdown_report(report), encoding="utf-8")
        print(f"[+] Markdown report saved to: {args.md}")

    if args.fail_on != "none":
        threshold = Severity(args.fail_on.upper()).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            return 1

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="khopesh",
        description=(
            "Khopesh — Multi-engine security & network vulnerability scanner "
            "(SAST, Secrets, SCA/CVE, CISA KEV/EPSS, GitHub Actions CI/CD, Container Config, "
            "CycloneDX SBOM, PCAP Forensics, Host Exposure, IPv4/IPv6 NetScan, TLS/HTTP Headers)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"khopesh {__version__}")

    sub = parser.add_subparsers(dest="command")

    # 1. Unified directory/file OR IP/network scanner
    scan_p = sub.add_parser(
        "scan",
        help="Scan a local project path OR a target IP/IPv6/CIDR/host for vulnerabilities and fixes",
    )
    scan_p.add_argument("target", nargs="?", default=".", help="Directory, file, IPv4/IPv6 address, hostname, or CIDR")
    scan_p.add_argument(
        "--engines",
        type=_parse_engines,
        default=None,
        help="Comma-separated engines for code/file scan: sast,secrets,sca,config,pcap,cicd (default: all)",
    )
    scan_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Additional file/directory glob pattern to exclude (repeatable; also reads .khopeshignore)",
    )
    scan_p.add_argument("--sbom", metavar="FILE", default=None, help="Write CycloneDX v1.5 JSON SBOM to FILE")
    scan_p.add_argument(
        "--ports",
        default=None,
        help="Ports/ranges when scanning an IP/host (e.g. '21,22,80,443,3306,8000-8080'; default: top services)",
    )
    scan_p.add_argument("--timeout", type=float, default=1.5, help="Per-port TCP timeout in seconds for IP scans (default: 1.5)")
    scan_p.add_argument(
        "--max-hosts",
        type=int,
        default=MAX_HOSTS_PER_SCAN,
        help=f"Maximum hosts allowed in a CIDR scan (default: {MAX_HOSTS_PER_SCAN})",
    )
    scan_p.add_argument("--offline", action="store_true", help="Disable live OSV.dev / NVD / EPSS API queries")
    _add_report_args(scan_p)

    # 2. Dedicated Network IP / Subnet Port, Service Version & CVE Scanner
    net_p = sub.add_parser(
        "netscan",
        help="Scan an authorized IPv4/IPv6 host, hostname, or CIDR subnet (up to /16) for open ports & CVEs",
    )
    net_p.add_argument("target", help="Target IPv4/IPv6 (e.g. 192.168.1.10, ::1), hostname, or CIDR subnet")
    net_p.add_argument(
        "--ports",
        default=None,
        help="Comma-separated ports or ranges (e.g. '21,22,80,443,445,3306,3389,8000-8080')",
    )
    net_p.add_argument("--timeout", type=float, default=1.5, help="Per-port TCP connect timeout in seconds (default: 1.5)")
    net_p.add_argument(
        "--max-hosts",
        type=int,
        default=MAX_HOSTS_PER_SCAN,
        help=f"Maximum hosts allowed in a CIDR scan (default: {MAX_HOSTS_PER_SCAN})",
    )
    net_p.add_argument("--offline", action="store_true", help="Disable live NIST NVD & EPSS API queries")
    _add_report_args(net_p)

    # 2b. CVE Database Statistics & Intelligence Sources
    sub.add_parser("db-info", help="Display CVE, CISA KEV, and FIRST EPSS database statistics and provenance")

    # 2c. Authoritative Intelligence Updater
    upd_p = sub.add_parser(
        "update-db",
        help="Download and build local CVE, CISA KEV, and FIRST EPSS databases from official APIs",
    )
    upd_p.add_argument(
        "--output-dir",
        default=str(USER_DATA_DIR),
        help=f"Target directory for generated JSON databases (default: {USER_DATA_DIR})",
    )
    upd_p.add_argument(
        "--sources",
        default="nvd,osv,kev,epss",
        help="Comma-separated sources to refresh: nvd,osv,kev,epss (default: all)",
    )
    upd_p.add_argument(
        "--nvd-api-key",
        default=os.environ.get("NVD_API_KEY"),
        help="Optional NIST NVD API key for faster rate limits (default: env NVD_API_KEY)",
    )

    # 2d. Dedicated CycloneDX v1.5 SBOM Generator
    sbom_p = sub.add_parser("sbom", help="Generate a CycloneDX v1.5 JSON SBOM for a local project")
    sbom_p.add_argument("target", nargs="?", default=".", help="Project directory or manifest file")
    sbom_p.add_argument("-o", "--output", metavar="FILE", default=None, help="Output file path (prints to stdout if omitted)")
    sbom_p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Glob pattern to exclude")
    sbom_p.add_argument("--offline", action="store_true", help="Skip live OSV/EPSS lookups when enriching SBOM vulnerabilities")

    # 3. Dedicated PCAP network traffic forensics subcommand
    pcap_p = sub.add_parser("pcap", help="Analyze .pcap/.cap packet captures for port scans, cleartext auth, and SMBv1")
    pcap_p.add_argument("target", help="Path to a .pcap/.cap file or directory of captures")
    _add_report_args(pcap_p)

    # 4. Local host listening port exposure auditor
    host_p = sub.add_parser("audit-host", help="Audit local listening network ports for risky wildcard exposures")
    _add_report_args(host_p)

    # 5. Passive TLS & HTTP security headers compliance auditor
    hdr_p = sub.add_parser("headers", help="Passively audit an authorized URL's TLS version, HTTP headers, and cookie flags")
    hdr_p.add_argument("url", help="Target URL (e.g. https://example.com)")
    hdr_p.add_argument("--timeout", type=float, default=8.0, help="Connection timeout in seconds (default: 8.0)")
    _add_report_args(hdr_p)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        target_path = Path(args.target)
        if not target_path.exists() and (args.ports is not None or is_network_target(args.target)):
            try:
                port_list = parse_ports(args.ports)
                report = scan_network_targets(
                    args.target,
                    ports=port_list,
                    timeout=args.timeout,
                    offline=args.offline,
                    max_hosts=args.max_hosts,
                )
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            return _emit_report_and_gate(report, args, apply_post_baseline=True)

        if not target_path.exists():
            print(f"Error: target path does not exist: {target_path}", file=sys.stderr)
            return 2

        baseline_path: Path | None = None
        if args.baseline:
            baseline_path = Path(args.baseline)
            if not baseline_path.is_file():
                print(f"Error: baseline file does not exist: {baseline_path}", file=sys.stderr)
                return 2

        sbom_deps: list[DependencyRef] | None = [] if args.sbom else None
        try:
            report = run_scan(
                target=target_path,
                enabled_engines=args.engines,
                offline=args.offline,
                exclude_patterns=args.exclude,
                baseline_path=baseline_path,
                sbom_deps_out=sbom_deps,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.sbom and sbom_deps is not None:
            sbom_json = to_cyclonedx_json(target_path.resolve().name, sbom_deps, report.findings)
            Path(args.sbom).write_text(sbom_json, encoding="utf-8")
            print(f"[+] CycloneDX v1.5 SBOM saved to: {args.sbom}")

        return _emit_report_and_gate(report, args)

    if args.command == "netscan":
        try:
            port_list = parse_ports(args.ports)
            report = scan_network_targets(
                args.target,
                ports=port_list,
                timeout=args.timeout,
                offline=args.offline,
                max_hosts=args.max_hosts,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        return _emit_report_and_gate(report, args, apply_post_baseline=True)

    if args.command == "db-info":
        st = get_database_stats()
        meta = get_database_metadata()
        ti = get_threat_intel_stats()
        print(f"Khopesh v{__version__} — Hybrid CVE Intelligence Engine")
        print(f"  Database Schema / Provenance        : v{meta['schema_version']} ({meta['provenance']})")
        if meta["generated_at"]:
            print(f"  Database Generated At               : {meta['generated_at']}")
        print(f"  Active Database Path                : {meta['path']}")
        print(f"  Built-in Network Service Signatures : {st['service_signatures']}")
        print(f"  Built-in Package (PyPI/npm) Rules   : {st['package_signatures']}")
        print(f"  Total Offline Signatures            : {st['total_signatures']} ({st['unique_cves']} unique CVEs across {st['covered_products']} products)")
        print(f"  CISA KEV Local Catalog              : {ti['kev_count']} actively exploited CVEs" + (f" (v{ti['kev_version']})" if ti["kev_version"] else " (run `khopesh update-db` to download)"))
        print(f"  FIRST EPSS Local Scores             : {ti['epss_count']} CVEs" + (f" ({ti['epss_model']})" if ti["epss_model"] else " (live API enabled when online)"))
        print(f"  Live NIST NVD v2.0 CPE Mappings     : {st['nvd_cpe_mappings']} server products (250,000+ NVD CVEs online)")
        print("  Live OSV.dev Batch API              : Enabled by default for PyPI & npm dependencies")
        return 0

    if args.command == "update-db":
        sources = {s.strip().lower() for s in args.sources.split(",") if s.strip()}
        valid_sources = {"nvd", "osv", "kev", "epss"}
        unknown = sources - valid_sources
        if unknown or not sources:
            print(f"Error: invalid --sources '{args.sources}'. Choose from: nvd,osv,kev,epss", file=sys.stderr)
            return 2
        counts = run_update(
            Path(args.output_dir),
            sources,
            nvd_api_key=args.nvd_api_key,
            log=lambda msg: print(msg, flush=True),
        )
        clear_caches()
        clear_threat_intel_caches()
        print(f"[+] Intelligence refresh complete: {counts}")
        return 0

    if args.command == "sbom":
        target_path = Path(args.target)
        if not target_path.exists():
            print(f"Error: target path does not exist: {target_path}", file=sys.stderr)
            return 2
        deps = collect_project_dependencies(target_path, exclude_patterns=args.exclude)
        sca_report = run_scan(
            target=target_path,
            enabled_engines={EngineCategory.SCA},
            offline=args.offline,
            exclude_patterns=args.exclude,
        )
        sbom_json = to_cyclonedx_json(target_path.resolve().name, deps, sca_report.findings)
        if args.output:
            Path(args.output).write_text(sbom_json, encoding="utf-8")
            print(f"[+] CycloneDX v1.5 SBOM ({len(deps)} components) saved to: {args.output}")
        else:
            print(sbom_json)
        return 0

    if args.command == "pcap":
        target_path = Path(args.target)
        if not target_path.exists():
            print(f"Error: PCAP path does not exist: {target_path}", file=sys.stderr)
            return 2
        report = run_scan(
            target=target_path,
            enabled_engines={EngineCategory.PCAP},
            offline=True,
        )
        return _emit_report_and_gate(report, args, apply_post_baseline=True)

    if args.command == "audit-host":
        report = audit_local_host()
        return _emit_report_and_gate(report, args, apply_post_baseline=True)

    if args.command == "headers":
        try:
            report = audit_url_headers(args.url, timeout=args.timeout)
        except (urllib.error.URLError, OSError) as exc:
            print(f"Error: failed to reach target URL '{args.url}': {exc}", file=sys.stderr)
            return 2
        return _emit_report_and_gate(report, args, apply_post_baseline=True)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
