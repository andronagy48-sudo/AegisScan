"""Command-line interface for AegisScan."""

from __future__ import annotations

import argparse
import sys
import urllib.error
from pathlib import Path

from aegisscan import __version__
from aegisscan.cve_intel import get_database_stats
from aegisscan.engines.headers_engine import audit_url_headers
from aegisscan.engines.local_net_engine import audit_local_host
from aegisscan.engines.netscan_engine import (
    is_network_target,
    parse_ports,
    scan_network_targets,
)
from aegisscan.models import EngineCategory, ScanReport, Severity
from aegisscan.orchestrator import run_scan
from aegisscan.reporters.html_reporter import to_html_dashboard
from aegisscan.reporters.sarif_reporter import to_sarif_json
from aegisscan.reporters.text_reporter import (
    format_terminal_summary,
    to_json_report,
    to_markdown_report,
)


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
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="none",
        help="Exit with code 1 if any finding meets or exceeds this severity (useful for CI/CD gates)",
    )
    p.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")


def _emit_report_and_gate(report: ScanReport, args: argparse.Namespace) -> int:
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
        prog="aegisscan",
        description=(
            "AegisScan — Multi-engine security & network vulnerability scanner "
            "(SAST, Secrets, SCA/CVE, Container Config, PCAP Forensics, Host Exposure, TLS/HTTP Headers)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"aegisscan {__version__}")

    sub = parser.add_subparsers(dest="command")

    # 1. Unified directory/file OR IP/network scanner
    scan_p = sub.add_parser(
        "scan",
        help="Scan a local project path OR a target IP/CIDR/host for open ports, service versions, CVEs, and fixes",
    )
    scan_p.add_argument("target", nargs="?", default=".", help="Directory, file, IP address, hostname, or /24 CIDR")
    scan_p.add_argument(
        "--engines",
        type=_parse_engines,
        default=None,
        help="Comma-separated engines for code/file scan: sast,secrets,sca,config,pcap (default: all)",
    )
    scan_p.add_argument(
        "--ports",
        default=None,
        help="Ports/ranges when scanning an IP/host (e.g. '21,22,80,443,3306,8000-8080'; default: top 25 services)",
    )
    scan_p.add_argument("--timeout", type=float, default=1.5, help="Per-port TCP timeout in seconds for IP scans (default: 1.5)")
    scan_p.add_argument("--offline", action="store_true", help="Disable live OSV.dev API queries and use offline CVE database only")
    _add_report_args(scan_p)

    # 2. Dedicated Network IP / Subnet Port, Service Version & CVE Scanner
    net_p = sub.add_parser(
        "netscan",
        help="Scan an authorized IP, hostname, or /24 subnet for open ports, service versions, CVEs, and how to close them",
    )
    net_p.add_argument("target", help="Target IP (e.g. 192.168.1.10), hostname, or CIDR subnet (up to /24)")
    net_p.add_argument(
        "--ports",
        default=None,
        help="Comma-separated ports or ranges (e.g. '21,22,80,443,445,3306,3389,8000-8080'; default: top 25 services)",
    )
    net_p.add_argument("--timeout", type=float, default=1.5, help="Per-port TCP connect timeout in seconds (default: 1.5)")
    net_p.add_argument("--offline", action="store_true", help="Disable live NIST NVD v2.0 API queries and use built-in CVE database only")
    _add_report_args(net_p)

    # 2b. CVE Database Statistics & Intelligence Sources
    sub.add_parser("db-info", help="Display built-in CVE database statistics and live NVD/OSV intelligence sources")

    # 3. Dedicated PCAP network traffic forensics subcommand
    pcap_p = sub.add_parser("pcap", help="Analyze .pcap/.cap packet captures for port scans, cleartext auth, and SMBv1")
    pcap_p.add_argument("target", help="Path to a .pcap/.cap file or directory of captures")
    _add_report_args(pcap_p)

    # 3. Local host listening port exposure auditor
    host_p = sub.add_parser("audit-host", help="Audit local listening network ports for risky wildcard exposures")
    _add_report_args(host_p)

    # 4. Passive TLS & HTTP security headers compliance auditor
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
                report = scan_network_targets(args.target, ports=port_list, timeout=args.timeout, offline=args.offline)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            return _emit_report_and_gate(report, args)

        if not target_path.exists():
            print(f"Error: target path does not exist: {target_path}", file=sys.stderr)
            return 2
        report = run_scan(
            target=target_path,
            enabled_engines=args.engines,
            offline=args.offline,
        )
        return _emit_report_and_gate(report, args)

    if args.command == "netscan":
        try:
            port_list = parse_ports(args.ports)
            report = scan_network_targets(args.target, ports=port_list, timeout=args.timeout, offline=args.offline)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        return _emit_report_and_gate(report, args)

    if args.command == "db-info":
        st = get_database_stats()
        print(f"AegisScan v{__version__} — Hybrid CVE Intelligence Engine")
        print(f"  Built-in Network Service Signatures : {st['service_signatures']}")
        print(f"  Built-in Package (PyPI/npm) Rules   : {st['package_signatures']}")
        print(f"  Total Offline Signatures            : {st['total_signatures']} ({st['unique_cves']} unique CVEs across {st['covered_products']} products)")
        print(f"  Live NIST NVD v2.0 CPE Mappings     : {st['nvd_cpe_mappings']} server products (250,000+ NVD CVEs online)")
        print("  Live OSV.dev Batch API              : Enabled by default for PyPI & npm dependencies")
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
        return _emit_report_and_gate(report, args)

    if args.command == "audit-host":
        report = audit_local_host()
        return _emit_report_and_gate(report, args)

    if args.command == "headers":
        try:
            report = audit_url_headers(args.url, timeout=args.timeout)
        except (urllib.error.URLError, OSError) as exc:
            print(f"Error: failed to reach target URL '{args.url}': {exc}", file=sys.stderr)
            return 2
        return _emit_report_and_gate(report, args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
