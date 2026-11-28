"""JSON, Markdown, and ANSI Terminal table reporters."""

from __future__ import annotations

import json

from khopesh import __version__
from khopesh.models import ScanReport

ANSI = {
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "CRITICAL": "\033[91m",
    "HIGH": "\033[31m",
    "MEDIUM": "\033[33m",
    "LOW": "\033[36m",
    "INFO": "\033[37m",
    "GREEN": "\033[92m",
}


def to_json_report(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def to_markdown_report(report: ScanReport) -> str:
    counts = report.counts_by_severity
    unit_label = "Ports Probed" if report.host_profiles else "Files Scanned"
    lines = [
        "# Khopesh Security Assessment Report",
        "",
        f"- **Target:** `{report.target_path}`",
        f"- **Scanned At:** `{report.scanned_at}`",
        f"- **{unit_label}:** `{report.files_scanned}` in `{report.duration_seconds:.2f}s`",
        f"- **Security Score:** **{report.security_score}/100 (Grade {report.grade})**",
        f"- **Engines:** `{', '.join(report.engines_enabled)}`",
    ]
    if report.kev_count:
        lines.append(f"- **CISA KEV (Actively Exploited):** `{report.kev_count}`")
    if report.suppressed_count:
        lines.append(f"- **Inline Suppressed:** `{report.suppressed_count}`")
    if report.baseline_filtered_count:
        lines.append(f"- **Baseline Filtered (Pre-existing):** `{report.baseline_filtered_count}`")
    lines.append("")

    if report.warnings:
        lines.extend(["## Scan Warnings", ""])
        for w in report.warnings:
            lines.append(f"- **Warning:** {w}")
        lines.append("")

    if report.host_profiles:
        lines.extend(["## Scanned Device / Host Telemetry", ""])
        for hp in report.host_profiles:
            resolved_sfx = f" (`{hp['resolved_ip']}`)" if hp.get("resolved_ip") and hp["resolved_ip"] != hp["ip"] else ""
            lines.extend(
                [
                    f"### Host `{hp['ip']}`{resolved_sfx} — {hp['status']}",
                    f"- **Hostname / PTR:** `{hp['hostname']}`",
                    f"- **Hosting / Cloud / ASN:** `{hp.get('hosting', 'N/A')}`",
                    f"- **MAC Address & Vendor:** `{hp['mac']}` ({hp['vendor']})",
                    f"- **Estimated OS / Platform:** `{hp['os_guess']}` (RTT: `{hp['rtt_ms']}`)",
                    f"- **Port States ({hp['ports_probed']} probed):** `{hp['open_count']}` Open | `{hp['closed_count']}` Closed (RST) | `{hp['filtered_count']}` Filtered (Firewall/Timeout)",
                ]
            )
            for svc in hp.get("open_services", []):
                ver_txt = svc.get("version_display") or svc.get("version") or "Unknown"
                stk_txt = f" — `{svc['stack']}`" if svc.get("stack") else ""
                lines.append(f"  - `{svc['port']}/tcp` **{svc['service']}**: {ver_txt}{stk_txt}")
            lines.append("")

    lines.extend(
        [
            "## Severity Summary",
            "",
            "| Critical | High | Medium | Low | Info | Total |",
            "|---:|---:|---:|---:|---:|---:|",
            f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['INFO']} | **{len(report.findings)}** |",
            "",
            "## Detailed Findings",
            "",
        ]
    )

    if not report.findings:
        lines.append("No vulnerabilities detected across scanned targets.")
        return "\n".join(lines) + "\n"

    for idx, f in enumerate(report.findings, start=1):
        meta_parts = [x for x in (f.category.value, f.cwe, f.cve, f.owasp) if x]
        if f.kev:
            meta_parts.append("CISA KEV (Actively Exploited)")
        if f.epss is not None:
            meta_parts.append(f"EPSS {f.epss * 100:.1f}%")
        meta = " | ".join(meta_parts)
        kev_prefix = "[CISA KEV] " if f.kev else ""
        lines.extend(
            [
                f"### {idx}. {kev_prefix}[{f.severity.value}] {f.title} (`{f.rule_id}`)",
                f"- **Location:** `{f.file_path}:{f.line}`",
                f"- **Classification:** {meta}",
                f"- **Description:** {f.description}",
                f"- **Remediation:** {f.remediation}",
            ]
        )
        if f.snippet:
            lines.extend(["", "```text", f.snippet, "```"])
        lines.append("")

    return "\n".join(lines)


def format_terminal_summary(report: ScanReport, color: bool = True) -> str:
    def c(key: str) -> str:
        return ANSI.get(key, "") if color else ""

    counts = report.counts_by_severity
    unit_label = "Ports Probed  " if report.host_profiles else "Files Scanned "
    out: list[str] = [
        f"{c('BOLD')}======================================================================{c('RESET')}",
        f"{c('BOLD')}  Khopesh v{__version__} — Multi-Engine Vulnerability Assessment{c('RESET')}",
        f"{c('BOLD')}======================================================================{c('RESET')}",
        f"  Target        : {report.target_path}",
        f"  Engines       : {', '.join(report.engines_enabled)}",
        f"  {unit_label}: {report.files_scanned} ({report.duration_seconds:.2f}s)",
        f"  Posture Score : {c('GREEN') if report.security_score >= 80 else c('CRITICAL')}{report.security_score}/100 (Grade {report.grade}){c('RESET')}",
        "----------------------------------------------------------------------",
        (
            f"  CRITICAL: {c('CRITICAL')}{counts['CRITICAL']}{c('RESET')}  |  "
            f"HIGH: {c('HIGH')}{counts['HIGH']}{c('RESET')}  |  "
            f"MEDIUM: {c('MEDIUM')}{counts['MEDIUM']}{c('RESET')}  |  "
            f"LOW: {c('LOW')}{counts['LOW']}{c('RESET')}  |  "
            f"INFO: {c('INFO')}{counts['INFO']}{c('RESET')}  |  "
            f"TOTAL: {c('BOLD')}{len(report.findings)}{c('RESET')}"
        ),
        "======================================================================",
    ]

    if report.kev_count or report.suppressed_count or report.baseline_filtered_count:
        extra_bits: list[str] = []
        if report.kev_count:
            extra_bits.append(f"{c('CRITICAL')}CISA KEV: {report.kev_count}{c('RESET')}")
        if report.suppressed_count:
            extra_bits.append(f"Suppressed: {report.suppressed_count}")
        if report.baseline_filtered_count:
            extra_bits.append(f"Baseline Filtered: {report.baseline_filtered_count}")
        out.append("  " + "  |  ".join(extra_bits))
        out.append("----------------------------------------------------------------------")

    if report.warnings:
        for w in report.warnings:
            out.append(f"  {c('MEDIUM')}[!] WARNING: {w}{c('RESET')}")
        out.append("----------------------------------------------------------------------")

    if report.host_profiles:
        out.append(f"  {c('BOLD')}SCANNED DEVICE / HOST TELEMETRY:{c('RESET')}")
        for hp in report.host_profiles:
            st_col = c("GREEN") if hp["alive"] else c("MEDIUM")
            ip_label = f"{hp['ip']} ({hp['resolved_ip']})" if hp.get("resolved_ip") and hp["resolved_ip"] != hp["ip"] else str(hp["ip"])
            out.append(f"  * Target Host   : {c('BOLD')}{ip_label}{c('RESET')} -> {st_col}{hp['status']}{c('RESET')}")
            out.append(f"    Hostname/PTR  : {hp['hostname']}")
            if hp.get("hosting"):
                out.append(f"    Hosting / ASN : {c('LOW')}{hp['hosting']}{c('RESET')}")
            out.append(f"    MAC / Vendor  : {hp['mac']} ({hp['vendor']})")
            out.append(f"    OS / Platform : {hp['os_guess']}  |  Ping RTT: {hp['rtt_ms']}")
            out.append(
                f"    Port Summary  : {hp['open_count']} Open  |  "
                f"{hp['closed_count']} Closed (TCP RST)  |  "
                f"{hp['filtered_count']} Filtered (Firewall/No Reply)"
            )
            if hp.get("open_services"):
                out.append(f"    {c('BOLD')}Detected Services, Versions & Stack:{c('RESET')}")
                for svc in hp["open_services"]:
                    ver_txt = svc.get("version_display") or svc.get("version") or "Unknown"
                    stk_txt = f"  [{svc['stack']}]" if svc.get("stack") else ""
                    out.append(f"      - {c('GREEN')}{svc['port']}/tcp{c('RESET')}  {svc['service']:<12} {ver_txt}{c('DIM')}{stk_txt}{c('RESET')}")
            if not hp["alive"]:
                out.append(
                    f"    {c('MEDIUM')}[!] Note: {hp['ip']} did not respond to ICMP Ping, LAN ARP, or any TCP port.{c('RESET')}"
                )
                out.append(
                    f"    {c('DIM')}    Verify the IP address is active on your subnet (e.g. run `arp -a` or scan `192.168.1.0/24`).{c('RESET')}"
                )
            elif hp["open_count"] == 0:
                out.append(
                    f"    {c('GREEN')}[i] Device is ONLINE on the network, and all {hp['ports_probed']} scanned ports are closed/firewalled.{c('RESET')}"
                )
                out.append(
                    f"    {c('DIM')}    Tip: Use `--ports 1-1024` (or `1-5000`) to scan a wider port range on this device.{c('RESET')}"
                )
        out.append("----------------------------------------------------------------------")

    if not report.findings:
        out.append(f"  {c('GREEN')}[+] Clean scan: 0 vulnerabilities identified.{c('RESET')}")
        return "\n".join(out)

    for f in report.findings:
        sev_col = c(f.severity.value)
        ref = f" [{f.cve or f.cwe}]" if (f.cve or f.cwe) else ""
        kev_tag = f" {c('CRITICAL')}[CISA KEV]{c('RESET')}" if f.kev else ""
        epss_tag = f" {c('MEDIUM')}[EPSS {f.epss * 100:.1f}%]{c('RESET')}" if f.epss is not None else ""
        out.append(
            f"  {sev_col}[{f.severity.value:<8}]{c('RESET')}{kev_tag}{epss_tag} {c('BOLD')}{f.rule_id}{c('RESET')}{ref} "
            f"{f.title}"
        )
        out.append(f"             {c('DIM')}at {f.file_path}:{f.line}{c('RESET')}")
        if f.snippet:
            out.append(f"             {c('DIM')}| {f.snippet}{c('RESET')}")
        out.append("             How to Close / Fix:\n               " + "\n               ".join(f.remediation.splitlines()))
        out.append("")

    return "\n".join(out)
