"""Defensive Local Host Network Exposure Auditor (read-only inspection of local listening ports)."""

from __future__ import annotations

import platform
import re
import subprocess
import time
from datetime import datetime, timezone

from aegisscan.models import EngineCategory, Finding, ScanReport, Severity

HIGH_RISK_PORTS: dict[int, tuple[str, Severity, str, str]] = {
    21: ("FTP", Severity.CRITICAL, "Plaintext FTP service listening on wildcard interface.", "Disable FTP or replace with SFTP (port 22) restricted by firewall."),
    23: ("Telnet", Severity.CRITICAL, "Unencrypted Telnet remote shell listening on network.", "Disable Telnet immediately and use SSH with key authentication."),
    139: ("NetBIOS-SSN", Severity.MEDIUM, "Legacy NetBIOS SMB port exposed on network interfaces.", "Restrict SMB/NetBIOS to trusted internal VLANs via host firewall."),
    445: ("SMB", Severity.HIGH, "SMB file-sharing service listening on all interfaces.", "Ensure Windows Firewall blocks inbound TCP 445 on public/untrusted profiles and disable SMBv1."),
    3306: ("MySQL", Severity.HIGH, "MySQL database bound to non-loopback network interface.", "Bind MySQL to `127.0.0.1` (`bind-address = 127.0.0.1`) unless remote TLS access is strictly required."),
    3389: ("RDP", Severity.HIGH, "Remote Desktop Protocol (RDP) listening on wildcard interface.", "Require Network Level Authentication (NLA), MFA/VPN access, and restrict TCP 3389 by source IP."),
    5432: ("PostgreSQL", Severity.HIGH, "PostgreSQL database bound to non-loopback interface.", "Set `listen_addresses = 'localhost'` in `postgresql.conf` or restrict with `pg_hba.conf` + TLS."),
    6379: ("Redis", Severity.CRITICAL, "Redis datastore listening on non-loopback interface.", "Bind Redis to `127.0.0.1`, enable `protected-mode yes`, and require strong ACL passwords."),
    27017: ("MongoDB", Severity.CRITICAL, "MongoDB listening on non-loopback interface.", "Set `bindIp: 127.0.0.1` in `mongod.conf` and enforce role-based authentication."),
}


def parse_listening_output(raw_output: str) -> list[tuple[str, int]]:
    """Extract (bind_address, port) tuples from Windows `netstat -ano` or Linux `ss -tuln`."""
    listeners: set[tuple[str, int]] = set()
    for line in raw_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        # Windows netstat: TCP    0.0.0.0:445    0.0.0.0:0    LISTENING    4
        if "LISTENING" in stripped.upper() or stripped.upper().startswith("LISTEN"):
            parts = stripped.split()
            for token in parts:
                m = re.match(r"^(\[?[0-9a-fA-F:.*]+\]?):(\d{1,5})$", token)
                if m:
                    addr, port_s = m.group(1), int(m.group(2))
                    if port_s > 0:
                        listeners.add((addr, port_s))
                        break
    return sorted(listeners, key=lambda x: (x[1], x[0]))


def evaluate_listeners(listeners: list[tuple[str, int]], host_label: str = "localhost") -> list[Finding]:
    findings: list[Finding] = []
    seen_ports: set[int] = set()

    for addr, port in listeners:
        is_wildcard = addr in ("0.0.0.0", "*", "[::]", "::", "0.0.0.0%0")
        if not is_wildcard or port in seen_ports:
            continue

        if port in HIGH_RISK_PORTS:
            seen_ports.add(port)
            svc, sev, desc, fix = HIGH_RISK_PORTS[port]
            findings.append(
                Finding(
                    rule_id=f"AEGIS-HOST-{port}",
                    title=f"Wildcard network exposure: {svc} listening on {addr}:{port}",
                    severity=sev,
                    category=EngineCategory.NETWORK,
                    file_path=host_label,
                    line=port,
                    description=desc,
                    remediation=fix,
                    cwe="CWE-284",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=f"LISTEN {addr}:{port} ({svc})",
                )
            )
    return findings


def audit_local_host() -> ScanReport:
    start = time.perf_counter()
    sys_name = platform.system().lower()
    cmd = ["netstat", "-ano"] if sys_name == "windows" else ["ss", "-tuln"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
        raw = proc.stdout
    except OSError:
        raw = ""

    listeners = parse_listening_output(raw)
    findings = sorted(
        evaluate_listeners(listeners, host_label=f"local-host ({platform.node() or 'system'})"),
        key=lambda x: (-x.severity.rank, x.line),
    )

    return ScanReport(
        target_path=f"local-host://{platform.node() or 'localhost'}",
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_seconds=time.perf_counter() - start,
        files_scanned=len(listeners),
        findings=findings,
        engines_enabled=[EngineCategory.NETWORK.value],
    )
