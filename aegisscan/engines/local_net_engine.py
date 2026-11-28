"""Endpoint Socket, Process, Firewall & Reverse-Shell SOC Auditor (Host-Based / White-Box)."""

from __future__ import annotations

import csv
import io
import platform
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from aegisscan.models import EngineCategory, Finding, ScanReport, Severity

HIGH_RISK_PORTS: dict[int, tuple[str, Severity, str, str]] = {
    21: ("FTP", Severity.CRITICAL, "Plaintext FTP service listening on wildcard interface.", "Stop the FTP daemon or replace with SFTP (port 22) restricted by host firewall."),
    23: ("Telnet", Severity.CRITICAL, "Unencrypted Telnet shell service listening on network.", "Disable Telnet immediately and enforce SSHv2 key authentication."),
    139: ("NetBIOS-SSN", Severity.MEDIUM, "Legacy NetBIOS SMB port listening on wildcard interface.", "Disable NetBIOS over TCP/IP in adapter WINS settings and block inbound TCP/139."),
    445: ("SMB", Severity.HIGH, "SMB file-sharing service listening on all interfaces.", "Ensure host firewall blocks inbound TCP/445 on untrusted profiles and disable SMBv1."),
    2375: ("Docker-API", Severity.CRITICAL, "Unencrypted Docker daemon API listening on wildcard interface.", "Bind Docker strictly to `unix:///var/run/docker.sock` and block TCP/2375."),
    3306: ("MySQL", Severity.HIGH, "MySQL database bound to non-loopback network interface.", "Set `bind-address = 127.0.0.1` in MySQL config unless remote TLS access is required."),
    3389: ("RDP", Severity.HIGH, "Remote Desktop Protocol (RDP) listening on wildcard interface.", "Require NLA, place RDP behind VPN, and restrict TCP/3389 by source IP in Windows Firewall."),
    5432: ("PostgreSQL", Severity.HIGH, "PostgreSQL database bound to non-loopback interface.", "Set `listen_addresses = 'localhost'` in `postgresql.conf` or restrict via `pg_hba.conf` + TLS."),
    5555: ("Android-ADB", Severity.CRITICAL, "ADB debugging daemon listening on wildcard TCP/5555.", "Disable TCP debugging (`adb usb`) and kill unauthorized ADB server processes."),
    6379: ("Redis", Severity.CRITICAL, "Redis datastore listening on non-loopback interface.", "Set `bind 127.0.0.1` and `protected-mode yes` in `redis.conf` and require ACL passwords."),
    27017: ("MongoDB", Severity.CRITICAL, "MongoDB listening on non-loopback interface.", "Set `bindIp: 127.0.0.1` in `mongod.conf` and enable role-based authentication."),
}

SUSPICIOUS_C2_PORTS: dict[int, str] = {
    1337: "Common backdoor / custom C2 port (1337)",
    4444: "Default Metasploit Meterpreter / reverse-shell port (4444)",
    4445: "Common secondary reverse-shell / C2 port (4445)",
    5554: "Legacy worm / backdoor listener port (5554)",
    6666: "IRC botnet / backdoor channel port (6666)",
    6667: "IRC C2 / botnet command channel port (6667)",
    12345: "Legacy NetBus / trojan listener port (12345)",
    27374: "Legacy SubSeven trojan port (27374)",
    31337: "Classic Back Orifice / elite backdoor port (31337)",
}

BIND_SHELL_BINARIES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "bash", "sh", "zsh", "dash", "nc", "nc.exe", "ncat", "ncat.exe", "netcat", "socat",
}

REVERSE_SHELL_BINARIES = {
    "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "bash", "sh", "zsh", "dash", "nc", "nc.exe", "ncat", "ncat.exe", "netcat", "socat",
}

LOOPBACK_ADDRS = {"127.0.0.1", "::1", "[::1]", "0.0.0.0", "*", "::", "[::]"}


@dataclass(slots=True)
class SocketEntry:
    local_addr: str
    local_port: int
    remote_addr: str = "0.0.0.0"
    remote_port: int = 0
    state: str = "LISTENING"
    pid: int | None = None
    process_name: str = ""

    @property
    def proc_label(self) -> str:
        if self.process_name and self.pid is not None:
            return f"{self.process_name} [PID {self.pid}]"
        if self.pid is not None:
            return f"PID {self.pid}"
        return self.process_name or "unknown-process"


def _split_addr_port(token: str) -> tuple[str, int] | None:
    m = re.match(r"^(\[?[0-9a-fA-F:.*%]+\]?):(\d{1,5}|\*)$", token.strip())
    if not m:
        return None
    addr = m.group(1)
    port_raw = m.group(2)
    port = 0 if port_raw == "*" else int(port_raw)
    return addr, port


def parse_tasklist_csv(raw_csv: str) -> dict[int, str]:
    """Parse Windows `tasklist /FO CSV /NH` output into `{pid: process_name}`."""
    pid_map: dict[int, str] = {0: "System Idle", 4: "System"}
    reader = csv.reader(io.StringIO(raw_csv))
    for row in reader:
        if len(row) >= 2:
            try:
                pid_map[int(row[1].strip())] = row[0].strip()
            except ValueError:
                continue
    return pid_map


def parse_socket_entries(raw_output: str, pid_map: dict[int, str] | None = None) -> list[SocketEntry]:
    """Parse Windows `netstat -ano` or Linux `ss -tanp` into structured `SocketEntry` records."""
    pmap = pid_map or {0: "System Idle", 4: "System"}
    entries: list[SocketEntry] = []

    for line in raw_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        # Windows netstat: TCP  0.0.0.0:445  0.0.0.0:0  LISTENING  4
        if stripped.upper().startswith("TCP"):
            parts = stripped.split()
            if len(parts) >= 4:
                loc = _split_addr_port(parts[1])
                rem = _split_addr_port(parts[2])
                state_raw = parts[3].upper()
                if loc and state_raw in ("LISTENING", "LISTEN", "ESTABLISHED", "ESTAB"):
                    pid_val: int | None = None
                    if len(parts) >= 5 and parts[4].isdigit():
                        pid_val = int(parts[4])
                    norm_state = "LISTENING" if state_raw.startswith("LISTEN") else "ESTABLISHED"
                    entries.append(
                        SocketEntry(
                            local_addr=loc[0],
                            local_port=loc[1],
                            remote_addr=rem[0] if rem else "0.0.0.0",
                            remote_port=rem[1] if rem else 0,
                            state=norm_state,
                            pid=pid_val,
                            process_name=pmap.get(pid_val, "") if pid_val is not None else "",
                        )
                    )
            continue

        # Linux ss -tanp: LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=2140,fd=6))
        up = stripped.upper()
        if up.startswith("LISTEN") or up.startswith("ESTAB"):
            parts = stripped.split()
            if len(parts) >= 5:
                loc = _split_addr_port(parts[3])
                rem = _split_addr_port(parts[4])
                if loc:
                    pid_val = None
                    pname = ""
                    m_usr = re.search(r'\("([^"]+)",pid=(\d+)', stripped)
                    if m_usr:
                        pname = m_usr.group(1)
                        pid_val = int(m_usr.group(2))
                    norm_state = "LISTENING" if up.startswith("LISTEN") else "ESTABLISHED"
                    entries.append(
                        SocketEntry(
                            local_addr=loc[0],
                            local_port=loc[1],
                            remote_addr=rem[0] if rem else "0.0.0.0",
                            remote_port=rem[1] if rem else 0,
                            state=norm_state,
                            pid=pid_val,
                            process_name=pname or (pmap.get(pid_val, "") if pid_val is not None else ""),
                        )
                    )

    return entries


def parse_listening_output(raw_output: str) -> list[tuple[str, int]]:
    """Extract unique `(bind_address, port)` tuples for `LISTENING` sockets."""
    entries = parse_socket_entries(raw_output)
    pairs = {(e.local_addr, e.local_port) for e in entries if e.state == "LISTENING" and e.local_port > 0}
    return sorted(pairs, key=lambda x: (x[1], x[0]))


def parse_firewall_status(raw_fw_output: str, smb_inbound_allowed: bool = True) -> dict[str, Any]:
    """Parse Windows `netsh advfirewall show allprofiles` or Linux `ufw status` output."""
    text = raw_fw_output.strip()
    if not text:
        return {"known": False, "enabled": True, "disabled_profiles": [], "smb_inbound_allowed": smb_inbound_allowed}

    # Windows netsh advfirewall output
    if "profile settings" in text.lower() or "state" in text.lower():
        disabled: list[str] = []
        current_profile = "Firewall"
        for line in text.splitlines():
            s = line.strip()
            m_prof = re.match(r"^([A-Za-z]+)\s+Profile\s+Settings", s, re.IGNORECASE)
            if m_prof:
                current_profile = m_prof.group(1).capitalize()
                continue
            m_state = re.match(r"^State\s+(ON|OFF)\b", s, re.IGNORECASE)
            if m_state and m_state.group(1).upper() == "OFF":
                disabled.append(current_profile)
        return {
            "known": True,
            "enabled": len(disabled) == 0,
            "disabled_profiles": disabled,
            "smb_inbound_allowed": smb_inbound_allowed,
        }

    # Linux ufw output
    if "status:" in text.lower():
        active = "status: active" in text.lower()
        return {
            "known": True,
            "enabled": active,
            "disabled_profiles": [] if active else ["UFW"],
            "smb_inbound_allowed": smb_inbound_allowed,
        }

    return {"known": False, "enabled": True, "disabled_profiles": [], "smb_inbound_allowed": smb_inbound_allowed}


def evaluate_listeners(listeners: list[tuple[str, int]], host_label: str = "localhost") -> list[Finding]:
    """Evaluate simple `(addr, port)` listener tuples (used by baseline socket tests)."""
    entries = [SocketEntry(local_addr=addr, local_port=port, state="LISTENING") for addr, port in listeners]
    return evaluate_endpoint_posture(entries, firewall_info=None, host_label=host_label)


def evaluate_endpoint_posture(
    entries: list[SocketEntry],
    firewall_info: dict[str, Any] | None = None,
    host_label: str = "localhost",
) -> list[Finding]:
    """Perform White-Box SOC triage across sockets, owning processes/PIDs, C2 ports, and host firewall state."""
    findings: list[Finding] = []
    fw = firewall_info or {"known": False, "enabled": True, "disabled_profiles": [], "smb_inbound_allowed": True}

    # 1. Host Firewall Disabled check
    if fw.get("known") and not fw.get("enabled", True):
        disabled_str = ", ".join(fw.get("disabled_profiles", [])) or "Host Firewall"
        findings.append(
            Finding(
                rule_id="AEGIS-HOST-FW-001",
                title=f"Host firewall disabled on profile(s): {disabled_str}",
                severity=Severity.HIGH,
                category=EngineCategory.NETWORK,
                file_path=host_label,
                line=1,
                description=(
                    f"Host firewall protection is turned OFF for `{disabled_str}`, exposing all wildcard (`0.0.0.0`) "
                    "listening sockets directly to neighboring network hosts."
                ),
                remediation=(
                    "1. Windows PowerShell (Admin): `Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True`\n"
                    "2. Linux: `sudo ufw enable` (after allowing SSH if administering remotely)."
                ),
                cwe="CWE-284",
                owasp="A05:2021-Security Misconfiguration",
                snippet=f"Firewall State OFF -> Profiles: {disabled_str}",
            )
        )

    seen_keys: set[str] = set()

    for e in entries:
        proc_low = e.process_name.lower()
        is_wildcard = e.local_addr in ("0.0.0.0", "*", "[::]", "::", "0.0.0.0%0")

        # 2. Shell / Netcat Bind-Shell or Reverse-Shell Socket Detection (MITRE ATT&CK T1059 / T1571)
        if e.state == "LISTENING" and proc_low in BIND_SHELL_BINARIES:
            key = f"bindshell:{e.local_port}:{e.pid}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(
                    Finding(
                        rule_id="AEGIS-HOST-EDR-001",
                        title=f"Suspicious Bind-Shell listener: {e.proc_label} on TCP/{e.local_port}",
                        severity=Severity.CRITICAL,
                        category=EngineCategory.NETWORK,
                        file_path=host_label,
                        line=e.local_port,
                        description=(
                            f"Shell/netcat utility `{e.proc_label}` is actively listening for inbound network connections "
                            f"on `{e.local_addr}:{e.local_port}` (MITRE ATT&CK T1571 / Bind Shell indicator)."
                        ),
                        remediation=(
                            f"1. Inspect process command line & parent tree: `Get-CimInstance Win32_Process -Filter \"ProcessId={e.pid or 0}\" | Select CommandLine,ParentProcessId` (or `ps -ef | grep {e.pid or 0}`).\n"
                            f"2. Terminate unauthorized listener immediately: `Stop-Process -Id {e.pid or 0} -Force` (or `sudo kill -9 {e.pid or 0}`) and investigate persistence."
                        ),
                        cwe="CWE-506",
                        snippet=f"LISTEN {e.local_addr}:{e.local_port} owned by {e.proc_label}",
                    )
                )

        if (
            e.state == "ESTABLISHED"
            and proc_low in REVERSE_SHELL_BINARIES
            and e.remote_addr not in LOOPBACK_ADDRS
        ):
            key = f"revshell:{e.remote_addr}:{e.remote_port}:{e.pid}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(
                    Finding(
                        rule_id="AEGIS-HOST-EDR-002",
                        title=f"Potential Reverse-Shell connection: {e.proc_label} -> {e.remote_addr}:{e.remote_port}",
                        severity=Severity.CRITICAL,
                        category=EngineCategory.NETWORK,
                        file_path=host_label,
                        line=e.remote_port or e.local_port,
                        description=(
                            f"Interactive shell/netcat binary `{e.proc_label}` holds an active outbound TCP session to "
                            f"`{e.remote_addr}:{e.remote_port}` (MITRE ATT&CK T1059 Reverse Shell indicator)."
                        ),
                        remediation=(
                            f"1. Isolate host or block `{e.remote_addr}` at perimeter firewall.\n"
                            f"2. Capture forensic process details (`Get-CimInstance Win32_Process -Filter \"ProcessId={e.pid or 0}\"`) and terminate PID `{e.pid or 0}`."
                        ),
                        cwe="CWE-506",
                        snippet=f"ESTABLISHED {e.local_addr}:{e.local_port} -> {e.remote_addr}:{e.remote_port} ({e.proc_label})",
                    )
                )

        # 3. Known C2 / RAT / Backdoor Port Activity (Listening or Outbound Established)
        c2_port = e.local_port if e.local_port in SUSPICIOUS_C2_PORTS else (e.remote_port if e.state == "ESTABLISHED" and e.remote_port in SUSPICIOUS_C2_PORTS else 0)
        if c2_port:
            key = f"c2:{c2_port}:{e.state}:{e.pid}"
            if key not in seen_keys:
                seen_keys.add(key)
                c2_desc = SUSPICIOUS_C2_PORTS[c2_port]
                findings.append(
                    Finding(
                        rule_id=f"AEGIS-HOST-C2-{c2_port}",
                        title=f"Suspicious C2 / Backdoor port TCP/{c2_port} active ({e.proc_label})",
                        severity=Severity.CRITICAL,
                        category=EngineCategory.NETWORK,
                        file_path=host_label,
                        line=c2_port,
                        description=f"Detected `{e.state}` socket on `{c2_desc}` owned by `{e.proc_label}`.",
                        remediation=(
                            f"1. Verify binary path and signature of `{e.proc_label}`.\n"
                            f"2. If unauthorized, kill process (`Stop-Process -Id {e.pid or 0} -Force` / `kill -9 {e.pid or 0}`) and block TCP/{c2_port}."
                        ),
                        cwe="CWE-506",
                        snippet=f"{e.state} {e.local_addr}:{e.local_port} -> {e.remote_addr}:{e.remote_port} ({e.proc_label})",
                    )
                )

        # 4. High-Risk Wildcard Service Exposure (with Windows Firewall awareness for OS SMB/NetBIOS)
        if e.state == "LISTENING" and is_wildcard and e.local_port in HIGH_RISK_PORTS:
            key = f"wild:{e.local_port}"
            if key in seen_keys:
                continue
            seen_keys.add(key)

            svc, sev, desc, fix = HIGH_RISK_PORTS[e.local_port]
            # Context-aware SOC triage: if Windows Kernel SMB/NetBIOS (139/445) is blocked by active Windows Firewall,
            # report as informational rather than a false-positive HIGH alert!
            if (
                e.local_port in (139, 445)
                and fw.get("known")
                and fw.get("enabled", False)
                and not fw.get("smb_inbound_allowed", True)
            ):
                findings.append(
                    Finding(
                        rule_id=f"AEGIS-HOST-FW-PROTECTED-{e.local_port}",
                        title=f"Firewall-protected local {svc} listener on {e.local_addr}:{e.local_port} ({e.proc_label})",
                        severity=Severity.INFO,
                        category=EngineCategory.NETWORK,
                        file_path=host_label,
                        line=e.local_port,
                        description=(
                            f"`{svc}` (`TCP/{e.local_port}`) is bound locally by `{e.proc_label}`, "
                            "and Host Firewall is ACTIVE with inbound File & Printer Sharing blocked from external hosts."
                        ),
                        remediation="No immediate action required; keep Windows Firewall enabled (especially on Public Wi-Fi profiles).",
                        cwe="CWE-284",
                        snippet=f"LISTEN {e.local_addr}:{e.local_port} ({svc} — {e.proc_label}) [Blocked Externally by Firewall]",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id=f"AEGIS-HOST-{e.local_port}",
                        title=f"Wildcard network exposure: {svc} listening on {e.local_addr}:{e.local_port} ({e.proc_label})",
                        severity=sev,
                        category=EngineCategory.NETWORK,
                        file_path=host_label,
                        line=e.local_port,
                        description=f"{desc} Owning process: `{e.proc_label}`.",
                        remediation=fix,
                        cwe="CWE-284",
                        owasp="A05:2021-Security Misconfiguration",
                        snippet=f"LISTEN {e.local_addr}:{e.local_port} ({svc} — {e.proc_label})",
                    )
                )

    return findings


def _collect_windows_firewall_info() -> dict[str, Any]:
    raw_fw = ""
    smb_allowed = False
    try:
        fw_proc = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        raw_fw = fw_proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return {"known": False, "enabled": True, "disabled_profiles": [], "smb_inbound_allowed": True}

    try:
        ps_cmd = (
            "Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue "
            "| Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' } "
            "| Measure-Object | Select-Object -ExpandProperty Count"
        )
        smb_proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        cnt_str = (smb_proc.stdout or "").strip()
        smb_allowed = int(cnt_str) > 0 if cnt_str.isdigit() else False
    except (OSError, subprocess.SubprocessError):
        smb_allowed = True

    return parse_firewall_status(raw_fw, smb_inbound_allowed=smb_allowed)


def audit_local_host() -> ScanReport:
    """Audit local sockets, owning PIDs/processes, C2/shell indicators, and host firewall state."""
    start = time.perf_counter()
    sys_name = platform.system().lower()
    is_win = sys_name == "windows"

    pid_map: dict[int, str] = {0: "System Idle", 4: "System"}
    raw_sockets = ""
    fw_info: dict[str, Any] = {"known": False, "enabled": True, "disabled_profiles": [], "smb_inbound_allowed": True}

    if is_win:
        try:
            tl = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=6, check=False)
            pid_map = parse_tasklist_csv(tl.stdout or "")
        except (OSError, subprocess.SubprocessError):
            pass

        try:
            ns = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=6, check=False)
            raw_sockets = ns.stdout or ""
        except (OSError, subprocess.SubprocessError):
            pass

        fw_info = _collect_windows_firewall_info()
    else:
        try:
            ss = subprocess.run(["ss", "-tanp"], capture_output=True, text=True, timeout=6, check=False)
            raw_sockets = ss.stdout or ""
        except (OSError, subprocess.SubprocessError):
            pass

        try:
            ufw = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=4, check=False)
            fw_info = parse_firewall_status(ufw.stdout or "", smb_inbound_allowed=True)
        except (OSError, subprocess.SubprocessError):
            pass

    entries = parse_socket_entries(raw_sockets, pid_map=pid_map)
    host_name = platform.node() or "system"
    findings = sorted(
        evaluate_endpoint_posture(entries, firewall_info=fw_info, host_label=f"local-host ({host_name})"),
        key=lambda x: (-x.severity.rank, x.line, x.rule_id),
    )

    return ScanReport(
        target_path=f"local-host://{host_name}",
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_seconds=time.perf_counter() - start,
        files_scanned=len(entries),
        findings=findings,
        engines_enabled=[EngineCategory.NETWORK.value],
    )
