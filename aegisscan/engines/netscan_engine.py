"""Authorized Network Host Discovery, Port-Agnostic Service Fingerprinting, CVE & Remediation Scanner."""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from aegisscan.cve_intel import (
    load_cve_database,
    match_offline_service_cves,
    query_nvd_cpe_live,
)
from aegisscan.models import EngineCategory, Finding, ScanReport, Severity
from aegisscan.threat_intel import enrich_findings_with_threat_intel, finding_priority_key

DEFAULT_SCAN_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 548, 554, 631,
    873, 993, 995, 1433, 1521, 1883, 1900, 2049, 2375, 2376, 2869, 3000, 3306, 3389,
    3689, 5000, 5357, 5432, 5555, 5900, 5985, 5986, 6379, 7000, 7547, 8000, 8008,
    8009, 8080, 8123, 8443, 8888, 9000, 9090, 9100, 9200, 27017, 62078,
)

IMPLICIT_TLS_PORTS = {443, 465, 636, 993, 995, 2376, 5986, 8443, 9443}
MAX_HOSTS_PER_SCAN = 65536
MAX_PORTS_PER_HOST = 10000

WELL_KNOWN_SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    389: "ldap", 443: "https", 445: "microsoft-ds (SMB)", 548: "afp", 554: "rtsp",
    631: "ipp", 873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle-tns", 1883: "mqtt", 1900: "upnp", 2049: "nfs", 2375: "docker-api",
    2376: "docker-tls", 2869: "upnp-icslap", 3000: "http-dev", 3306: "mysql",
    3389: "ms-wbt-server (RDP)", 3689: "daap", 5000: "http-alt", 5357: "wsdapi",
    5432: "postgresql", 5555: "android-adb", 5900: "vnc", 5985: "winrm-http",
    5986: "winrm-https", 6379: "redis", 7000: "airplay", 7547: "tr-069",
    8000: "http-alt", 8008: "google-cast", 8009: "ajp13", 8080: "http-proxy",
    8123: "home-assistant", 8443: "https-alt", 8888: "http-admin", 9000: "http-mgmt",
    9090: "cockpit", 9100: "jetdirect", 9200: "elasticsearch", 27017: "mongodb",
    62078: "iphone-sync",
}

OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware", "00:50:56": "VMware", "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V", "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation", "E4:5F:01": "Raspberry Pi Foundation",
    "24:0A:C4": "Espressif (ESP32/IoT)", "30:AE:A4": "Espressif (ESP32/IoT)",
    "A4:83:E7": "Apple, Inc.", "F0:18:98": "Apple, Inc.", "BC:D0:74": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.", "AC:DE:48": "Apple, Inc.", "28:CF:E9": "Apple, Inc.",
    "D0:81:7A": "Apple, Inc.", "00:1A:11": "Google, Inc.", "3C:5A:B4": "Google, Inc.",
    "F4:F5:D8": "Google, Inc.", "28:39:5E": "Samsung Electronics", "50:01:BB": "Samsung Electronics",
    "8C:F5:A3": "Samsung Electronics", "BC:14:85": "Samsung Electronics",
    "64:CC:2E": "Xiaomi Communications", "28:6C:07": "Xiaomi Communications",
    "F8:A4:5F": "Xiaomi Communications", "E8:98:47": "Xiaomi Communications",
    "7C:1D:D9": "Xiaomi Communications", "D4:76:EA": "ZTE Corporation",
    "CC:7B:35": "ZTE Corporation", "00:E0:FC": "Huawei Technologies",
    "48:46:FB": "Huawei Technologies", "88:28:B3": "Huawei Technologies",
    "70:7B:E8": "Huawei Technologies", "C8:D1:5E": "Huawei Technologies",
    "EC:08:6B": "TP-Link Technologies", "50:C7:BF": "TP-Link Technologies",
    "B0:BE:76": "TP-Link Technologies", "C0:25:E9": "TP-Link Technologies",
    "14:CC:20": "TP-Link Technologies", "04:D9:F5": "ASUS", "2C:FD:A1": "ASUS",
    "00:E0:4C": "Realtek Semiconductor", "54:E1:AD": "Lenovo / LCFC",
    "3C:97:0E": "Lenovo / Wistron", "F8:75:A4": "Dell Inc.", "00:14:22": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard", "A0:D3:C1": "Hewlett Packard",
    "00:1B:21": "Intel Corporate", "3C:9C:0F": "Intel Corporate",
    "8C:8D:28": "Intel Corporate", "A4:34:D9": "Intel Corporate",
    "DC:FB:48": "Intel Corporate", "78:8A:20": "Ubiquiti Inc.",
    "F0:9F:C2": "Ubiquiti Inc.", "4C:5E:0C": "MikroTik", "CC:2D:E0": "MikroTik",
}

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


@dataclass(slots=True)
class OpenPortObservation:
    host: str
    port: int
    banner: str = ""
    tls_version: str | None = None
    tls_error: str | None = None


def lookup_mac_vendor(mac: str, allow_online: bool = True) -> str:
    clean = mac.strip().upper().replace("-", ":")
    parts = clean.split(":")
    if len(parts) != 6:
        return ""
    prefix = ":".join(parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]

    try:
        first_byte = int(parts[0], 16)
        if (first_byte & 0x02) and not (first_byte & 0x01):
            return "Randomized Private MAC (iOS / Android / Modern Wi-Fi Client)"
    except ValueError:
        pass

    if allow_online:
        try:
            url = f"https://api.macvendors.com/{urllib.parse.quote(prefix)}"
            req = urllib.request.Request(url, headers={"User-Agent": "AegisScan/1.1"})
            with urllib.request.urlopen(req, timeout=0.9) as resp:
                raw_bytes: bytes = resp.read(128)
                vendor_name: str = raw_bytes.decode("utf-8", errors="ignore").strip()
                if vendor_name and "errors" not in vendor_name.lower():
                    OUI_VENDORS[prefix] = vendor_name
                    return vendor_name
        except (urllib.error.URLError, OSError):
            pass

    return "Unlisted IEEE OUI"


def infer_os_from_signals(
    ttl: int | None,
    open_ports: set[int],
    banners: list[str],
    hostname: str = "",
    vendor: str = "",
) -> str:
    joined = " ".join(banners).lower()
    h_low = f"{hostname} {vendor}".lower()
    if "ubuntu" in joined:
        return "Linux (Ubuntu)"
    if "debian" in joined:
        return "Linux (Debian)"
    if "microsoft-iis" in joined or "microsoft-httpapi" in joined:
        return "Windows"
    if 62078 in open_ports or any(k in h_low for k in ("iphone", "ipad")):
        return "Apple iOS / iPadOS Device"
    if 5555 in open_ports or any(k in h_low for k in ("poco", "redmi", "xiaomi", "galaxy", "samsung", "android", "pixel")):
        return f"Android OS Device{f' (TTL={ttl})' if ttl else ''}"
    if open_ports & {135, 445, 3389, 5357, 5985, 5986} or any(k in h_low for k in ("desktop-", "laptop-")):
        return f"Windows{f' (TTL={ttl})' if ttl else ''}"
    if 548 in open_ports or "macbook" in h_low or "apple" in h_low:
        return f"Apple iOS / macOS{f' (TTL={ttl})' if ttl else ''}"
    if 7547 in open_ports or any(k in h_low for k in ("tp-link", "zte", "mikrotik", "ubiquiti")):
        return f"Network Router / Gateway{f' (TTL={ttl})' if ttl else ''}"

    if ttl is not None:
        if ttl <= 64:
            return f"Linux / Android / macOS / iOS (TTL={ttl})"
        if ttl <= 128:
            return f"Windows (TTL={ttl})"
        return f"Network Router / Appliance (TTL={ttl})"

    return "Undetermined (ICMP blocked & no OS-identifying ports)"


def _strip_ipv6_brackets(raw: str) -> str:
    s = raw.strip()
    if s.startswith("[") and s.endswith("]"):
        return s[1:-1].strip()
    return s


def _is_ipv6_address(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(_strip_ipv6_brackets(host)), ipaddress.IPv6Address)
    except ValueError:
        return False


def _format_http_host(host: str, port: int | None = None) -> str:
    bare = _strip_ipv6_brackets(host)
    if _is_ipv6_address(bare):
        return f"[{bare}]:{port}" if port is not None else f"[{bare}]"
    return f"{bare}:{port}" if port is not None else bare


def discover_host_profile(host: str, timeout: float = 1.2) -> dict[str, Any]:
    sys_name = platform.system().lower()
    is_win = sys_name == "windows"
    bare_host = _strip_ipv6_brackets(host)
    is_v6 = _is_ipv6_address(bare_host)

    icmp_alive = False
    rtt_ms = ""
    ttl: int | None = None
    mac = ""
    vendor = ""
    hostname = ""

    is_self = bare_host.lower() in ("127.0.0.1", "::1", "localhost")
    if not is_self:
        try:
            infos = socket.getaddrinfo(socket.gethostname(), None)
            local_ips = {str(info[4][0]).split("%", 1)[0] for info in infos}
            if bare_host in local_ips:
                is_self = True
                hostname = platform.node() or socket.gethostname()
        except OSError:
            pass

    if is_win:
        ping_cmd = ["ping", "-6" if is_v6 else "-4", "-n", "1", "-w", str(int(timeout * 1000)), bare_host]
    else:
        ping_cmd = ["ping", "-6" if is_v6 else "-4", "-c", "1", "-W", str(max(1, int(timeout))), bare_host]
    try:
        p = subprocess.run(ping_cmd, capture_output=True, text=True, timeout=timeout + 1.5, check=False)
        out = p.stdout or ""
        m_ttl = re.search(r"(?i)\b(?:ttl|hlim)[=:](\d+)", out)
        if m_ttl:
            icmp_alive = True
            ttl = int(m_ttl.group(1))
        m_rtt = re.search(r"(?i)(?:time|zeit|temps)[=<]\s*(\d+(?:\.\d+)?\s*ms)", out)
        if m_rtt:
            rtt_ms = m_rtt.group(1).replace(" ", "")
            icmp_alive = True
        elif icmp_alive and "<1ms" in out.lower():
            rtt_ms = "<1ms"
    except (OSError, subprocess.SubprocessError):
        pass

    if not is_self:
        if is_win:
            arp_cmd = ["netsh", "interface", "ipv6", "show", "neighbors"] if is_v6 else ["arp", "-a", bare_host]
        else:
            arp_cmd = ["ip", "-6" if is_v6 else "-4", "neigh", "show", bare_host]
        try:
            ap = subprocess.run(arp_cmd, capture_output=True, text=True, timeout=2.0, check=False)
            arp_out = ap.stdout or ""
            if is_win and is_v6:
                arp_out = "\n".join(ln for ln in arp_out.splitlines() if bare_host.lower() in ln.lower())
            m_mac = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", arp_out)
            if m_mac:
                cand = m_mac.group(1).upper().replace("-", ":")
                if cand not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                    mac = cand
                    vendor = lookup_mac_vendor(mac)
        except (OSError, subprocess.SubprocessError):
            pass

    if not hostname:
        try:
            resolved, _, _ = socket.gethostbyaddr(bare_host)
            if resolved and resolved != bare_host:
                hostname = resolved
        except OSError:
            pass

    if not hostname and is_win and not is_v6 and (icmp_alive or mac):
        try:
            nb = subprocess.run(["nbtstat", "-A", bare_host], capture_output=True, text=True, timeout=1.5, check=False)
            for line in (nb.stdout or "").splitlines():
                m_nb = re.match(r"^\s*([A-Za-z0-9._-]+)\s+<00>\s+UNIQUE", line)
                if m_nb:
                    hostname = m_nb.group(1).strip()
                    break
        except (OSError, subprocess.SubprocessError):
            pass

    return {
        "ip": bare_host,
        "ip_version": 6 if is_v6 else 4,
        "is_local_machine": is_self,
        "icmp_alive": icmp_alive,
        "arp_alive": bool(mac),
        "rtt_ms": rtt_ms,
        "ttl": ttl,
        "mac": mac,
        "vendor": vendor,
        "hostname": hostname,
    }


def is_network_target(raw: str) -> bool:
    candidate = _strip_ipv6_brackets(raw)
    if not candidate:
        return False
    if candidate.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    try:
        ipaddress.ip_network(candidate, strict=False)
        return True
    except ValueError:
        pass
    return bool(HOSTNAME_RE.match(candidate))


def parse_network_targets(target_spec: str, max_hosts: int = MAX_HOSTS_PER_SCAN) -> list[str]:
    spec = _strip_ipv6_brackets(target_spec)
    if not spec:
        raise ValueError("Empty network target.")
    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        if net.num_addresses > max_hosts:
            raise ValueError(
                f"CIDR range {spec} spans {net.num_addresses} addresses; maximum allowed per scan is {max_hosts} "
                "(IPv4 /16 or IPv6 /112)."
            )
        hosts = [str(ip) for ip in net.hosts()]
        return hosts or [str(net.network_address)]
    return [spec]


def parse_ports(ports_spec: str | None) -> list[int]:
    if not ports_spec:
        return list(DEFAULT_SCAN_PORTS)
    ports: set[int] = set()
    for part in ports_spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            lo_s, hi_s = token.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi > 65535 or lo > hi:
                raise ValueError(f"Invalid port range: '{token}'")
            ports.update(range(lo, hi + 1))
        else:
            p = int(token)
            if p < 1 or p > 65535:
                raise ValueError(f"Port out of range (1-65535): {p}")
            ports.add(p)
    if not ports:
        raise ValueError("No valid ports specified.")
    if len(ports) > MAX_PORTS_PER_HOST:
        raise ValueError(f"Requested {len(ports)} ports; maximum allowed per scan is {MAX_PORTS_PER_HOST}.")
    return sorted(ports)


HTTP_SERVER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Apache httpd", re.compile(r"Apache(?:/([0-9]+\.[0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("nginx", re.compile(r"\bnginx(?:/([0-9]+\.[0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("OpenResty", re.compile(r"openresty(?:/([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.IGNORECASE)),
    ("lighttpd", re.compile(r"lighttpd(?:/([0-9]+\.[0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("Microsoft-IIS", re.compile(r"Microsoft-IIS(?:/([0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("Microsoft-HTTPAPI", re.compile(r"Microsoft-HTTPAPI(?:/([0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("Jetty", re.compile(r"Jetty\(([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
    ("Apache Tomcat", re.compile(r"Apache-Coyote(?:/([0-9]+\.[0-9]+))?|Tomcat(?:/([0-9]+\.[0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("Werkzeug", re.compile(r"Werkzeug(?:/([0-9]+\.[0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("gunicorn", re.compile(r"gunicorn(?:/([0-9]+\.[0-9]+\.[0-9]+))?", re.IGNORECASE)),
    ("uvicorn", re.compile(r"\buvicorn\b", re.IGNORECASE)),
    ("Squid", re.compile(r"squid(?:/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?", re.IGNORECASE)),
    ("Caddy", re.compile(r"\bCaddy\b", re.IGNORECASE)),
    ("Python SimpleHTTP", re.compile(r"SimpleHTTP/([0-9]+\.[0-9]+)", re.IGNORECASE)),
)


def parse_service_banner(port: int, banner: str, is_tls: bool = False) -> tuple[str, str, str]:
    """Protocol-agnostic banner & HTTP response parser working on ANY port number."""
    default_svc = WELL_KNOWN_SERVICES.get(port, f"tcp/{port}")
    text = banner.strip()
    if not text:
        return ("https" if is_tls else default_svc), "", ""

    # SSH: OpenSSH / Dropbear
    m = re.search(r"SSH-\d+\.\d+-OpenSSH[_-]([0-9]+\.[0-9]+(?:p\d+)?)", text, re.IGNORECASE)
    if m:
        return "ssh", "OpenSSH", m.group(1)
    m = re.search(r"SSH-\d+\.\d+-dropbear[_-]([0-9]+\.[0-9]+)", text, re.IGNORECASE)
    if m:
        return "ssh", "Dropbear", m.group(1)
    m = re.search(r"SSH-\d+\.\d+-([^\s\r\n]+)", text, re.IGNORECASE)
    if m:
        return "ssh", m.group(1), ""

    # FTP: vsFTPd / ProFTPD / Pure-FTPd
    m = re.search(r"\bvsFTPd\s+([0-9]+\.[0-9]+\.[0-9]+)", text, re.IGNORECASE)
    if m:
        return "ftp", "vsFTPd", m.group(1)
    m = re.search(r"\bProFTPD\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]?)", text, re.IGNORECASE)
    if m:
        return "ftp", "ProFTPD", m.group(1)
    m = re.search(r"\bPure-FTPd\b", text, re.IGNORECASE)
    if m:
        return "ftp", "Pure-FTPd", ""

    # HTTP / HTTPS on ANY port (including non-standard ports like 8899!)
    is_http = text.upper().startswith("HTTP/") or bool(re.search(r"(?im)^(Server|Content-Type|X-Powered-By):", text))
    if is_http:
        http_svc = "https" if (is_tls or port in IMPLICIT_TLS_PORTS) else (default_svc if "http" in default_svc else "http")
        m_srv = re.search(r"(?im)^Server:\s*([^\r\n]+)", text)
        if m_srv:
            srv = m_srv.group(1).strip()
            for prod_name, rx in HTTP_SERVER_PATTERNS:
                pm = rx.search(srv)
                if pm:
                    ver = next((g for g in pm.groups() if g), "")
                    return http_svc, prod_name, ver
            token = srv.split()[0]
            if "/" in token:
                p_name, p_ver = token.split("/", 1)
                return http_svc, p_name, p_ver
            return http_svc, token, ""

        m_xpb = re.search(r"(?im)^X-Powered-By:\s*PHP/([0-9]+\.[0-9]+\.[0-9]+)", text)
        if m_xpb:
            return http_svc, "PHP", m_xpb.group(1)
        return http_svc, "HTTP Server", ""

    # SMTP / IMAP / POP3
    m = re.search(r"\bExim\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text, re.IGNORECASE)
    if m:
        return "smtp", "Exim", m.group(1)
    m = re.search(r"\bPostfix\b", text, re.IGNORECASE)
    if m:
        return "smtp", "Postfix", ""
    m = re.search(r"\bDovecot\b", text, re.IGNORECASE)
    if m:
        return "imap", "Dovecot", ""

    # MySQL / MariaDB
    m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)(?:-MariaDB)?", text)
    if m and (port == 3306 or "mysql" in text.lower() or "mariadb" in text.lower()):
        prod = "MariaDB" if "mariadb" in text.lower() else "MySQL"
        return "mysql", prod, m.group(1)

    # Redis / Memcached
    if text.startswith(("-NOAUTH", "-DENIED", "-ERR", "+PONG", "$")) or "redis_version:" in text:
        rm = re.search(r"redis_version:([0-9]+\.[0-9]+\.[0-9]+)", text)
        return "redis", "Redis", rm.group(1) if rm else ""
    if "STAT version " in text:
        mm = re.search(r"STAT version ([0-9]+\.[0-9]+\.[0-9]+)", text)
        return "memcached", "Memcached", mm.group(1) if mm else ""

    return default_svc, "", ""


# Loaded from `aegisscan/data/cve_database.json` (139+ curated network service signatures)
SERVICE_CVE_SIGNATURES = load_cve_database()[0]


PORT_EXPOSURE_RULES: dict[int, tuple[Severity, str, str, str, str]] = {
    21: (
        Severity.HIGH, "CWE-319", "Plaintext FTP service open on TCP/21",
        "FTP transmits credentials and data in cleartext over the network, exposing accounts to sniffing and brute-force attacks.",
        "1. Stop & disable FTP daemon: `sudo systemctl disable --now vsftpd`.\n2. Close TCP/21: `sudo ufw deny 21/tcp` | PowerShell: `New-NetFirewallRule -DisplayName 'Close FTP 21' -Direction Inbound -LocalPort 21 -Protocol TCP -Action Block`.\n3. Migrate file transfers to SFTP (SSH port 22).",
    ),
    23: (
        Severity.CRITICAL, "CWE-319", "Unencrypted Telnet remote administration open on TCP/23",
        "Telnet exposes full interactive login credentials and shell sessions in plaintext.",
        "1. Disable Telnet immediately: `sudo systemctl disable --now telnet.socket inetd`.\n2. Block TCP/23 at host & perimeter firewalls: `sudo ufw deny 23/tcp`.\n3. Use OpenSSH (TCP/22) with Ed25519 keys.",
    ),
    111: (
        Severity.MEDIUM, "CWE-284", "ONC RPC portmapper (rpcbind) exposed on TCP/111",
        "rpcbind enumerates active RPC services such as NFS/NIS and can aid network reconnaissance.",
        "1. Disable `rpcbind` if NFSv3 is unused (`sudo systemctl disable --now rpcbind.socket rpcbind`).\n2. Block inbound TCP/UDP 111 (`sudo ufw deny 111`).",
    ),
    135: (
        Severity.MEDIUM, "CWE-284", "Microsoft RPC Endpoint Mapper exposed on TCP/135",
        "Exposed MSRPC allows remote enumeration of DCOM/RPC services and expands lateral-movement surface.",
        "1. Block inbound TCP/135 from untrusted networks in Windows Defender Firewall: `New-NetFirewallRule -DisplayName 'Block Inbound RPC 135' -Direction Inbound -LocalPort 135 -Protocol TCP -Action Block`.\n2. Restrict RPC communication strictly to internal Domain/Management VLANs.",
    ),
    139: (
        Severity.HIGH, "CWE-284", "Legacy NetBIOS Session Service open on TCP/139",
        "NetBIOS over TCP/IP facilitates legacy SMB session enumeration and lateral movement.",
        "1. Disable NetBIOS over TCP/IP in Windows Network Adapter IPv4 WINS settings.\n2. Block inbound TCP/139: `New-NetFirewallRule -DisplayName 'Block NetBIOS 139' -Direction Inbound -LocalPort 139 -Protocol TCP -Action Block`.",
    ),
    445: (
        Severity.HIGH, "CWE-284", "SMB File Sharing service exposed on TCP/445",
        "Network-reachable SMB is a primary vector for lateral movement, credential relay, and worms if unpatched.",
        "1. Block inbound TCP/445 on untrusted interfaces (`New-NetFirewallRule -DisplayName 'Block Inbound SMB 445' -Direction Inbound -LocalPort 445 -Protocol TCP -Action Block` / `sudo ufw deny 445/tcp`).\n2. Ensure SMBv1 is disabled (`Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart`).\n3. Enforce SMB signing (`Set-SmbServerConfiguration -RequireSecuritySignature $true -Force`).",
    ),
    554: (
        Severity.MEDIUM, "CWE-319", "RTSP video/media stream exposed on TCP/554",
        "Network cameras and media servers on TCP/554 often ship with default credentials or unencrypted streams.",
        "1. Require strong RTSP digest credentials, update camera/NVR firmware, and isolate cameras on a non-routed VLAN.",
    ),
    873: (
        Severity.HIGH, "CWE-284", "Rsync file synchronization daemon exposed on TCP/873",
        "Misconfigured anonymous rsync modules allow bulk file theft or unauthorized writes.",
        "1. Run rsync over SSH rather than daemon mode (`sudo systemctl disable --now rsync`).\n2. Restrict TCP/873 via `sudo ufw deny 873/tcp`.",
    ),
    2049: (
        Severity.HIGH, "CWE-284", "Network File System (NFS) exposed on TCP/2049",
        "Exposed NFS shares (`no_root_squash` or wildcard exports) risk unauthorized filesystem mounting.",
        "1. Audit `/etc/exports` to remove `*` wildcards and enforce `root_squash`.\n2. Restrict TCP/2049 strictly to authorized peers (`sudo ufw deny 2049/tcp`).",
    ),
    2375: (
        Severity.CRITICAL, "CWE-306", "Unencrypted Docker Engine API exposed on TCP/2375",
        "TCP/2375 exposes the Docker daemon without TLS or authentication, granting trivial host-root takeover.",
        "1. Remove `-H tcp://0.0.0.0:2375` so Docker binds solely to `unix:///var/run/docker.sock`.\n2. Restart Docker and block TCP/2375 (`sudo ufw deny 2375/tcp`).",
    ),
    1433: (
        Severity.HIGH, "CWE-284", "Microsoft SQL Server exposed on TCP/1433",
        "Direct network access to MSSQL risks `sa` credential brute-forcing and xp_cmdshell post-exploitation.",
        "1. Restrict TCP/1433 to application server IPs via Windows Firewall, enforce TLS, and disable `xp_cmdshell`.",
    ),
    3306: (
        Severity.HIGH, "CWE-284", "MySQL / MariaDB database exposed on TCP/3306",
        "Database port reachable over the network increases risk of credential brute-forcing and pre-auth flaws.",
        "1. Set `bind-address = 127.0.0.1` in `mysqld.cnf` and restart MySQL.\n2. Block external TCP/3306 (`sudo ufw deny 3306/tcp`) and require TLS.",
    ),
    3389: (
        Severity.HIGH, "CWE-284", "Remote Desktop Protocol (RDP) exposed on TCP/3389",
        "Direct RDP exposure is a leading entry point for ransomware password spraying and RDP protocol exploits.",
        "1. Place RDP behind a VPN (WireGuard/OpenVPN) and block public TCP/3389.\n2. Enforce Network Level Authentication (NLA) and account lockout thresholds.",
    ),
    5432: (
        Severity.HIGH, "CWE-284", "PostgreSQL database exposed on TCP/5432",
        "PostgreSQL is reachable over the network rather than restricted to local/private application tiers.",
        "1. Set `listen_addresses = 'localhost'` in `postgresql.conf` and enforce `hostssl` + `scram-sha-256` in `pg_hba.conf`.",
    ),
    5555: (
        Severity.CRITICAL, "CWE-306", "Android Debug Bridge (ADB) over Wi-Fi/TCP exposed on TCP/5555",
        "Network-exposed ADB allows remote shell execution and full device control.",
        "1. Turn OFF 'Wireless debugging' / 'ADB over network' in Developer Options or run `adb usb`.",
    ),
    5900: (
        Severity.HIGH, "CWE-284", "VNC Remote Framebuffer exposed on TCP/5900",
        "VNC frequently uses weak 8-character passwords or lacks transport encryption.",
        "1. Bind VNC strictly to localhost (`-localhost yes`), tunnel over SSH, and block TCP/5900.",
    ),
    5985: (
        Severity.HIGH, "CWE-284", "Windows Remote Management (WinRM HTTP) exposed on TCP/5985",
        "WinRM allows remote PowerShell administration and lateral movement if credentials are compromised.",
        "1. Disable WinRM if unneeded (`Disable-PSRemoting -Force`) or restrict TCP/5985 to jump-hosts.",
    ),
    6379: (
        Severity.CRITICAL, "CWE-284", "Redis datastore exposed on TCP/6379",
        "Network-exposed Redis instances risk unauthenticated data theft, SSH key injection, or RCE.",
        "1. Set `bind 127.0.0.1 -::1` and `protected-mode yes` in `redis.conf`.\n2. Require strong ACL passwords and run `sudo ufw deny 6379/tcp`.",
    ),
    7547: (
        Severity.HIGH, "CWE-284", "TR-069 Router Remote Management (CWMP) open on TCP/7547",
        "ISP TR-069 endpoints on consumer routers have historically suffered mass RCE vulnerabilities.",
        "1. Disable WAN/LAN CWMP / TR-069 remote management in router admin settings and update router firmware.",
    ),
    9100: (
        Severity.MEDIUM, "CWE-284", "RAW JetDirect Printer port open on TCP/9100",
        "Unauthenticated TCP/9100 allows arbitrary print jobs or PJL filesystem access on network printers.",
        "1. Disable unused RAW/9100 printing in favor of authenticated IPPS and isolate printers on a dedicated VLAN.",
    ),
    9200: (
        Severity.HIGH, "CWE-284", "Elasticsearch HTTP API exposed on TCP/9200",
        "Exposed Elasticsearch clusters without security enabled allow unauthenticated index dumping.",
        "1. Set `network.host: 127.0.0.1` and `xpack.security.enabled: true` in `elasticsearch.yml`.",
    ),
    27017: (
        Severity.CRITICAL, "CWE-284", "MongoDB database exposed on TCP/27017",
        "Network-accessible MongoDB instances are frequent targets for automated data extortion.",
        "1. Set `net.bindIp: 127.0.0.1` and `security.authorization: enabled` in `mongod.conf`, and block TCP/27017.",
    ),
}


def evaluate_open_port(
    obs: OpenPortObservation,
    offline: bool = True,
    warnings_out: list[str] | None = None,
) -> list[Finding]:
    """Evaluate a discovered open port, its service/version banner, and produce actionable remediation."""
    is_tls = bool(obs.tls_version or obs.tls_error)
    svc, product, version = parse_service_banner(obs.port, obs.banner, is_tls=is_tls)
    ver_label = f"{product} {version}".strip() if product else svc
    banner_line = obs.banner.splitlines()[0][:140] if obs.banner else "TCP handshake succeeded (no text banner)"
    snippet = f"{obs.host}:{obs.port}/tcp OPEN — Service: {svc}" + (f" ({ver_label})" if product else "") + f" | Banner: {banner_line}"

    findings: list[Finding] = []
    seen_cves: set[str] = set()

    if product and version:
        # 1a. Match built-in structured JSON CVE database (115+ service signatures)
        advisories = list(match_offline_service_cves(product, version))
        # 1b. Supplement with live NIST NVD v2.0 CPE API (250,000+ CVEs) when online
        if not offline:
            advisories.extend(query_nvd_cpe_live(product, version, warnings_out=warnings_out))

        for adv in advisories:
            if adv.cve in seen_cves:
                continue
            seen_cves.add(adv.cve)
            findings.append(
                Finding(
                    rule_id=f"AEGIS-SCAN-CVE-{obs.port}-{adv.cve}",
                    title=f"{adv.title} (detected `{product} {version}`)",
                    severity=adv.severity,
                    category=EngineCategory.NETWORK,
                    file_path=obs.host,
                    line=obs.port,
                    description=(
                        f"Port `{obs.port}/tcp` on `{obs.host}` advertised `{product} {version}`, "
                        f"matching `{adv.cve}` (CVSS {adv.cvss}, fixed in `{adv.fixed_for(version)}`)."
                    ),
                    remediation=adv.remediation,
                    cwe="CWE-1104",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    cve=adv.cve,
                    cvss=adv.cvss,
                    snippet=snippet,
                )
            )

    if obs.tls_error:
        findings.append(
            Finding(
                rule_id=f"AEGIS-SCAN-TLS-{obs.port}",
                title=f"Untrusted, expired, or self-signed TLS certificate on TCP/{obs.port}",
                severity=Severity.MEDIUM,
                category=EngineCategory.NETWORK,
                file_path=obs.host,
                line=obs.port,
                description=f"TLS certificate validation failed on `{obs.host}:{obs.port}` ({obs.tls_error}).",
                remediation=(
                    "1. Provision a valid CA-signed certificate (e.g. Let's Encrypt `certbot`) matching the hostname/SAN.\n"
                    "2. Enforce TLS 1.2 / TLS 1.3 only and enable automated certificate renewal."
                ),
                cwe="CWE-295",
                owasp="A02:2021-Cryptographic Failures",
                snippet=snippet,
            )
        )
    elif obs.tls_version in ("SSLv3", "TLSv1", "TLSv1.1"):
        findings.append(
            Finding(
                rule_id=f"AEGIS-SCAN-TLSVER-{obs.port}",
                title=f"Deprecated TLS protocol `{obs.tls_version}` negotiated on TCP/{obs.port}",
                severity=Severity.HIGH,
                category=EngineCategory.NETWORK,
                file_path=obs.host,
                line=obs.port,
                description=f"Service on `{obs.host}:{obs.port}` negotiated obsolete protocol `{obs.tls_version}`.",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1 in server configuration (`ssl_protocols TLSv1.2 TLSv1.3;`).",
                cwe="CWE-326",
                owasp="A02:2021-Cryptographic Failures",
                snippet=snippet,
            )
        )

    if obs.port in PORT_EXPOSURE_RULES:
        sev, cwe, title, desc, fix = PORT_EXPOSURE_RULES[obs.port]
        prod_ver = f"{product} {version}".strip()
        findings.append(
            Finding(
                rule_id=f"AEGIS-SCAN-PORT-{obs.port}",
                title=f"{title}" + (f" ({prod_ver})" if prod_ver else ""),
                severity=sev,
                category=EngineCategory.NETWORK,
                file_path=obs.host,
                line=obs.port,
                description=desc,
                remediation=fix,
                cwe=cwe,
                owasp="A05:2021-Security Misconfiguration",
                snippet=snippet,
            )
        )
    else:
        if product and version:
            findings.append(
                Finding(
                    rule_id=f"AEGIS-SCAN-BANNER-{obs.port}",
                    title=f"Service version disclosure on TCP/{obs.port}: {product} {version}",
                    severity=Severity.LOW,
                    category=EngineCategory.NETWORK,
                    file_path=obs.host,
                    line=obs.port,
                    description=(
                        f"Open port `{obs.port}/tcp` exposes exact software version `{product} {version}`, "
                        "helping attackers fingerprint patch levels."
                    ),
                    remediation=_hardening_guidance_for_port(obs.port, svc),
                    cwe="CWE-200",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=snippet,
                )
            )
        elif not findings:
            findings.append(
                Finding(
                    rule_id=f"AEGIS-SCAN-OPEN-{obs.port}",
                    title=f"Open TCP port {obs.port} ({svc}" + (f" — {product}" if product else "") + ") detected",
                    severity=Severity.INFO,
                    category=EngineCategory.NETWORK,
                    file_path=obs.host,
                    line=obs.port,
                    description=f"TCP port `{obs.port}` (`{svc}`) accepted connections on `{obs.host}`.",
                    remediation=_hardening_guidance_for_port(obs.port, svc),
                    cwe="CWE-200",
                    snippet=snippet,
                )
            )

    return findings


def _hardening_guidance_for_port(port: int, svc: str) -> str:
    if port == 22 or svc == "ssh":
        return (
            "1. If SSH is unneeded, close it: `sudo systemctl disable --now ssh && sudo ufw deny 22/tcp`.\n"
            "2. Otherwise harden `/etc/ssh/sshd_config`: set `PermitRootLogin no`, `PasswordAuthentication no`, "
            "and restrict source IPs (`sudo ufw limit 22/tcp`)."
        )
    if svc == "http":
        return (
            f"1. Redirect plaintext HTTP on TCP/{port} to HTTPS with 301 Permanent Redirect and HSTS.\n"
            f"2. Suppress version banners (`server_tokens off;` in nginx / `ServerTokens Prod` in Apache).\n"
            f"3. If this port is a dev/internal server, bind it to `127.0.0.1` or close TCP/{port} on the firewall."
        )
    if svc == "https":
        return (
            f"1. Suppress version headers (`server_tokens off;` / `ServerTokens Prod`) and enforce TLS 1.2/1.3.\n"
            f"2. Configure HSTS, CSP, `X-Content-Type-Options: nosniff`, and run `aegisscan headers https://<host>:{port}` to verify."
        )
    return (
        f"1. Verify whether `{svc}` on TCP/{port} is required to be reachable on this interface.\n"
        f"2. If internal-only, bind the service to `127.0.0.1` or close inbound access (`sudo ufw deny {port}/tcp` / Windows Firewall)."
    )


def _probe_tls_http(host: str, port: int, timeout: float) -> tuple[str, str | None, str | None]:
    """Attempt a TLS handshake + HTTP HEAD probe on `(host, port)` (IPv4 or IPv6)."""
    bare_host = _strip_ipv6_brackets(host)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((bare_host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=bare_host) as ssock:
                tls_ver = ssock.version()
                req = f"HEAD / HTTP/1.1\r\nHost: {_format_http_host(bare_host)}\r\nUser-Agent: AegisScan/1.2\r\nConnection: close\r\n\r\n"
                ssock.sendall(req.encode("ascii", errors="ignore"))
                banner = ssock.recv(1024).decode("latin1", errors="ignore")
                return banner, tls_ver, None
    except ssl.SSLCertVerificationError as exc:
        return "", None, (exc.verify_message or "certificate verification failed")
    except OSError:
        return "", None, None


def probe_tcp_port(host: str, port: int, timeout: float = 1.5) -> tuple[str, OpenPortObservation | None]:
    """Port-agnostic multi-stage TCP service & version probe (supports IPv4 and IPv6).

    1. Connects via TCP (`closed` on RST, `filtered` on timeout).
    2. For implicit TLS ports, performs TLS handshake + HTTP HEAD.
    3. For ANY other port (e.g. `22`, `80`, `8899`), waits briefly for a server-speaks-first greeting
       (SSH, FTP, SMTP, MySQL); if the service stays silent (client-speaks-first protocol like HTTP
       on arbitrary port `8899`), automatically sends an HTTP `HEAD /` probe on the open socket!
    """
    bare_host = _strip_ipv6_brackets(host)
    try:
        sock = socket.create_connection((bare_host, port), timeout=timeout)
    except ConnectionRefusedError:
        return "closed", None
    except TimeoutError:
        return "filtered", None
    except OSError as exc:
        if getattr(exc, "winerror", None) == 10061:
            return "closed", None
        return "filtered", None

    banner = ""
    tls_ver: str | None = None
    tls_err: str | None = None

    if port in IMPLICIT_TLS_PORTS:
        sock.close()
        banner, tls_ver, tls_err = _probe_tls_http(bare_host, port, timeout)
    else:
        with sock:
            # Stage 1: Check if server speaks first (SSH, FTP, SMTP, POP3, MySQL, etc.)
            greet_wait = min(0.35, max(0.12, timeout * 0.35))
            sock.settimeout(greet_wait)
            try:
                first_bytes = sock.recv(512)
                banner = first_bytes.decode("latin1", errors="ignore")
            except TimeoutError:
                banner = ""
            except OSError:
                banner = ""

            # Stage 2: Port-agnostic HTTP probe on ANY silent TCP port (e.g. HTTP server on 8899!)
            if not banner:
                sock.settimeout(max(0.3, timeout - greet_wait))
                try:
                    req = f"HEAD / HTTP/1.1\r\nHost: {_format_http_host(bare_host, port)}\r\nUser-Agent: AegisScan/1.2\r\nConnection: close\r\n\r\n"
                    sock.sendall(req.encode("ascii", errors="ignore"))
                    raw_resp = sock.recv(1024)
                    # Detect TLS Alert record (\x15\x03) on custom HTTPS port (e.g. 8899 speaking TLS!)
                    if len(raw_resp) >= 2 and raw_resp[0] == 0x15 and raw_resp[1] == 0x03:
                        banner, tls_ver, tls_err = _probe_tls_http(bare_host, port, timeout)
                    else:
                        banner = raw_resp.decode("latin1", errors="ignore")
                except OSError:
                    pass

    return (
        "open",
        OpenPortObservation(
            host=bare_host,
            port=port,
            banner=banner,
            tls_version=tls_ver,
            tls_error=tls_err,
        ),
    )


def scan_network_targets(
    target_spec: str,
    ports: list[int] | None = None,
    timeout: float = 1.5,
    max_workers: int = 64,
    offline: bool = False,
    max_hosts: int = MAX_HOSTS_PER_SCAN,
) -> ScanReport:
    start = time.perf_counter()
    hosts = parse_network_targets(target_spec, max_hosts=max_hosts)
    port_list = ports or list(DEFAULT_SCAN_PORTS)
    scan_warnings: list[str] = []

    raw_profiles: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(32, max(1, len(hosts)))) as dpool:
        fut_map = {dpool.submit(discover_host_profile, h, min(1.5, timeout)): h for h in hosts}
        for fut in as_completed(fut_map):
            h = fut_map[fut]
            raw_profiles[h] = fut.result()

    probes = [(h, p) for h in hosts for p in port_list]
    findings: list[Finding] = []
    open_by_host: dict[str, list[OpenPortObservation]] = {h: [] for h in hosts}
    closed_count: dict[str, int] = {h: 0 for h in hosts}
    filtered_count: dict[str, int] = {h: 0 for h in hosts}

    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(probes)))) as pool:
        p_futs = {pool.submit(probe_tcp_port, h, p, timeout): (h, p) for h, p in probes}
        for p_fut in as_completed(p_futs):
            h, _ = p_futs[p_fut]
            res: Any = p_fut.result()
            if isinstance(res, tuple):
                state, obs = res
            else:
                obs = res
                state = "open" if obs is not None else "filtered"

            if state == "open" and obs is not None:
                open_by_host[h].append(obs)
                findings.extend(evaluate_open_port(obs, offline=offline, warnings_out=scan_warnings))
            elif state == "closed":
                closed_count[h] += 1
            else:
                filtered_count[h] += 1

    host_profiles: list[dict[str, Any]] = []
    for h in hosts:
        prof = raw_profiles[h]
        obs_list = sorted(open_by_host[h], key=lambda x: x.port)
        open_ports_set = {o.port for o in obs_list}
        closed_n = closed_count[h]
        filtered_n = filtered_count[h]

        alive = bool(prof["is_local_machine"] or prof["icmp_alive"] or prof["arp_alive"] or open_ports_set or closed_n > 0)
        reasons: list[str] = []
        if prof["is_local_machine"]:
            reasons.append("Local Interface")
        if prof["icmp_alive"]:
            reasons.append(f"ICMP Ping {prof['rtt_ms'] or 'OK'}")
        if prof["arp_alive"]:
            reasons.append("LAN ARP Layer-2")
        if open_ports_set:
            reasons.append(f"{len(open_ports_set)} Open TCP")
        elif closed_n > 0:
            reasons.append(f"{closed_n} TCP RST")

        status_str = f"ONLINE ({', '.join(reasons)})" if alive else "OFFLINE / UNREACHABLE (No ICMP, ARP, or TCP response)"
        os_guess = (
            infer_os_from_signals(
                prof["ttl"],
                open_ports_set,
                [o.banner for o in obs_list],
                hostname=str(prof["hostname"]),
                vendor=str(prof["vendor"]),
            )
            if alive
            else "N/A (Host Unreachable)"
        )

        services_summary = []
        for o in obs_list:
            svc, prod, ver = parse_service_banner(o.port, o.banner, is_tls=bool(o.tls_version or o.tls_error))
            services_summary.append(
                {
                    "port": o.port,
                    "service": svc,
                    "version": f"{prod} {ver}".strip(),
                    "banner": (o.banner.splitlines()[0][:100] if o.banner else ""),
                }
            )

        if alive or len(hosts) <= 4:
            host_profiles.append(
                {
                    "ip": h,
                    "alive": alive,
                    "status": status_str,
                    "hostname": prof["hostname"] or "Not advertised",
                    "mac": prof["mac"] or ("Local Loopback/NIC" if prof["is_local_machine"] else "Not in ARP (off-LAN or offline)"),
                    "vendor": prof["vendor"] or ("This Machine" if prof["is_local_machine"] else "N/A"),
                    "os_guess": os_guess,
                    "ttl": prof["ttl"],
                    "rtt_ms": prof["rtt_ms"] or "N/A",
                    "ports_probed": len(port_list),
                    "open_count": len(open_ports_set),
                    "closed_count": closed_n,
                    "filtered_count": filtered_n,
                    "open_services": services_summary,
                }
            )

    enrich_findings_with_threat_intel(findings, offline=offline, warnings_out=scan_warnings)
    sorted_findings = sorted(findings, key=finding_priority_key)

    return ScanReport(
        target_path=f"netscan://{target_spec} ({len(hosts)} host(s), {len(port_list)} port(s)/host)",
        scanned_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_seconds=time.perf_counter() - start,
        files_scanned=len(probes),
        findings=sorted_findings,
        engines_enabled=[EngineCategory.NETWORK.value],
        host_profiles=host_profiles,
        warnings=scan_warnings,
    )
