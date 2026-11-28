"""Authorized Network Host Discovery, Port, Service Version, CVE & Remediation Scanner."""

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
from datetime import datetime, timezone
from typing import Any

from aegisscan.models import EngineCategory, Finding, ScanReport, Severity

# 55 high-signal ports covering Servers, Databases, Windows, macOS/iOS, Android, Routers, Printers & IoT
DEFAULT_SCAN_PORTS: tuple[int, ...] = (
    21,     # FTP
    22,     # SSH
    23,     # Telnet
    25,     # SMTP
    53,     # DNS
    80,     # HTTP
    110,    # POP3
    111,    # RPCBind
    135,    # MSRPC
    139,    # NetBIOS-SSN
    143,    # IMAP
    389,    # LDAP
    443,    # HTTPS
    445,    # SMB
    548,    # Apple AFP
    554,    # RTSP (IP Cameras / Media)
    631,    # IPP / CUPS Printing
    873,    # Rsync
    993,    # IMAPS
    995,    # POP3S
    1433,   # MSSQL
    1521,   # Oracle DB
    1883,   # MQTT (IoT)
    1900,   # UPnP / SSDP TCP
    2049,   # NFS
    2375,   # Docker Daemon API (unencrypted)
    2376,   # Docker Daemon TLS
    2869,   # Windows UPnP / ICSLAP
    3000,   # Node / Grafana / Dev Web
    3306,   # MySQL / MariaDB
    3389,   # RDP
    3689,   # Apple DAAP / iTunes
    5000,   # UPnP / AirPlay / Flask / Synology
    5357,   # Windows WSDAPI (Device Discovery)
    5432,   # PostgreSQL
    5555,   # Android ADB over TCP
    5900,   # VNC
    5985,   # WinRM HTTP
    5986,   # WinRM HTTPS
    6379,   # Redis
    7000,   # Apple AirPlay Receiver
    7547,   # TR-069 Router CWMP
    8000,   # HTTP-Alt
    8008,   # Google Cast / Chromecast HTTP
    8009,   # Google Cast / AJP
    8080,   # HTTP-Proxy / Web Admin
    8123,   # Home Assistant
    8443,   # HTTPS-Alt
    8888,   # Web Admin Alt
    9000,   # Portainer / PHP-FPM / SonarQube
    9090,   # Cockpit / Prometheus
    9100,   # JetDirect RAW Printer
    9200,   # Elasticsearch
    27017,  # MongoDB
    62078,  # Apple iOS Lockdownd (iPhone / iPad sync)
)

HTTP_LIKE_PORTS = {80, 443, 631, 3000, 5000, 5357, 5985, 5986, 7000, 7547, 8000, 8008, 8080, 8123, 8443, 8888, 9000, 9090, 9200}
TLS_LIKE_PORTS = {443, 993, 995, 2376, 5986, 8443}
MAX_HOSTS_PER_SCAN = 256
MAX_PORTS_PER_HOST = 10000

WELL_KNOWN_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds (SMB)",
    548: "afp (Apple Filing)",
    554: "rtsp (Camera/Media)",
    631: "ipp (Printer)",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle-tns",
    1883: "mqtt (IoT)",
    1900: "upnp",
    2049: "nfs",
    2375: "docker-api",
    2376: "docker-tls",
    2869: "ms-icslap (UPnP)",
    3000: "http-dev",
    3306: "mysql",
    3389: "ms-wbt-server (RDP)",
    3689: "daap",
    5000: "upnp/airplay/http",
    5357: "wsdapi (Windows HTTP)",
    5432: "postgresql",
    5555: "android-adb",
    5900: "vnc",
    5985: "winrm-http",
    5986: "winrm-https",
    6379: "redis",
    7000: "airplay",
    7547: "tr-069 (Router CWMP)",
    8000: "http-alt",
    8008: "google-cast-http",
    8009: "google-cast/ajp",
    8080: "http-proxy",
    8123: "home-assistant",
    8443: "https-alt",
    8888: "http-admin",
    9000: "http-mgmt",
    9090: "cockpit/http-mgmt",
    9100: "jetdirect-printer",
    9200: "elasticsearch",
    27017: "mongodb",
    62078: "iphone-sync (lockdownd)",
}

# Common IEEE MAC OUI Vendor prefixes (uppercase XX:XX:XX)
OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "24:0A:C4": "Espressif (ESP32/IoT)",
    "30:AE:A4": "Espressif (ESP32/IoT)",
    "A4:83:E7": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "BC:D0:74": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "AC:DE:48": "Apple, Inc.",
    "28:CF:E9": "Apple, Inc.",
    "D0:81:7A": "Apple, Inc.",
    "00:1A:11": "Google, Inc.",
    "3C:5A:B4": "Google, Inc.",
    "F4:F5:D8": "Google, Inc.",
    "28:39:5E": "Samsung Electronics",
    "50:01:BB": "Samsung Electronics",
    "8C:F5:A3": "Samsung Electronics",
    "BC:14:85": "Samsung Electronics",
    "64:CC:2E": "Xiaomi Communications",
    "28:6C:07": "Xiaomi Communications",
    "F8:A4:5F": "Xiaomi Communications",
    "E8:98:47": "Xiaomi Communications",
    "7C:1D:D9": "Xiaomi Communications",
    "D4:76:EA": "ZTE Corporation",
    "CC:7B:35": "ZTE Corporation",
    "70:7B:E8": "Huawei Technologies",
    "C8:D1:5E": "Huawei Technologies",
    "00:E0:FC": "Huawei Technologies",
    "48:46:FB": "Huawei Technologies",
    "88:28:B3": "Huawei Technologies",
    "EC:08:6B": "TP-Link Technologies",
    "50:C7:BF": "TP-Link Technologies",
    "B0:BE:76": "TP-Link Technologies",
    "C0:25:E9": "TP-Link Technologies",
    "14:CC:20": "TP-Link Technologies",
    "04:D9:F5": "ASUS",
    "2C:FD:A1": "ASUS",
    "00:E0:4C": "Realtek Semiconductor",
    "54:E1:AD": "Lenovo / LCFC",
    "3C:97:0E": "Lenovo / Wistron",
    "F8:75:A4": "Dell Inc.",
    "00:14:22": "Dell Inc.",
    "3C:D9:2B": "Hewlett Packard",
    "A0:D3:C1": "Hewlett Packard",
    "00:1B:21": "Intel Corporate",
    "3C:9C:0F": "Intel Corporate",
    "8C:8D:28": "Intel Corporate",
    "A4:34:D9": "Intel Corporate",
    "DC:FB:48": "Intel Corporate",
    "78:8A:20": "Ubiquiti Inc.",
    "F0:9F:C2": "Ubiquiti Inc.",
    "4C:5E:0C": "MikroTik",
    "CC:2D:E0": "MikroTik",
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
    """Resolve a MAC address to a vendor or detect Wi-Fi MAC randomization (iOS/Android/Windows 11)."""
    clean = mac.strip().upper().replace("-", ":")
    parts = clean.split(":")
    if len(parts) != 6:
        return ""
    prefix = ":".join(parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]

    try:
        first_byte = int(parts[0], 16)
        # IEEE 802 locally administered unicast bit (0x02) -> Randomized Private Wi-Fi Address
        if (first_byte & 0x02) and not (first_byte & 0x01):
            return "Randomized Private MAC (iOS / Android / Modern Wi-Fi Client)"
    except ValueError:
        pass

    if allow_online:
        try:
            url = f"https://api.macvendors.com/{urllib.parse.quote(prefix)}"
            req = urllib.request.Request(url, headers={"User-Agent": "AegisScan/1.0"})
            with urllib.request.urlopen(req, timeout=0.9) as resp:
                vendor_name = resp.read(128).decode("utf-8", errors="ignore").strip()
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
    """Estimate target OS/device class from open ports, banners, hostname/vendor, and ICMP IPv4 TTL."""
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


def discover_host_profile(host: str, timeout: float = 1.2) -> dict[str, Any]:
    """Gather ICMP reachability, RTT, TTL, LAN ARP MAC/Vendor, and Reverse DNS / NetBIOS hostname."""
    sys_name = platform.system().lower()
    is_win = sys_name == "windows"

    icmp_alive = False
    rtt_ms: str = ""
    ttl: int | None = None
    mac = ""
    vendor = ""
    hostname = ""

    # Check if `host` is one of the local machine's own IP addresses
    is_self = host.lower() in ("127.0.0.1", "::1", "localhost")
    if not is_self:
        try:
            _, _, local_ips = socket.gethostbyname_ex(socket.gethostname())
            if host in local_ips:
                is_self = True
                hostname = platform.node() or socket.gethostname()
        except OSError:
            pass

    # 1. ICMP Echo check (also populates OS ARP table for LAN neighbors)
    ping_cmd = (
        ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
        if is_win
        else ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    )
    try:
        p = subprocess.run(ping_cmd, capture_output=True, text=True, timeout=timeout + 1.5, check=False)
        out = p.stdout or ""
        m_ttl = re.search(r"(?i)\bttl[=:](\d+)", out)
        if m_ttl:
            icmp_alive = True
            ttl = int(m_ttl.group(1))
        m_rtt = re.search(r"(?i)(?:time|zeit|temps)[=<]\s*(\d+\s*ms)", out)
        if m_rtt:
            rtt_ms = m_rtt.group(1).replace(" ", "")
        elif icmp_alive and "<1ms" in out.lower():
            rtt_ms = "<1ms"
    except (OSError, subprocess.SubprocessError):
        pass

    # 2. ARP Layer-2 MAC lookup for local subnet targets
    if not is_self:
        arp_cmd = ["arp", "-a", host] if is_win else ["ip", "neigh", "show", host]
        try:
            ap = subprocess.run(arp_cmd, capture_output=True, text=True, timeout=2.0, check=False)
            arp_out = ap.stdout or ""
            m_mac = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", arp_out)
            if m_mac:
                cand = m_mac.group(1).upper().replace("-", ":")
                if cand not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                    mac = cand
                    vendor = lookup_mac_vendor(mac)
        except (OSError, subprocess.SubprocessError):
            pass

    # 3. Reverse DNS lookup
    if not hostname:
        try:
            resolved, _, _ = socket.gethostbyaddr(host)
            if resolved and resolved != host:
                hostname = resolved
        except OSError:
            pass

    # 4. Windows NetBIOS workstation name fallback for LAN hosts
    if not hostname and is_win and (icmp_alive or mac):
        try:
            nb = subprocess.run(["nbtstat", "-A", host], capture_output=True, text=True, timeout=1.5, check=False)
            for line in (nb.stdout or "").splitlines():
                m_nb = re.match(r"^\s*([A-Za-z0-9._-]+)\s+<00>\s+UNIQUE", line)
                if m_nb:
                    hostname = m_nb.group(1).strip()
                    break
        except (OSError, subprocess.SubprocessError):
            pass

    return {
        "ip": host,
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
    """Return True if `raw` is an IP address, CIDR network, `localhost`, or FQDN."""
    candidate = raw.strip()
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


def parse_network_targets(target_spec: str) -> list[str]:
    """Expand an IP, hostname, or CIDR block (up to /24 = 256 hosts) into target strings."""
    spec = target_spec.strip()
    if not spec:
        raise ValueError("Empty network target.")

    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        if net.num_addresses > MAX_HOSTS_PER_SCAN:
            raise ValueError(
                f"CIDR range {spec} spans {net.num_addresses} addresses; maximum allowed per scan is {MAX_HOSTS_PER_SCAN} (/24)."
            )
        hosts = [str(ip) for ip in net.hosts()]
        return hosts or [str(net.network_address)]

    return [spec]


def parse_ports(ports_spec: str | None) -> list[int]:
    """Parse comma-separated ports and ranges (e.g. '21,22,80,8000-8010' or '1-1024')."""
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


def _ver_tuple(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", ver)
    return tuple(int(n) for n in nums[:4])


def parse_service_banner(port: int, banner: str) -> tuple[str, str, str]:
    """Extract (service_name, product_name, version) from a captured protocol banner or HTTP response."""
    default_svc = WELL_KNOWN_SERVICES.get(port, f"tcp/{port}")
    text = banner.strip()
    if not text:
        return default_svc, "", ""

    m = re.search(r"SSH-\d+\.\d+-OpenSSH[_-]([0-9]+\.[0-9]+(?:p\d+)?)", text, re.IGNORECASE)
    if m:
        return "ssh", "OpenSSH", m.group(1)

    m = re.search(r"SSH-\d+\.\d+-([^\s\r\n]+)", text, re.IGNORECASE)
    if m:
        return "ssh", m.group(1), ""

    m = re.search(r"\bvsFTPd\s+([0-9]+\.[0-9]+\.[0-9]+)", text, re.IGNORECASE)
    if m:
        return "ftp", "vsFTPd", m.group(1)

    m = re.search(r"\bProFTPD\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]?)", text, re.IGNORECASE)
    if m:
        return "ftp", "ProFTPD", m.group(1)

    m = re.search(r"(?im)^Server:\s*([^\r\n]+)", text)
    if m:
        srv = m.group(1).strip()
        am = re.search(r"Apache(?:/([0-9]+\.[0-9]+\.[0-9]+))?", srv, re.IGNORECASE)
        if am:
            return default_svc, "Apache httpd", am.group(1) or ""
        nm = re.search(r"nginx(?:/([0-9]+\.[0-9]+\.[0-9]+))?", srv, re.IGNORECASE)
        if nm:
            return default_svc, "nginx", nm.group(1) or ""
        im = re.search(r"Microsoft-IIS(?:/([0-9]+\.[0-9]+))?", srv, re.IGNORECASE)
        if im:
            return default_svc, "Microsoft-IIS", im.group(1) or ""
        hm = re.search(r"Microsoft-HTTPAPI(?:/([0-9]+\.[0-9]+))?", srv, re.IGNORECASE)
        if hm:
            return default_svc, "Microsoft-HTTPAPI", hm.group(1) or ""
        return default_svc, srv.split()[0], ""

    m = re.search(r"\bExim\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text, re.IGNORECASE)
    if m:
        return "smtp", "Exim", m.group(1)
    if "postfix" in text.lower():
        return "smtp", "Postfix", ""

    m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)(?:-MariaDB)?", text)
    if m and (port == 3306 or "mysql" in text.lower() or "mariadb" in text.lower()):
        prod = "MariaDB" if "mariadb" in text.lower() else "MySQL"
        return "mysql", prod, m.group(1)

    if text.startswith(("-NOAUTH", "-DENIED", "+PONG", "$")) or "redis_version:" in text:
        rm = re.search(r"redis_version:([0-9]+\.[0-9]+\.[0-9]+)", text)
        return "redis", "Redis", rm.group(1) if rm else ""

    return default_svc, "", ""


SERVICE_CVE_SIGNATURES: tuple[tuple[str, tuple[int, ...], tuple[int, ...], str, float, Severity, str, str], ...] = (
    (
        "vsFTPd",
        (2, 3, 4),
        (2, 3, 4),
        "CVE-2011-2523",
        9.8,
        Severity.CRITICAL,
        "vsFTPd 2.3.4 malicious backdoor version detected",
        (
            "1. Immediately stop the service: `sudo systemctl disable --now vsftpd`\n"
            "2. Block TCP port 21 at firewall: `sudo ufw deny 21/tcp` (Linux) or `New-NetFirewallRule -DisplayName 'Block FTP' -Direction Inbound -LocalPort 21 -Protocol TCP -Action Block` (Windows)\n"
            "3. Reinstall from verified OS repositories (`vsftpd >= 3.0.3`) or replace FTP entirely with OpenSSH SFTP."
        ),
    ),
    (
        "Apache httpd",
        (2, 4, 49),
        (2, 4, 50),
        "CVE-2021-41773",
        9.8,
        Severity.CRITICAL,
        "Apache HTTP Server 2.4.49/2.4.50 Path Traversal & RCE",
        (
            "1. Upgrade Apache HTTP Server immediately to `>= 2.4.58` via OS package manager (`sudo apt update && sudo apt install --only-upgrade apache2`).\n"
            "2. Verify `<Directory /> Require all denied </Directory>` is active in `apache2.conf` / `httpd.conf`.\n"
            "3. Hide server version tokens: add `ServerTokens Prod` and `ServerSignature Off`, then reload Apache."
        ),
    ),
    (
        "Apache httpd",
        (2, 0, 0),
        (2, 4, 48),
        "CVE-2021-40438",
        9.0,
        Severity.HIGH,
        "Outdated Apache HTTP Server (< 2.4.51) vulnerable to multiple CVEs (incl. mod_proxy SSRF)",
        (
            "1. Upgrade Apache HTTP Server to the latest patched 2.4.x release (`>= 2.4.58`).\n"
            "2. Disable unused Apache modules (`a2dismod status autoindex proxy`) and set `ServerTokens Prod`."
        ),
    ),
    (
        "ProFTPD",
        (1, 3, 0),
        (1, 3, 5),
        "CVE-2015-3306",
        9.8,
        Severity.CRITICAL,
        "ProFTPD <= 1.3.5 unauthenticated mod_copy file read/write vulnerability",
        (
            "1. Upgrade ProFTPD to `>= 1.3.8` or disable `mod_copy` in `/etc/proftpd/proftpd.conf`.\n"
            "2. Close plaintext FTP port 21 (`sudo ufw deny 21/tcp`) and migrate file transfers to SFTP."
        ),
    ),
    (
        "OpenSSH",
        (1, 0),
        (7, 7),
        "CVE-2018-15473",
        7.5,
        Severity.HIGH,
        "Legacy OpenSSH (< 7.8) exposed with multiple known vulnerabilities",
        (
            "1. Upgrade `openssh-server` to a supported release (`>= 9.8p1`) via your OS package manager.\n"
            "2. Harden `/etc/ssh/sshd_config`: set `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3`.\n"
            "3. Restrict TCP port 22 to trusted management/VPN IPs: `sudo ufw allow from <ADMIN_IP> to any port 22 proto tcp`."
        ),
    ),
    (
        "OpenSSH",
        (8, 5),
        (9, 7),
        "CVE-2024-6387",
        8.1,
        Severity.HIGH,
        "OpenSSH (8.5p1 - 9.7p1) potentially affected by RegreSSHion signal handler race condition",
        (
            "1. Apply vendor security patches or upgrade OpenSSH to `>= 9.8p1` (verify distro backport level via `dpkg -l openssh-server`).\n"
            "2. Temporary mitigation if unpatched: set `LoginGraceTime 0` in `/etc/ssh/sshd_config` and restart `sshd`.\n"
            "3. Restrict SSH port 22 access via firewall/VPN allowlists."
        ),
    ),
    (
        "nginx",
        (0, 6, 18),
        (1, 20, 0),
        "CVE-2021-23017",
        7.7,
        Severity.HIGH,
        "Outdated nginx (< 1.20.1) vulnerable to DNS resolver off-by-one heap write",
        (
            "1. Upgrade nginx to current stable (`>= 1.24.0` / `1.26.x`).\n"
            "2. Suppress version disclosure by adding `server_tokens off;` inside the `http {}` block of `/etc/nginx/nginx.conf`."
        ),
    ),
    (
        "Exim",
        (4, 0, 0),
        (4, 94, 1),
        "CVE-2020-28018",
        9.8,
        Severity.CRITICAL,
        "Outdated Exim MTA (< 4.94.2) vulnerable to '21Nails' remote code execution",
        (
            "1. Upgrade Exim immediately to `>= 4.97`.\n"
            "2. If external mail reception is unnecessary, bind Exim to `127.0.0.1` (`local_interfaces = 127.0.0.1`) and close port 25 (`sudo ufw deny 25/tcp`)."
        ),
    ),
)


PORT_EXPOSURE_RULES: dict[int, tuple[Severity, str, str, str, str]] = {
    21: (
        Severity.HIGH,
        "CWE-319",
        "Plaintext FTP service open on TCP/21",
        "FTP transmits credentials and data in cleartext over the network, exposing accounts to sniffing and brute-force attacks.",
        (
            "1. Stop & disable FTP daemon: `sudo systemctl disable --now vsftpd` (or stop IIS FTP Service on Windows).\n"
            "2. Close TCP/21 on firewall: `sudo ufw deny 21/tcp` | PowerShell: `New-NetFirewallRule -DisplayName 'Close FTP 21' -Direction Inbound -LocalPort 21 -Protocol TCP -Action Block`.\n"
            "3. Migrate file transfers to SFTP (SSH port 22) or FTPS with TLS 1.2+."
        ),
    ),
    23: (
        Severity.CRITICAL,
        "CWE-319",
        "Unencrypted Telnet remote administration open on TCP/23",
        "Telnet exposes full interactive login credentials and shell sessions in plaintext.",
        (
            "1. Disable Telnet immediately: `sudo systemctl disable --now telnet.socket inetd` | PowerShell: `Stop-Service TlntSvr -Force; Set-Service TlntSvr -StartupType Disabled`.\n"
            "2. Block TCP/23 at host & perimeter firewalls: `sudo ufw deny 23/tcp`.\n"
            "3. Use OpenSSH (TCP/22) with Ed25519 key-based authentication instead."
        ),
    ),
    111: (
        Severity.MEDIUM,
        "CWE-284",
        "ONC RPC portmapper (rpcbind) exposed on TCP/111",
        "rpcbind enumerates active RPC services such as NFS/NIS and can aid network reconnaissance.",
        "1. Disable `rpcbind` if NFSv3 is unused (`sudo systemctl disable --now rpcbind.socket rpcbind`).\n2. Block inbound TCP/UDP 111 (`sudo ufw deny 111`).",
    ),
    135: (
        Severity.MEDIUM,
        "CWE-284",
        "Microsoft RPC Endpoint Mapper exposed on TCP/135",
        "Exposed MSRPC allows remote enumeration of DCOM/RPC services and expands lateral-movement surface.",
        (
            "1. Block inbound TCP/135 from untrusted networks in Windows Defender Firewall: `New-NetFirewallRule -DisplayName 'Block Inbound RPC 135' -Direction Inbound -LocalPort 135 -Protocol TCP -Action Block`.\n"
            "2. Restrict RPC communication strictly to internal Domain/Management VLANs."
        ),
    ),
    139: (
        Severity.HIGH,
        "CWE-284",
        "Legacy NetBIOS Session Service open on TCP/139",
        "NetBIOS over TCP/IP facilitates legacy SMB session enumeration and lateral movement.",
        (
            "1. Disable NetBIOS over TCP/IP in Windows Network Adapter IPv4 WINS settings.\n"
            "2. Block inbound TCP/139: `New-NetFirewallRule -DisplayName 'Block NetBIOS 139' -Direction Inbound -LocalPort 139 -Protocol TCP -Action Block` (or `sudo ufw deny 139/tcp`)."
        ),
    ),
    445: (
        Severity.HIGH,
        "CWE-284",
        "SMB File Sharing service exposed on TCP/445",
        "Network-reachable SMB is a primary vector for lateral movement, credential relay, and worms if unpatched or misconfigured.",
        (
            "1. Block inbound TCP/445 on untrusted/public interfaces:\n"
            "   - Windows: `New-NetFirewallRule -DisplayName 'Block Inbound SMB 445' -Direction Inbound -LocalPort 445 -Protocol TCP -Action Block`\n"
            "   - Linux: `sudo ufw deny 445/tcp`\n"
            "2. Ensure legacy SMBv1 is disabled: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart`.\n"
            "3. Enforce SMB signing (`Set-SmbServerConfiguration -RequireSecuritySignature $true -Force`)."
        ),
    ),
    554: (
        Severity.MEDIUM,
        "CWE-319",
        "RTSP video/media stream exposed on TCP/554",
        "Network cameras and media servers on TCP/554 often ship with default credentials or unencrypted streams.",
        "1. Require strong RTSP digest credentials, update camera/NVR firmware, and isolate cameras on a non-routed VLAN.\n2. Block TCP/554 from untrusted networks.",
    ),
    873: (
        Severity.HIGH,
        "CWE-284",
        "Rsync file synchronization daemon exposed on TCP/873",
        "Misconfigured anonymous rsync modules allow bulk file theft or unauthorized writes.",
        "1. Run rsync over SSH rather than standalone daemon mode (`sudo systemctl disable --now rsync`).\n2. Restrict TCP/873 via `hosts allow` in `/etc/rsyncd.conf` and `sudo ufw deny 873/tcp`.",
    ),
    2049: (
        Severity.HIGH,
        "CWE-284",
        "Network File System (NFS) exposed on TCP/2049",
        "Exposed NFS shares (`no_root_squash` or wildcard exports) risk unauthorized filesystem mounting.",
        "1. Audit `/etc/exports` to remove `*` wildcards and enforce `root_squash`.\n2. Restrict TCP/2049 strictly to authorized subnet peers (`sudo ufw deny 2049/tcp`).",
    ),
    2375: (
        Severity.CRITICAL,
        "CWE-306",
        "Unencrypted Docker Engine API exposed on TCP/2375",
        "TCP/2375 exposes the Docker daemon without TLS or authentication, granting trivial host-root takeover via privileged containers.",
        (
            "1. Edit `/etc/docker/daemon.json` or systemd unit to remove `-H tcp://0.0.0.0:2375` and bind solely to `unix:///var/run/docker.sock`.\n"
            "2. Restart Docker (`sudo systemctl restart docker`) and block TCP/2375 (`sudo ufw deny 2375/tcp`).\n"
            "3. If remote Docker access is required, use SSH contexts (`ssh://user@host`) or mutual TLS (`--tlsverify`) on port 2376."
        ),
    ),
    1433: (
        Severity.HIGH,
        "CWE-284",
        "Microsoft SQL Server exposed on TCP/1433",
        "Direct network access to MSSQL risks `sa` credential brute-forcing and xp_cmdshell post-exploitation.",
        (
            "1. Restrict TCP/1433 to application server IPs only via Windows Firewall (`New-NetFirewallRule`) or network ACLs.\n"
            "2. Disable SQL Browser if unused, enforce encrypted connections (TLS), and disable `xp_cmdshell`."
        ),
    ),
    3306: (
        Severity.HIGH,
        "CWE-284",
        "MySQL / MariaDB database exposed on TCP/3306",
        "Database port reachable over the network increases risk of credential brute-forcing and pre-auth protocol vulnerabilities.",
        (
            "1. Bind MySQL to loopback in `/etc/mysql/mysql.conf.d/mysqld.cnf`: set `bind-address = 127.0.0.1` and run `sudo systemctl restart mysql`.\n"
            "2. Close external firewall access: `sudo ufw deny 3306/tcp` (or allow only specific app-tier IPs).\n"
            "3. Remove remote `'root'@'%'` accounts and require TLS (`require_secure_transport = ON`)."
        ),
    ),
    3389: (
        Severity.HIGH,
        "CWE-284",
        "Remote Desktop Protocol (RDP) exposed on TCP/3389",
        "Direct RDP exposure is a leading entry point for ransomware password spraying and RDP protocol exploits.",
        (
            "1. Place RDP behind a VPN (WireGuard/OpenVPN) or RD Gateway and block public TCP/3389 at the firewall.\n"
            "2. Enforce Network Level Authentication (NLA) in System Properties -> Remote.\n"
            "3. Enable Account Lockout thresholds (`net accounts /lockoutthreshold:5`) and restrict allowed source IPs in Windows Firewall."
        ),
    ),
    5432: (
        Severity.HIGH,
        "CWE-284",
        "PostgreSQL database exposed on TCP/5432",
        "PostgreSQL is reachable over the network rather than restricted to local/private application tiers.",
        (
            "1. Set `listen_addresses = 'localhost'` in `postgresql.conf` if remote clients are not required.\n"
            "2. Enforce `scram-sha-256` and `hostssl` rules in `pg_hba.conf`, and restrict TCP/5432 with `sudo ufw deny 5432/tcp`."
        ),
    ),
    5555: (
        Severity.CRITICAL,
        "CWE-306",
        "Android Debug Bridge (ADB) over Wi-Fi/TCP exposed on TCP/5555",
        "Network-exposed ADB allows unauthenticated or weakly prompted remote shell execution and full device control.",
        (
            "1. On the Android device, open Developer Options and turn OFF 'Wireless debugging' / 'ADB over network' immediately.\n"
            "2. Or connect via USB and run `adb usb` to disable TCP/5555 listening mode."
        ),
    ),
    5900: (
        Severity.HIGH,
        "CWE-284",
        "VNC Remote Framebuffer exposed on TCP/5900",
        "VNC frequently uses weak 8-character passwords or lacks transport encryption.",
        (
            "1. Bind VNC server strictly to localhost (`-localhost yes`) and tunnel access over SSH (`ssh -L 5900:127.0.0.1:5900 user@host`).\n"
            "2. Block direct inbound TCP/5900 on the firewall (`sudo ufw deny 5900/tcp`)."
        ),
    ),
    5985: (
        Severity.HIGH,
        "CWE-284",
        "Windows Remote Management (WinRM HTTP) exposed on TCP/5985",
        "WinRM allows remote PowerShell administration and lateral movement if credentials are compromised.",
        (
            "1. Disable WinRM if unneeded (`Disable-PSRemoting -Force` / `Stop-Service WinRM`).\n"
            "2. Otherwise enforce WinRM over HTTPS (5986) and restrict TCP/5985 to management jump-hosts in Windows Firewall."
        ),
    ),
    6379: (
        Severity.CRITICAL,
        "CWE-284",
        "Redis datastore exposed on TCP/6379",
        "Network-exposed Redis instances risk unauthenticated data theft, SSH key injection, or RCE via module loading.",
        (
            "1. In `/etc/redis/redis.conf`, set `bind 127.0.0.1 -::1` and `protected-mode yes`, then run `sudo systemctl restart redis`.\n"
            "2. Configure strong ACL authentication (`requirepass` / `ACL SETUSER`) and block external TCP/6379 (`sudo ufw deny 6379/tcp`)."
        ),
    ),
    7547: (
        Severity.HIGH,
        "CWE-284",
        "TR-069 Router Remote Management (CWMP) open on TCP/7547",
        "ISP TR-069 endpoints on consumer routers have historically suffered mass RCE vulnerabilities (e.g. Mirai variants).",
        "1. Log into router admin settings and disable WAN/LAN CWMP / TR-069 remote management if not required by your ISP.\n2. Update router firmware to the latest release.",
    ),
    9100: (
        Severity.MEDIUM,
        "CWE-284",
        "RAW JetDirect Printer port open on TCP/9100",
        "Unauthenticated TCP/9100 allows arbitrary print jobs, PJL filesystem access, or display manipulation on network printers.",
        "1. Disable unused RAW/9100 printing in printer settings in favor of authenticated IPPS.\n2. Isolate printers on a dedicated VLAN.",
    ),
    9200: (
        Severity.HIGH,
        "CWE-284",
        "Elasticsearch HTTP API exposed on TCP/9200",
        "Exposed Elasticsearch clusters without X-Pack security allow unauthenticated index dumping and modification.",
        (
            "1. Set `network.host: 127.0.0.1` in `/etc/elasticsearch/elasticsearch.yml` and enable `xpack.security.enabled: true`.\n"
            "2. Block inbound TCP/9200-9300 on perimeter firewalls (`sudo ufw deny 9200/tcp`)."
        ),
    ),
    27017: (
        Severity.CRITICAL,
        "CWE-284",
        "MongoDB database exposed on TCP/27017",
        "Network-accessible MongoDB instances are frequent targets for automated data extortion when authorization is misconfigured.",
        (
            "1. In `/etc/mongod.conf`, set `net.bindIp: 127.0.0.1` and enable `security.authorization: enabled`, then restart `mongod`.\n"
            "2. Block external TCP/27017 at the firewall (`sudo ufw deny 27017/tcp`)."
        ),
    ),
}


def evaluate_open_port(obs: OpenPortObservation) -> list[Finding]:
    """Evaluate a discovered open port, its service/version banner, and produce actionable remediation."""
    svc, product, version = parse_service_banner(obs.port, obs.banner)
    ver_label = f"{product} {version}".strip() if product else svc
    banner_line = obs.banner.splitlines()[0][:140] if obs.banner else "TCP handshake succeeded (no text banner)"
    snippet = f"{obs.host}:{obs.port}/tcp OPEN — Service: {svc}" + (f" ({ver_label})" if product else "") + f" | Banner: {banner_line}"

    findings: list[Finding] = []

    if product and version:
        vt = _ver_tuple(version)
        if vt:
            for sig_prod, v_min, v_max, cve_id, cvss_score, sev, title, fix in SERVICE_CVE_SIGNATURES:
                if product.lower() == sig_prod.lower() and v_min <= vt <= v_max:
                    findings.append(
                        Finding(
                            rule_id=f"AEGIS-SCAN-CVE-{obs.port}",
                            title=f"{title} (detected `{product} {version}`)",
                            severity=sev,
                            category=EngineCategory.NETWORK,
                            file_path=obs.host,
                            line=obs.port,
                            description=(
                                f"Port `{obs.port}/tcp` on `{obs.host}` advertised `{product} {version}`, "
                                f"matching known vulnerability `{cve_id}` (CVSS {cvss_score})."
                            ),
                            remediation=fix,
                            cwe="CWE-1104",
                            owasp="A06:2021-Vulnerable and Outdated Components",
                            cve=cve_id,
                            cvss=cvss_score,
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
                    title=f"Open TCP port {obs.port} ({svc}) detected",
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
    if port == 22:
        return (
            "1. If SSH is unneeded, close it: `sudo systemctl disable --now ssh && sudo ufw deny 22/tcp`.\n"
            "2. Otherwise harden `/etc/ssh/sshd_config`: set `PermitRootLogin no`, `PasswordAuthentication no`, "
            "and restrict source IPs (`sudo ufw limit 22/tcp`)."
        )
    if port in (80, 3000, 5000, 8000, 8008, 8080, 8123, 8888, 9000, 9090):
        return (
            f"1. Redirect plaintext HTTP on TCP/{port} to HTTPS (TCP/443) with 301 Permanent Redirect and HSTS.\n"
            f"2. Suppress version banners (`server_tokens off;` in nginx / `ServerTokens Prod` in Apache).\n"
            f"3. If this port is a dev/internal panel, bind it to `127.0.0.1` or close TCP/{port} on the firewall."
        )
    if port in (443, 8443):
        return (
            f"1. Suppress version headers (`server_tokens off;` / `ServerTokens Prod`) and enforce TLS 1.2/1.3.\n"
            f"2. Configure HSTS, CSP, `X-Content-Type-Options: nosniff`, and run `aegisscan headers https://<host>` to verify."
        )
    return (
        f"1. Verify whether `{svc}` on TCP/{port} is required to be reachable on this interface.\n"
        f"2. If internal-only, bind the service to `127.0.0.1` or close inbound access (`sudo ufw deny {port}/tcp` / Windows Firewall)."
    )


def probe_tcp_port(host: str, port: int, timeout: float = 1.5) -> tuple[str, OpenPortObservation | None]:
    """Perform a standard read-only TCP connection + passive banner check.

    Returns `(state, observation)` where `state` is `'open'`, `'closed'` (TCP RST), or `'filtered'` (timeout/drop).
    """
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except ConnectionRefusedError:
        return "closed", None
    except (TimeoutError, socket.timeout):
        return "filtered", None
    except OSError as exc:
        # Windows WSAECONNREFUSED = 10061 -> actively closed by live host
        if getattr(exc, "winerror", None) == 10061:
            return "closed", None
        return "filtered", None

    banner = ""
    tls_ver: str | None = None
    tls_err: str | None = None

    with sock:
        sock.settimeout(timeout)
        if port in TLS_LIKE_PORTS:
            ctx = ssl.create_default_context()
            try:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    tls_ver = ssock.version()
                    req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AegisScan/1.0\r\nConnection: close\r\n\r\n"
                    ssock.sendall(req.encode("ascii", errors="ignore"))
                    banner = ssock.recv(1024).decode("latin1", errors="ignore")
            except ssl.SSLCertVerificationError as exc:
                tls_err = exc.verify_message or "certificate verification failed"
            except OSError:
                pass
        elif port in HTTP_LIKE_PORTS:
            try:
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: AegisScan/1.0\r\nConnection: close\r\n\r\n"
                sock.sendall(req.encode("ascii", errors="ignore"))
                banner = sock.recv(1024).decode("latin1", errors="ignore")
            except OSError:
                pass
        else:
            try:
                raw = sock.recv(512)
                banner = raw.decode("latin1", errors="ignore")
            except OSError:
                banner = ""

    return (
        "open",
        OpenPortObservation(
            host=host,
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
) -> ScanReport:
    """Discover host telemetry and scan authorized host(s) for open TCP ports, versions, CVEs, and fixes."""
    start = time.perf_counter()
    hosts = parse_network_targets(target_spec)
    port_list = ports or list(DEFAULT_SCAN_PORTS)

    # 1. Host / Device Discovery (ICMP, ARP MAC/Vendor, Reverse DNS, NetBIOS)
    raw_profiles: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(32, max(1, len(hosts)))) as dpool:
        fut_map = {dpool.submit(discover_host_profile, h, min(1.5, timeout)): h for h in hosts}
        for fut in as_completed(fut_map):
            h = fut_map[fut]
            raw_profiles[h] = fut.result()

    # 2. Concurrent TCP port & service banner probing
    probes = [(h, p) for h in hosts for p in port_list]
    findings: list[Finding] = []
    open_by_host: dict[str, list[OpenPortObservation]] = {h: [] for h in hosts}
    closed_count: dict[str, int] = {h: 0 for h in hosts}
    filtered_count: dict[str, int] = {h: 0 for h in hosts}

    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(probes)))) as pool:
        p_futs = {pool.submit(probe_tcp_port, h, p, timeout): (h, p) for h, p in probes}
        for fut in as_completed(p_futs):
            h, _ = p_futs[fut]
            res = fut.result()
            # Backward-compatible unpack in case a test monkeypatches probe_tcp_port -> OpenPortObservation | None
            if isinstance(res, tuple):
                state, obs = res
            else:
                obs = res
                state = "open" if obs is not None else "filtered"

            if state == "open" and obs is not None:
                open_by_host[h].append(obs)
                findings.extend(evaluate_open_port(obs))
            elif state == "closed":
                closed_count[h] += 1
            else:
                filtered_count[h] += 1

    # 3. Finalize enriched Device / Host Telemetry profiles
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
                hostname=prof["hostname"],
                vendor=prof["vendor"],
            )
            if alive
            else "N/A (Host Unreachable)"
        )

        services_summary = []
        for o in obs_list:
            svc, prod, ver = parse_service_banner(o.port, o.banner)
            services_summary.append(
                {
                    "port": o.port,
                    "service": svc,
                    "version": f"{prod} {ver}".strip(),
                    "banner": (o.banner.splitlines()[0][:100] if o.banner else ""),
                }
            )

        # Keep single-IP reports informative; on multi-host /24 scans, include active hosts (or all if single target)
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

    sorted_findings = sorted(
        findings,
        key=lambda x: (-x.severity.rank, x.file_path, x.line, x.rule_id),
    )

    return ScanReport(
        target_path=f"netscan://{target_spec} ({len(hosts)} host(s), {len(port_list)} port(s)/host)",
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_seconds=time.perf_counter() - start,
        files_scanned=len(probes),
        findings=sorted_findings,
        engines_enabled=[EngineCategory.NETWORK.value],
        host_profiles=host_profiles,
    )
