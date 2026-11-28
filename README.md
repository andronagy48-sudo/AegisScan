# AegisScan

[![CI](https://img.shields.io/badge/build-passing-brightgreen)](https://github.com/andronagy48-sudo/AegisScan/actions)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Engines](https://img.shields.io/badge/engines-8%20NetSec%20%26%20AppSec-8b5cf6)](#)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0%20%7C%20HTML%20%7C%20JSON-0ea5e9)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**AegisScan** is a fast, zero-dependency, 8-engine network and application vulnerability scanner built in Python 3.11+. Point it at an **authorized IP address, `/24` subnet, packet capture, web URL, or source code repository** — it discovers open ports, fingerprints live service versions, maps known CVEs and misconfigurations, and generates actionable **step-by-step remediation instructions ("How to Close")** across interactive HTML, SARIF 2.1.0, JSON, and Markdown reports.

---

## Eight Detection Engines

### Network, Infrastructure & SOC Engines
1. **Network IP Port, Service Version & CVE Scanner (`AEGIS-SCAN-*`):**
   - Scans an authorized IP, hostname, or `/24` CIDR (`aegisscan netscan 192.168.1.10` or `aegisscan scan 192.168.1.10`) across top infrastructure ports or custom port ranges (`--ports 21,22,80,443,3306,8000-8080`).
   - Performs non-destructive banner grabbing and HTTP/TLS header inspection to fingerprint exact service versions (`OpenSSH`, `Apache httpd`, `nginx`, `Microsoft-IIS`, `vsFTPd`, `ProFTPD`, `Exim`, `MySQL`/`MariaDB`, `Redis`), maps vulnerable versions to CVEs (`CVE-2021-41773`, `CVE-2011-2523`, `CVE-2024-6387`, `CVE-2015-3306`, `CVE-2021-23017`, `CVE-2020-28018`), flags exposed databases/Docker/SMB/RDP/Telnet ports, and provides exact Linux (`ufw` / `systemctl`) & Windows (`New-NetFirewallRule`) commands to close or harden every port.
2. **PCAP Network Traffic Forensics Engine (`AEGIS-NET-*`):**
   - Pure-Python binary `libpcap` (`.pcap` / `.cap`) parser inspecting Ethernet II / IPv4 / TCP frames to detect **TCP SYN port scan sweeps** (`CWE-200`), **cleartext FTP `USER`/`PASS` and HTTP Basic credentials** (`CWE-319`, automatically redacted), and **legacy SMBv1 (`\xffSMB`) protocol negotiations** (`CVE-2017-0144` / EternalBlue risk).
3. **Endpoint Socket, Process, Firewall & Reverse-Shell SOC Auditor (`AEGIS-HOST-*`):**
   - White-box host endpoint auditor (`audit-host`) correlating active kernel sockets (`netstat -ano` / `ss -tanp`) with owning **Process Names & PIDs** (`tasklist` / `ss`), verifying **Windows Firewall / UFW** profile state (eliminating false positives on firewall-blocked OS ports), flagging wildcard database/admin listeners, and detecting **Bind/Reverse Shell processes** (`cmd.exe`, `powershell`, `bash`, `nc`) and **C2/RAT ports** (`4444`, `1337`, `31337` — MITRE ATT&CK `T1059` / `T1571`).
4. **Passive TLS & HTTP Security Headers Auditor (`AEGIS-WEB-*`):**
   - Performs a single passive HTTP/TLS compliance check against an authorized URL to verify **TLS protocol version** (flagging SSLv3 / TLS 1.0 / TLS 1.1), **HSTS**, **Content-Security-Policy** (`'unsafe-eval'`), **Clickjacking protection** (`X-Frame-Options` / `frame-ancestors`), **`X-Content-Type-Options: nosniff`**, **server version banner disclosure**, and **`Set-Cookie` security flags** (`Secure`, `HttpOnly`, `SameSite`).

### Application & Container Engines
5. **SAST Engine (`AEGIS-SAST-*`):**
   - Deep **Python AST** + **JavaScript/TypeScript** analysis catching SQL injection (`CWE-89`), OS command injection (`CWE-78`), `eval`/`exec` (`CWE-95`), unsafe deserialization (`pickle.loads`, `yaml.load` — `CWE-502`), weak hashes (`MD5`/`SHA-1`), `verify=False` (`CWE-295`), `mktemp()`, `debug=True`, and DOM XSS sinks.
6. **Secret & Shannon Entropy Engine (`AEGIS-SEC-*`):**
   - Signature + **Shannon entropy** analysis (`CWE-798`) for AWS Access Keys, GitHub PATs, Stripe live keys, Slack tokens, private RSA/EC/OpenSSH keys, leaked `NEXT_PUBLIC_*` / `VITE_*` server secrets, and high-entropy hardcoded credentials (with automatic snippet redaction).
7. **Dependency CVE / SCA Engine (`AEGIS-SCA-*`):**
   - Parses `requirements.txt`, `pyproject.toml`, and `package.json` and queries **Google's OSV.dev Batch API** alongside a built-in **offline CVE advisory database** (`--offline`).
8. **Container & Config Hardening Engine (`AEGIS-CFG-*`):**
   - Audits `Dockerfile`, `docker-compose.yml`, and web configs (`next.config.js`, `nginx.conf`, `vercel.json`, `netlify.toml`) for root containers (`CWE-250`), `:latest` tags, `privileged: true`, mounted `docker.sock`, permissive CORS, and weak CSP policies.

---

## Architecture

```text
aegisscan/
├── aegisscan/
│   ├── cli.py                    # Unified CLI (scan, netscan, pcap, audit-host, headers) & CI gates
│   ├── models.py                 # Severity, EngineCategory, Finding, ScanReport & Posture Score
│   ├── orchestrator.py           # Concurrent file walker, deduplication, risk scoring
│   ├── engines/
│   │   ├── netscan_engine.py     # IP/CIDR open port, service banner/version, CVE & fix scanner
│   │   ├── pcap_engine.py        # Pure-Python libpcap binary traffic forensics parser
│   │   ├── local_net_engine.py   # Local listening socket wildcard exposure auditor
│   │   ├── headers_engine.py     # Passive TLS handshake & HTTP security headers auditor
│   │   ├── sast_engine.py        # Python AST visitor + JS/TS vulnerability rules
│   │   ├── secrets_engine.py     # Signature regexes + Shannon entropy calculator
│   │   ├── sca_engine.py         # Dependency parser + OSV.dev batch CVE API + offline DB
│   │   └── config_engine.py      # Dockerfile, Docker Compose & web config hardening rules
│   └── reporters/
│       ├── html_reporter.py      # Filterable dark-mode HTML dashboard with "How to Close" steps
│       ├── sarif_reporter.py     # OASIS SARIF v2.1.0 exporter for GitHub Security
│       └── text_reporter.py      # ANSI CLI summary, JSON & Markdown formatters
└── tests/                        # Comprehensive pytest unit & integration test suite
```

---

## Quick Start

### Installation

```bash
git clone https://github.com/andronagy48-sudo/AegisScan.git
cd AegisScan
pip install -e .
```

### Usage Examples

```bash
# 1. Scan a target IP or /24 network for open ports, service versions, CVEs, and how to close them
aegisscan netscan 192.168.1.10 --html net_report.html
aegisscan scan 192.168.1.10 --ports 21,22,80,443,445,3306,3389,6379,8000-8080 --html net_report.html

# 2. Audit local machine listening ports for wildcard network exposures
aegisscan audit-host --html host_exposure.html

# 3. Analyze a network packet capture (.pcap) for SYN scans, cleartext credentials, and SMBv1
aegisscan pcap ./traffic_capture.pcap --html pcap_forensics.html

# 4. Passively audit an authorized web application's TLS version, HTTP headers, and cookies
aegisscan headers https://andro-dev.com --html web_headers.html

# 5. Scan a source repository (SAST + Secrets + CVE/SCA + Config + PCAP) and fail CI on HIGH+
aegisscan scan ./my-app --offline --sarif results.sarif --fail-on high
```

---

## Running Tests

```bash
pytest -v
```

---

## Responsible Use

AegisScan is an **authorized vulnerability assessment, hardening, and SOC analysis framework**. Only run `netscan` / `headers` against hosts, lab environments, and networks that you own or have explicit permission to assess. It performs read-only service version identification and produces defensive remediation steps without exploitation or brute-forcing.

---

## Author

**Andro Nagy** — Aspiring SOC Analyst & Cybersecurity Student  
Portfolio: [https://andro-dev.com/](https://andro-dev.com/) · LinkedIn: [Andro Nagy](https://www.linkedin.com/in/andro-nagy-a302b8334) · TryHackMe: [Andro48](https://tryhackme.com/p/Andro48)
