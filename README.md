# AegisScan

[![CI](https://github.com/andronagy48-sudo/AegisScan/actions/workflows/ci.yml/badge.svg)](https://github.com/andronagy48-sudo/AegisScan/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Engines](https://img.shields.io/badge/engines-8%20NetSec%20%26%20AppSec-8b5cf6)](#eight-detection-engines)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0%20%7C%20HTML%20%7C%20JSON-0ea5e9)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**AegisScan** (`v1.1.0`) is a zero-dependency, 8-engine network and application vulnerability scanner built in Python 3.11+. Point it at an **authorized IP address, `/24` subnet, packet capture, web URL, or source code repository** — it discovers open ports, fingerprints live service versions on any port, maps known CVEs and misconfigurations, and generates actionable **step-by-step remediation instructions ("How to Close")** across interactive HTML, SARIF 2.1.0, JSON, and Markdown reports.

---

## Eight Detection Engines

### Network, Infrastructure & SOC Engines
1. **Network IP Port, Service Version & Hybrid CVE Scanner (`AEGIS-SCAN-*`):**
   - Scans an authorized IP, hostname, or `/24` CIDR (`aegisscan netscan 192.168.1.10` or `aegisscan scan 192.168.1.10`) with ICMP/ARP/OUI/NetBIOS/OS host discovery.
   - Performs **port-agnostic multi-stage probing** (server-first greeting + client-first HTTP/TLS fallback on arbitrary ports like `8899`) and normalized version range comparison (including OpenSSH `p1`/`p2` and OpenSSL letter suffixes).
   - **Hybrid Two-Tier CVE Intelligence (`cve_intel.py` + `data/cve_database.json`):** Combines a built-in **291-signature offline JSON CVE database** (`139` network service rules + `152` package rules across `114` products) with **live NIST NVD REST API v2.0 CPE 2.3 queries (250,000+ CVEs online with 24h local caching)** and OS-specific firewall/service closure steps.
2. **PCAP Network Traffic Forensics Engine (`AEGIS-NET-*`):**
   - Pure-Python binary `libpcap` (`.pcap` / `.cap`) parser inspecting Ethernet II / IPv4 / TCP frames to detect **TCP SYN port scan sweeps** (`CWE-200`), **cleartext FTP `USER`/`PASS` and HTTP Basic credentials** (`CWE-319`, automatically redacted), and **legacy SMBv1 (`\xffSMB`) protocol negotiations** (`CVE-2017-0144` / EternalBlue risk).
3. **Endpoint Socket, Process, Firewall & Reverse-Shell SOC Auditor (`AEGIS-HOST-*`):**
   - White-box host endpoint auditor (`audit-host`) correlating active kernel sockets (`netstat -ano` / `ss -tanp`) with owning **Process Names & PIDs** (`tasklist` / `ss`), verifying **Windows Firewall / UFW** profile state (eliminating false positives on firewall-blocked OS ports), flagging wildcard database/admin listeners, and detecting **Bind/Reverse Shell processes** (`cmd.exe`, `powershell`, `bash`, `nc`) and **C2/RAT ports** (`4444`, `1337`, `31337` — MITRE ATT&CK `T1059` / `T1571`).
4. **Passive TLS & HTTP Security Headers Auditor (`AEGIS-WEB-*`):**
   - Performs a single passive HTTP/TLS compliance check against an authorized URL to verify **TLS protocol version** (flagging SSLv3 / TLS 1.0 / TLS 1.1), **HSTS**, **Content-Security-Policy** (`'unsafe-eval'`), **Clickjacking protection** (`X-Frame-Options` / `frame-ancestors`), **`X-Content-Type-Options: nosniff`**, **server version banner disclosure**, and **`Set-Cookie` security flags** (`Secure`, `HttpOnly`, `SameSite`).

### Application & Container Engines
5. **SAST Engine (`AEGIS-SAST-*`):**
   - **Python AST with intraprocedural variable & taint tracking**: catches SQL injection built across variables/augmentations (`q = f"SELECT ... {uid}"; cur.execute(q)` — `CWE-89`), dynamic OS command injection (`CWE-78`, ignoring static constant commands like `os.system("ls")`), dynamic `eval`/`exec` (`CWE-95`), unsafe deserialization (`pickle.loads`, `yaml.load` — `CWE-502`), context-aware weak hashes (distinguishing security hashing from cache/ETag keys), `verify=False` (`CWE-295`), `mktemp()`, and `debug=True`.
   - **JavaScript / TypeScript lexical comment & literal stripper**: strips `//` and `/* */` comments and masks static literals before matching DOM XSS (`innerHTML`, `dangerouslySetInnerHTML`), `eval()`, and dynamic `child_process.exec`.
6. **Secret & Shannon Entropy Engine (`AEGIS-SEC-*`):**
   - Signature + **Shannon entropy** analysis (`CWE-798`) for AWS Access Keys, GitHub PATs, Stripe live keys, Slack tokens, private RSA/EC/OpenSSH keys, leaked `NEXT_PUBLIC_*` / `VITE_*` server secrets, and high-entropy hardcoded credentials (with automatic snippet redaction).
7. **Dependency CVE / SCA Engine (`AEGIS-SCA-*`):**
   - Parses manifests **and lockfiles** (`requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), evaluates version floors (`>=`) and ranges, queries **Google's OSV.dev Batch API** with real CVSS/severity mapping (emitting explicit warnings if offline/unreachable), and includes an expanded **offline CVE advisory database** (`--offline`).
8. **Container & Config Hardening Engine (`AEGIS-CFG-*`):**
   - Audits `Dockerfile`, `docker-compose.yml`, and web configs (`next.config.js`, `nginx.conf`, `vercel.json`, `netlify.toml`) for root containers (`CWE-250`), `:latest` tags, `privileged: true`, mounted `docker.sock`, permissive CORS, and weak CSP policies.

---

## Architecture

```text
aegisscan/
├── aegisscan/
│   ├── cli.py                    # Unified CLI (scan, netscan, pcap, audit-host, headers, db-info)
│   ├── cve_intel.py              # Hybrid CVE engine: offline JSON DB + live NIST NVD v2.0 CPE API
│   ├── models.py                 # Severity, EngineCategory, Finding, ScanReport, Warnings & Score
│   ├── orchestrator.py           # Concurrent file walker, deduplication, risk scoring
│   ├── versioning.py             # Normalized SemVer, PEP 440, OpenSSH (p1) & OpenSSL comparator
│   ├── data/
│   │   └── cve_database.json     # 291 curated service & package CVE range signatures
│   ├── engines/
│   │   ├── netscan_engine.py     # Port-agnostic banner/HTTP/TLS fingerprinter, 36+ CVEs & fixes
│   │   ├── pcap_engine.py        # Pure-Python libpcap binary traffic forensics parser
│   │   ├── local_net_engine.py   # Endpoint PID, firewall & reverse-shell SOC/EDR auditor
│   │   ├── headers_engine.py     # Passive TLS handshake & HTTP security headers auditor
│   │   ├── sast_engine.py        # Python AST taint/variable tracker + JS/TS lexical scanner
│   │   ├── secrets_engine.py     # Signature regexes + Shannon entropy calculator
│   │   ├── sca_engine.py         # Manifest/lockfile parser + OSV.dev CVSS + offline DB
│   │   └── config_engine.py      # Dockerfile, Docker Compose & web config hardening rules
│   └── reporters/
│       ├── html_reporter.py      # CSP-hardened, XSS-safe dark-mode HTML security dashboard
│       ├── sarif_reporter.py     # OASIS SARIF v2.1.0 exporter for GitHub Security
│       └── text_reporter.py      # ANSI CLI summary, JSON & Markdown formatters
└── tests/                        # 60+ pytest unit, regression, false-positive & integration tests
```

---

## Quick Start

### Installation

```bash
git clone https://github.com/andronagy48-sudo/AegisScan.git
cd AegisScan
pip install -e ".[dev]"
```

### Usage Examples

```bash
# 1. Scan a target IP or /24 network for open ports, service versions, CVEs, and how to close them
aegisscan netscan 192.168.1.10 --html net_report.html
aegisscan scan 192.168.1.10 --ports 21,22,80,443,445,3306,3389,6379,8000-8900 --html net_report.html

# 2. Audit local endpoint sockets, owning PIDs, host firewall state, and C2/shell indicators
aegisscan audit-host --html host_edr.html

# 3. Analyze a network packet capture (.pcap) for SYN scans, cleartext credentials, and SMBv1
aegisscan pcap ./traffic_capture.pcap --html pcap_forensics.html

# 4. Passively audit an authorized web application's TLS version, HTTP headers, and cookies
aegisscan headers https://andro-dev.com --html web_headers.html

# 5. Scan a source repository (SAST + Secrets + Lockfile SCA + Config + PCAP) and fail CI on HIGH+
aegisscan scan ./my-app --offline --sarif results.sarif --fail-on high

# 6. Inspect built-in CVE database counts and live NIST NVD / OSV feeds
aegisscan db-info
```

---

## Quality Gates (Lint, Strict Typecheck & Coverage)

```bash
ruff check aegisscan tests
mypy aegisscan
pytest -v --cov=aegisscan --cov-report=term-missing --cov-fail-under=80
```

---

## Responsible Use

AegisScan is an **authorized vulnerability assessment, hardening, and SOC analysis framework**. Only run `netscan` / `headers` against hosts, lab environments, and networks that you own or have explicit permission to assess.

---

## Author

**Andro Nagy** — Aspiring SOC Analyst & Cybersecurity Student  
Portfolio: [https://andro-dev.com/](https://andro-dev.com/) · LinkedIn: [Andro Nagy](https://www.linkedin.com/in/andro-nagy-a302b8334) · TryHackMe: [Andro48](https://tryhackme.com/p/Andro48)
