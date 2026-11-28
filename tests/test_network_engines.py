"""Unit and CLI integration tests for the 3 defensive network & SOC engines (PCAP, Host Exposure, TLS/Headers)."""

from __future__ import annotations

import json
import socket
import struct
import subprocess
from pathlib import Path

import pytest

from aegisscan.cli import main
from aegisscan.engines.headers_engine import evaluate_http_headers
from aegisscan.engines.local_net_engine import (
    evaluate_endpoint_posture,
    evaluate_listeners,
    parse_firewall_status,
    parse_listening_output,
    parse_socket_entries,
    parse_tasklist_csv,
)
from aegisscan.engines.netscan_engine import (
    OpenPortObservation,
    evaluate_open_port,
    infer_os_from_signals,
    is_network_target,
    lookup_mac_vendor,
    parse_network_targets,
    parse_ports,
    parse_service_banner,
)
from aegisscan.engines.pcap_engine import scan_pcap_file


def _build_ipv4_tcp_pcap(packets: list[tuple[str, str, int, int, int, bytes]]) -> bytes:
    """Construct a valid standard libpcap (LINKTYPE_ETHERNET=1) byte stream for testing."""
    # Global header: magic(0xd4c3b2a1 little-endian), v2.4, thiszone=0, sigfigs=0, snaplen=65535, network=1
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack("!H", 0x0800)

    for idx, (src_ip, dst_ip, src_port, dst_port, tcp_flags, payload) in enumerate(packets, start=1):
        tcp_hdr = struct.pack(
            "!HHIIHHHH",
            src_port,
            dst_port,
            1000 + idx,
            0,
            (5 << 12) | (tcp_flags & 0x01FF),
            8192,
            0,
            0,
        )
        total_ip_len = 20 + len(tcp_hdr) + len(payload)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total_ip_len,
            idx,
            0,
            64,
            6,  # TCP
            0,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        frame = eth_hdr + ip_hdr + tcp_hdr + payload
        pkt_hdr = struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame))
        out.extend(pkt_hdr)
        out.extend(frame)

    return bytes(out)


def test_pcap_engine_detects_syn_scan_cleartext_creds_and_smbv1(tmp_path: Path) -> None:
    pkts: list[tuple[str, str, int, int, int, bytes]] = []
    # 12 distinct TCP SYN-only probes -> AEGIS-NET-001
    for port in range(20, 32):
        pkts.append(("10.10.14.5", "10.10.10.25", 51000 + port, port, 0x002, b""))

    # Cleartext FTP PASS -> AEGIS-NET-002 (redacted)
    pkts.append(("10.10.14.5", "10.10.10.25", 52111, 21, 0x018, b"PASS SuperSecretFtpPass99!\r\n"))

    # Cleartext HTTP Basic Auth -> AEGIS-NET-002 (redacted)
    pkts.append(
        (
            "10.10.14.5",
            "10.10.10.25",
            52112,
            80,
            0x018,
            b"GET /admin HTTP/1.1\r\nHost: internal\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n",
        )
    )

    # Legacy SMBv1 negotiation header (\xffSMB) -> AEGIS-NET-003
    pkts.append(("10.10.14.5", "10.10.10.25", 52113, 445, 0x018, b"\x00\x00\x00\x2f\xffSMB\x72\x00\x00\x00\x00"))

    pcap_file = tmp_path / "incident_capture.pcap"
    pcap_file.write_bytes(_build_ipv4_tcp_pcap(pkts))

    findings = scan_pcap_file(pcap_file)
    rule_ids = {f.rule_id for f in findings}
    assert {"AEGIS-NET-001", "AEGIS-NET-002", "AEGIS-NET-003"}.issubset(rule_ids)

    # Ensure sensitive credentials never leak into snippets
    joined_snippets = "\n".join(f.snippet for f in findings)
    assert "SuperSecretFtpPass99!" not in joined_snippets
    assert "YWRtaW46aHVudGVyMg==" not in joined_snippets
    assert "<REDACTED>" in joined_snippets


def test_local_net_engine_flags_wildcard_risky_ports_and_ignores_loopback() -> None:
    sample_output = """
Active Connections
  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    [::]:6379              [::]:0                 LISTENING       2140
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       3312
  TCP    127.0.0.1:27017        0.0.0.0:0              LISTENING       4010
LISTEN 0      128          0.0.0.0:23        0.0.0.0:*
"""
    listeners = parse_listening_output(sample_output)
    findings = evaluate_listeners(listeners, host_label="workstation-01")
    rules = {f.rule_id for f in findings}

    assert "AEGIS-HOST-445" in rules
    assert "AEGIS-HOST-6379" in rules
    assert "AEGIS-HOST-23" in rules
    # Loopback-bound PostgreSQL & MongoDB must NOT be flagged as network-exposed
    assert "AEGIS-HOST-5432" not in rules
    assert "AEGIS-HOST-27017" not in rules


def test_endpoint_edr_pid_firewall_and_reverse_shell_detection() -> None:
    pid_map = parse_tasklist_csv('"redis-server.exe","2140","Services","0","18,000 K"\n"nc.exe","8812","Console","1","4,200 K"\n"cmd.exe","9001","Console","1","5,100 K"\n')
    raw_netstat = """
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    0.0.0.0:6379           0.0.0.0:0              LISTENING       2140
  TCP    0.0.0.0:4444           0.0.0.0:0              LISTENING       8812
  TCP    192.168.1.155:51422    198.51.100.99:9009     ESTABLISHED     9001
"""
    entries = parse_socket_entries(raw_netstat, pid_map=pid_map)

    # Case A: Windows Firewall ON & inbound SMB blocked -> 445 downgraded to INFO, while Redis/BindShell/RevShell/4444 fire CRITICAL!
    fw_on = parse_firewall_status("Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n", smb_inbound_allowed=False)
    findings = evaluate_endpoint_posture(entries, firewall_info=fw_on, host_label="soc-endpoint")
    by_rule = {f.rule_id: f for f in findings}

    assert by_rule["AEGIS-HOST-FW-PROTECTED-445"].severity.value == "INFO"
    assert "redis-server.exe [PID 2140]" in by_rule["AEGIS-HOST-6379"].title
    assert by_rule["AEGIS-HOST-EDR-001"].severity.value == "CRITICAL"  # nc.exe bind shell
    assert by_rule["AEGIS-HOST-EDR-002"].severity.value == "CRITICAL"  # cmd.exe reverse shell
    assert by_rule["AEGIS-HOST-C2-4444"].severity.value == "CRITICAL"  # Metasploit 4444 port

    # Case B: Firewall turned OFF on Public profile -> triggers AEGIS-HOST-FW-001 (HIGH)
    fw_off = parse_firewall_status("Public Profile Settings:\nState OFF\n", smb_inbound_allowed=False)
    findings_fw_off = evaluate_endpoint_posture([], firewall_info=fw_off, host_label="soc-endpoint")
    assert any(f.rule_id == "AEGIS-HOST-FW-001" for f in findings_fw_off)


def test_headers_engine_audits_tls_headers_banners_and_cookies() -> None:
    insecure_findings = evaluate_http_headers(
        url="http://legacy.example.com/login",
        headers={
            "Server": "Apache/2.4.49 (Unix)",
            "Content-Security-Policy": "default-src 'self' 'unsafe-eval'",
        },
        set_cookies=["session_id=tok_live_999; Path=/"],
        tls_version="TLSv1",
    )
    rules = {f.rule_id for f in insecure_findings}
    assert {
        "AEGIS-WEB-001",  # Plaintext HTTP
        "AEGIS-WEB-002",  # Deprecated TLSv1
        "AEGIS-WEB-005",  # CSP unsafe-eval
        "AEGIS-WEB-006",  # Missing Clickjacking protection
        "AEGIS-WEB-007",  # Missing nosniff
        "AEGIS-WEB-008",  # Server version banner
        "AEGIS-WEB-009",  # Cookie missing HttpOnly, Secure, SameSite
    }.issubset(rules)

    cookie_finding = next(f for f in insecure_findings if f.rule_id == "AEGIS-WEB-009")
    assert "tok_live_999" not in cookie_finding.snippet
    assert "<REDACTED>" in cookie_finding.snippet

    # Hardened HTTPS response should produce 0 findings
    clean_findings = evaluate_http_headers(
        url="https://andro-dev.com/",
        headers={
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Server": "Vercel",
        },
        set_cookies=["__Host-sess=xyz; Secure; HttpOnly; SameSite=Strict; Path=/"],
        tls_version="TLSv1.3",
    )
    assert clean_findings == []


def test_cli_pcap_and_audit_host_subcommands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pcap_file = tmp_path / "scan.pcap"
    pcap_file.write_bytes(
        _build_ipv4_tcp_pcap(
            [("192.168.1.50", "192.168.1.1", 40000 + p, p, 0x002, b"") for p in range(1, 15)]
        )
    )
    json_out = tmp_path / "pcap_report.json"

    rc = main(["pcap", str(pcap_file), "--no-color", "--json", str(json_out), "--fail-on", "high"])
    assert rc == 1
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["summary"]["by_category"]["PCAP"] == 1

    # Mock netstat output for deterministic CLI `audit-host` check
    fake_proc = subprocess.CompletedProcess(
        args=["netstat", "-ano"],
        returncode=0,
        stdout="  TCP    127.0.0.1:8080    0.0.0.0:0    LISTENING    1200\n",
        stderr="",
    )
    monkeypatch.setattr("aegisscan.engines.local_net_engine.subprocess.run", lambda *a, **kw: fake_proc)
    html_out = tmp_path / "host_report.html"
    rc_host = main(["audit-host", "--no-color", "--html", str(html_out), "--fail-on", "high"])
    assert rc_host == 0
    assert html_out.exists()
    assert "PCAP / HOST / WEB" in html_out.read_text(encoding="utf-8")


def test_netscan_service_versions_cves_and_remediation_commands() -> None:
    assert is_network_target("192.168.1.15")
    assert is_network_target("10.0.0.0/30")
    assert len(parse_network_targets("10.0.0.0/30")) == 2
    assert parse_ports("21,22,80-82") == [21, 22, 80, 81, 82]

    with pytest.raises(ValueError):
        parse_network_targets("10.0.0.0/16")  # Exceeds /24 safety cap

    # 1. Apache 2.4.49 -> CVE-2021-41773 (CRITICAL) + upgrade steps
    assert parse_service_banner(80, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n") == (
        "http",
        "Apache httpd",
        "2.4.49",
    )
    apache_findings = evaluate_open_port(
        OpenPortObservation("192.168.1.50", 80, banner="HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n")
    )
    assert any(f.cve == "CVE-2021-41773" and "2.4.58" in f.remediation for f in apache_findings)

    # 2. vsFTPd 2.3.4 -> CVE-2011-2523 (CRITICAL) + port 21 closure steps
    ftp_findings = evaluate_open_port(
        OpenPortObservation("192.168.1.50", 21, banner="220 (vsFTPd 2.3.4)\r\n")
    )
    assert any(f.cve == "CVE-2011-2523" and "ufw deny 21/tcp" in f.remediation for f in ftp_findings)

    # 3. Exposed Redis on 6379 -> CRITICAL + bind 127.0.0.1 remediation
    redis_findings = evaluate_open_port(
        OpenPortObservation("192.168.1.50", 6379, banner="-NOAUTH Authentication required.\r\n")
    )
    assert any(f.rule_id == "AEGIS-SCAN-PORT-6379" and "bind 127.0.0.1" in f.remediation for f in redis_findings)


def test_cli_netscan_and_auto_scan_ip_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert lookup_mac_vendor("A4:83:E7:11:22:33") == "Apple, Inc."
    assert "Randomized Private MAC" in lookup_mac_vendor("DA:A1:19:00:11:22")
    assert "Windows" in infer_os_from_signals(128, set(), [])
    assert "Linux" in infer_os_from_signals(64, set(), [])

    simulated_open = {
        21: OpenPortObservation("192.168.1.20", 21, banner="220 (vsFTPd 2.3.4)\r\n"),
        22: OpenPortObservation("192.168.1.20", 22, banner="SSH-2.0-OpenSSH_7.2p2 Ubuntu\r\n"),
        80: OpenPortObservation("192.168.1.20", 80, banner="HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n\r\n"),
        6379: OpenPortObservation("192.168.1.20", 6379, banner="-NOAUTH Authentication required.\r\n"),
    }

    def fake_discover(host: str, timeout: float = 1.2) -> dict:
        return {
            "ip": host,
            "is_local_machine": False,
            "icmp_alive": True,
            "arp_alive": True,
            "rtt_ms": "3ms",
            "ttl": 64,
            "mac": "EC:08:6B:AA:BB:CC",
            "vendor": "TP-Link Technologies",
            "hostname": "lab-server.local",
        }

    def fake_probe(host: str, port: int, timeout: float = 1.5) -> tuple[str, OpenPortObservation | None]:
        if port in simulated_open:
            return "open", simulated_open[port]
        return "closed", None

    monkeypatch.setattr("aegisscan.engines.netscan_engine.discover_host_profile", fake_discover)
    monkeypatch.setattr("aegisscan.engines.netscan_engine.probe_tcp_port", fake_probe)

    html_out = tmp_path / "ip_scan.html"
    json_out = tmp_path / "ip_scan.json"

    rc = main(
        [
            "scan",
            "192.168.1.20",
            "--ports",
            "21,22,80,443,6379",
            "--no-color",
            "--html",
            str(html_out),
            "--json",
            str(json_out),
            "--fail-on",
            "critical",
        ]
    )
    assert rc == 1
    html_text = html_out.read_text(encoding="utf-8")
    assert "CVE-2011-2523" in html_text
    assert "CVE-2021-41773" in html_text
    assert "TP-Link Technologies" in html_text
    assert "lab-server.local" in html_text
    assert "How to Close / Remediation:" in html_text
    assert "ufw deny 21/tcp" in html_text

