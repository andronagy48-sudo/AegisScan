"""Unit and CLI tests for Network Scanner, PCAP Forensics, Endpoint EDR, and TLS/HTTP Headers."""

from __future__ import annotations

import json
import socket
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest

from khopesh.cli import main
from khopesh.engines.headers_engine import audit_url_headers, evaluate_http_headers
from khopesh.engines.local_net_engine import (
    evaluate_endpoint_posture,
    evaluate_listeners,
    parse_firewall_status,
    parse_listening_output,
    parse_socket_entries,
    parse_tasklist_csv,
)
from khopesh.engines.netscan_engine import (
    SERVICE_CVE_SIGNATURES,
    OpenPortObservation,
    evaluate_open_port,
    infer_os_from_signals,
    is_network_target,
    lookup_mac_vendor,
    parse_network_targets,
    parse_ports,
    parse_service_banner,
    probe_tcp_port,
)
from khopesh.engines.pcap_engine import scan_pcap_file


def _build_ipv4_tcp_pcap(
    packets: list[tuple[str, str, int, int, int, bytes]],
    big_endian: bool = False,
) -> bytes:
    if big_endian:
        out = bytearray(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        pkt_fmt = ">IIII"
    else:
        out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        pkt_fmt = "<IIII"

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
            6,
            0,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        frame = eth_hdr + ip_hdr + tcp_hdr + payload
        out.extend(struct.pack(pkt_fmt, 1700000000 + idx, 0, len(frame), len(frame)))
        out.extend(frame)

    return bytes(out)


def test_netscan_cve_db_has_35_plus_curated_signatures() -> None:
    assert len(SERVICE_CVE_SIGNATURES) >= 35


def test_openssh_9_7p1_triggers_regresshion_while_9_8p1_does_not() -> None:
    vuln_obs = OpenPortObservation("10.0.0.12", 22, banner="SSH-2.0-OpenSSH_9.7p1 Ubuntu-4ubuntu0.1\r\n")
    vuln_cves = {f.cve for f in evaluate_open_port(vuln_obs)}
    assert "CVE-2024-6387" in vuln_cves

    patched_obs = OpenPortObservation("10.0.0.12", 22, banner="SSH-2.0-OpenSSH_9.8p1 Debian-1\r\n")
    patched_cves = {f.cve for f in evaluate_open_port(patched_obs)}
    assert "CVE-2024-6387" not in patched_cves


def test_port_agnostic_probe_identifies_http_server_on_arbitrary_port_8899(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify an HTTP server on custom port 8899 (not in well-known HTTP list) gets probed via HEAD fallback."""

    class _FakeClientFirstHTTPSocket:
        def __init__(self) -> None:
            self.sent_http = False

        def settimeout(self, t: float) -> None:
            pass

        def recv(self, bufsize: int) -> bytes:
            if not self.sent_http:
                raise TimeoutError("HTTP server waits for client request first")
            return b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Length: 0\r\n\r\n"

        def sendall(self, data: bytes) -> None:
            if data.startswith(b"HEAD / HTTP/1.1"):
                self.sent_http = True

        def close(self) -> None:
            pass

        def __enter__(self) -> _FakeClientFirstHTTPSocket:
            return self

        def __exit__(self, *args: Any) -> None:
            pass

    monkeypatch.setattr(
        "khopesh.engines.netscan_engine.socket.create_connection",
        lambda addr, timeout=1.5: _FakeClientFirstHTTPSocket(),
    )

    state, obs = probe_tcp_port("192.168.1.99", 8899, timeout=1.0)
    assert state == "open"
    assert obs is not None
    svc, prod, ver = parse_service_banner(8899, obs.banner)
    assert (svc, prod, ver) == ("http", "nginx", "1.18.0")

    findings = evaluate_open_port(obs)
    assert any(f.cve == "CVE-2021-23017" and f.line == 8899 for f in findings)


def test_probe_tcp_port_distinguishes_closed_rst_and_filtered_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refused(addr: Any, timeout: float = 1.5) -> Any:
        raise ConnectionRefusedError("RST")

    monkeypatch.setattr("khopesh.engines.netscan_engine.socket.create_connection", _refused)
    assert probe_tcp_port("10.0.0.1", 81) == ("closed", None)

    def _timed_out(addr: Any, timeout: float = 1.5) -> Any:
        raise TimeoutError("dropped")

    monkeypatch.setattr("khopesh.engines.netscan_engine.socket.create_connection", _timed_out)
    assert probe_tcp_port("10.0.0.1", 81) == ("filtered", None)


def test_pcap_engine_little_and_big_endian_and_malformed_inputs(tmp_path: Path) -> None:
    pkts: list[tuple[str, str, int, int, int, bytes]] = [
        ("10.10.14.5", "10.10.10.25", 51000 + p, p, 0x002, b"") for p in range(20, 32)
    ]
    pkts.append(("10.10.14.5", "10.10.10.25", 52111, 21, 0x018, b"PASS SuperSecretFtpPass99!\r\n"))
    pkts.append(
        (
            "10.10.14.5",
            "10.10.10.25",
            52112,
            80,
            0x018,
            b"GET /admin HTTP/1.1\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n",
        )
    )
    pkts.append(("10.10.14.5", "10.10.10.25", 52113, 445, 0x018, b"\x00\x00\x00\x2f\xffSMB\x72\x00"))

    for endian_flag, fname in ((False, "le.pcap"), (True, "be.pcap")):
        fp = tmp_path / fname
        fp.write_bytes(_build_ipv4_tcp_pcap(pkts, big_endian=endian_flag))
        findings = scan_pcap_file(fp)
        assert {"KHOPESH-NET-001", "KHOPESH-NET-002", "KHOPESH-NET-003"}.issubset({f.rule_id for f in findings})
        joined = "\n".join(f.snippet for f in findings)
        assert "SuperSecretFtpPass99!" not in joined
        assert "YWRtaW46aHVudGVyMg==" not in joined

    # Malformed / truncated / wrong extension should return [] cleanly
    bad = tmp_path / "corrupt.pcap"
    bad.write_bytes(b"not-a-pcap")
    assert scan_pcap_file(bad) == []


def test_local_net_engine_windows_and_linux_edr_rules() -> None:
    sample_output = """
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    [::]:6379              [::]:0                 LISTENING       2140
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       3312
LISTEN 0      128          0.0.0.0:23        0.0.0.0:*
"""
    listeners = parse_listening_output(sample_output)
    rules = {f.rule_id for f in evaluate_listeners(listeners, host_label="ws-01")}
    assert {"KHOPESH-HOST-445", "KHOPESH-HOST-6379", "KHOPESH-HOST-23"}.issubset(rules)
    assert "KHOPESH-HOST-5432" not in rules

    # Windows PID + Firewall ON (SMB blocked) + Bind/Reverse shell + C2 port 4444
    pid_map = parse_tasklist_csv('"redis-server.exe","2140"\n"nc.exe","8812"\n"cmd.exe","9001"\n')
    raw_ns = (
        "  TCP  0.0.0.0:445   0.0.0.0:0          LISTENING    4\n"
        "  TCP  0.0.0.0:6379  0.0.0.0:0          LISTENING    2140\n"
        "  TCP  0.0.0.0:4444  0.0.0.0:0          LISTENING    8812\n"
        "  TCP  10.0.0.5:5142 198.51.100.9:9009  ESTABLISHED  9001\n"
    )
    fw_on = parse_firewall_status("Public Profile Settings:\nState ON\n", smb_inbound_allowed=False)
    by_rule = {f.rule_id: f for f in evaluate_endpoint_posture(parse_socket_entries(raw_ns, pid_map), fw_on, "win-edr")}
    assert by_rule["KHOPESH-HOST-FW-PROTECTED-445"].severity.value == "INFO"
    assert by_rule["KHOPESH-HOST-EDR-001"].severity.value == "CRITICAL"
    assert by_rule["KHOPESH-HOST-EDR-002"].severity.value == "CRITICAL"
    assert by_rule["KHOPESH-HOST-C2-4444"].severity.value == "CRITICAL"

    # Linux ss -tanp + UFW inactive
    linux_ss = 'ESTAB 0 0 10.0.0.8:42100 203.0.113.50:1337 users:(("bash",pid=7711,fd=3))\n'
    fw_ufw_off = parse_firewall_status("Status: inactive\n")
    lin_rules = {f.rule_id for f in evaluate_endpoint_posture(parse_socket_entries(linux_ss), fw_ufw_off, "lin-edr")}
    assert {"KHOPESH-HOST-FW-001", "KHOPESH-HOST-EDR-002", "KHOPESH-HOST-C2-1337"}.issubset(lin_rules)


def test_headers_engine_audits_tls_headers_banners_and_cookies() -> None:
    insecure = evaluate_http_headers(
        url="http://legacy.example.com/login",
        headers={"Server": "Apache/2.4.49 (Unix)", "Content-Security-Policy": "default-src 'self' 'unsafe-eval'"},
        set_cookies=["session_id=tok_live_999; Path=/"],
        tls_version="TLSv1",
    )
    assert {
        "KHOPESH-WEB-001", "KHOPESH-WEB-002", "KHOPESH-WEB-005",
        "KHOPESH-WEB-006", "KHOPESH-WEB-007", "KHOPESH-WEB-008", "KHOPESH-WEB-009",
    }.issubset({f.rule_id for f in insecure})

    clean = evaluate_http_headers(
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
    assert clean == []


def test_netscan_target_ports_mac_and_os_helpers() -> None:
    assert is_network_target("192.168.1.15")
    assert is_network_target("10.0.0.0/30")
    assert is_network_target("andro-dev.com")
    assert not is_network_target("")
    assert len(parse_network_targets("10.0.0.0/30")) == 2
    assert parse_ports("21,22,80-82") == [21, 22, 80, 81, 82]

    with pytest.raises(ValueError):
        parse_network_targets("10.0.0.0/15")
    with pytest.raises(ValueError):
        parse_ports("90000")

    assert lookup_mac_vendor("A4:83:E7:11:22:33", allow_online=False) == "Apple, Inc."
    assert lookup_mac_vendor("E8:98:47:58:F7:DC", allow_online=False) == "Xiaomi Communications"
    assert "Randomized Private MAC" in lookup_mac_vendor("DA:A1:19:00:11:22", allow_online=False)
    assert "Android" in infer_os_from_signals(None, set(), [], hostname="POCO-X7-Pro", vendor="Xiaomi")
    assert "Windows" in infer_os_from_signals(128, set(), [])


def test_cli_netscan_pcap_and_audit_host_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pcap_file = tmp_path / "scan.pcap"
    pcap_file.write_bytes(_build_ipv4_tcp_pcap([("192.168.1.50", "192.168.1.1", 40000 + p, p, 0x002, b"") for p in range(1, 15)]))
    json_out = tmp_path / "pcap.json"
    assert main(["pcap", str(pcap_file), "--no-color", "--json", str(json_out), "--fail-on", "high"]) == 1
    assert json.loads(json_out.read_text(encoding="utf-8"))["summary"]["by_category"]["PCAP"] == 1

    fake_proc = subprocess.CompletedProcess(args=["cmd"], returncode=0, stdout="", stderr="")
    monkeypatch.setattr("khopesh.engines.local_net_engine.subprocess.run", lambda *a, **kw: fake_proc)
    assert main(["audit-host", "--no-color"]) == 0

    simulated_open = {
        21: OpenPortObservation("192.168.1.20", 21, banner="220 (vsFTPd 2.3.4)\r\n"),
        22: OpenPortObservation("192.168.1.20", 22, banner="SSH-2.0-OpenSSH_9.7p1 Ubuntu\r\n"),
        8899: OpenPortObservation("192.168.1.20", 8899, banner="HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n\r\n"),
    }
    monkeypatch.setattr(
        "khopesh.engines.netscan_engine.discover_host_profile",
        lambda host, timeout=1.2: {
            "ip": host, "is_local_machine": False, "icmp_alive": True, "arp_alive": True,
            "rtt_ms": "2ms", "ttl": 64, "mac": "EC:08:6B:AA:BB:CC",
            "vendor": "TP-Link Technologies", "hostname": "lab.local",
        },
    )
    monkeypatch.setattr(
        "khopesh.engines.netscan_engine.probe_tcp_port",
        lambda h, p, timeout=1.5: ("open", simulated_open[p]) if p in simulated_open else ("closed", None),
    )

    html_out = tmp_path / "net.html"
    assert main(["netscan", "192.168.1.20", "--ports", "21,22,8899", "--offline", "--no-color", "--html", str(html_out), "--fail-on", "critical"]) == 1
    html_text = html_out.read_text(encoding="utf-8")
    assert "CVE-2011-2523" in html_text
    assert "CVE-2024-6387" in html_text
    assert "CVE-2021-41773" in html_text


@pytest.mark.parametrize(
    ("port", "banner", "expected"),
    [
        (2222, "SSH-2.0-dropbear_2019.78\r\n", ("ssh", "Dropbear", "2019.78")),
        (21, "220 ProFTPD 1.3.5 Server\r\n", ("ftp", "ProFTPD", "1.3.5")),
        (21, "220---------- Welcome to Pure-FTPd ----------\r\n", ("ftp", "Pure-FTPd", "")),
        (25, "220 mail.example ESMTP Exim 4.92 Ubuntu\r\n", ("smtp", "Exim", "4.92")),
        (25, "220 mail.example ESMTP Postfix\r\n", ("smtp", "Postfix", "")),
        (143, "* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", ("imap", "Dovecot", "")),
        (3306, "5.5.5-10.5.12-MariaDB-1\r\n", ("mysql", "MariaDB", "5.5.5")),
        (6379, "$60\r\nredis_version:6.2.1\r\n", ("redis", "Redis", "6.2.1")),
        (11211, "STAT version 1.6.9\r\n", ("memcached", "Memcached", "1.6.9")),
        (9080, "HTTP/1.1 200 OK\r\nServer: Jetty(9.4.40.v20210413)\r\n\r\n", ("http", "Jetty", "9.4.40")),
        (8881, "HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.1.10\r\n\r\n", ("http", "PHP", "8.1.10")),
    ],
)
def test_parse_service_banner_diverse_protocols_and_ports(
    port: int, banner: str, expected: tuple[str, str, str]
) -> None:
    assert parse_service_banner(port, banner) == expected


def test_audit_url_headers_with_mocked_https_response(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeHeaders(dict[str, str]):
        def get_all(self, key: str) -> list[str]:
            return ["sid=abc; Secure; HttpOnly"] if key == "Set-Cookie" else []

    class _FakeResp:
        headers = _FakeHeaders({"Server": "nginx/1.24.0"})

        def geturl(self) -> str:
            return "https://example.test/"

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: Any) -> None:
            pass

    def _fail_sock(*a: Any, **kw: Any) -> Any:
        raise OSError("skip live tls handshake")

    monkeypatch.setattr("khopesh.engines.headers_engine.socket.create_connection", _fail_sock)
    monkeypatch.setattr("khopesh.engines.headers_engine.urllib.request.urlopen", lambda *a, **kw: _FakeResp())

    rep = audit_url_headers("example.test", timeout=1.0)
    rules = {f.rule_id for f in rep.findings}
    assert {"KHOPESH-WEB-003", "KHOPESH-WEB-004", "KHOPESH-WEB-006", "KHOPESH-WEB-007", "KHOPESH-WEB-008", "KHOPESH-WEB-009"}.issubset(rules)


def test_netscan_adapts_timeout_on_high_rtt_and_retries_dropped_syn(monkeypatch: pytest.MonkeyPatch) -> None:
    from khopesh.engines.netscan_engine import _adaptive_timeout, scan_network_targets

    assert _adaptive_timeout(1.5, "1096ms") >= 3.5

    attempts: dict[int, int] = {}
    seen_timeouts: list[float] = []

    monkeypatch.setattr(
        "khopesh.engines.netscan_engine.discover_host_profile",
        lambda host, timeout=1.5: {
            "ip": host,
            "ip_version": 4,
            "is_local_machine": False,
            "icmp_alive": True,
            "arp_alive": False,
            "rtt_ms": "1096ms",
            "ttl": 242,
            "mac": "",
            "vendor": "",
            "hostname": "",
        },
    )

    def _flaky_probe(host: str, port: int, timeout: float = 1.5) -> tuple[str, OpenPortObservation | None]:
        seen_timeouts.append(timeout)
        attempts[port] = attempts.get(port, 0) + 1
        if port == 443:
            # First SYN packet dropped by home router / ISP under burst; second attempt succeeds!
            if attempts[port] == 1:
                return "filtered", None
            return "open", OpenPortObservation(host, 443, banner="HTTP/1.1 200 OK\r\nServer: Vercel\r\n\r\n", tls_version="TLSv1.3")
        return "closed", None

    monkeypatch.setattr("khopesh.engines.netscan_engine.probe_tcp_port", _flaky_probe)

    report = scan_network_targets("216.198.79.1", ports=[80, 443], timeout=1.5, offline=True)
    assert attempts[443] == 2
    assert any(t >= 3.5 for t in seen_timeouts)
    assert report.host_profiles[0]["open_count"] == 1
    assert any(f.line == 443 for f in report.findings)


def test_hosting_intel_edge_cdn_isp_smtp_and_tls_stack() -> None:
    from khopesh.engines.netscan_engine import extract_http_stack_hints, lookup_ip_hosting_intel
    from khopesh.reporters.text_reporter import format_terminal_summary

    vercel_banner = "HTTP/1.1 200 OK\r\nServer: Vercel\r\nX-Vercel-Id: fra1::abc-123\r\n\r\n"
    info = lookup_ip_hosting_intel("216.198.79.1", [vercel_banner], allow_online=False)
    assert "Vercel Edge Network" in info["hosting"]
    assert "Vercel-Region: fra1" in extract_http_stack_hints(vercel_banner)
    assert parse_service_banner(25, "452 syntax error (connecting)\r\n") == ("smtp-proxy", "ISP Transparent SMTP Filter", "")
    assert "Managed Cloud / Anycast Edge" in infer_os_from_signals(242, {80, 443}, [vercel_banner], hosting=info["hosting"])

    # Verify terminal output renders Hosting / ASN & Detected Services
    from khopesh.models import ScanReport
    rep = ScanReport(
        target_path="netscan://andro-dev.com",
        scanned_at="2026-11-28T00:00:00Z",
        duration_seconds=1.0,
        files_scanned=3,
        engines_enabled=["NETWORK"],
        host_profiles=[
            {
                "ip": "andro-dev.com",
                "resolved_ip": "216.198.79.1",
                "alive": True,
                "status": "ONLINE",
                "hostname": "Not advertised",
                "hosting": "Vercel Edge Network | AMAZON-02 (AS16509)",
                "asn": "AS16509",
                "mac": "Not in ARP",
                "vendor": "N/A",
                "os_guess": "Managed Cloud / Anycast Edge (Linux Container Backend, Edge TTL=242)",
                "ttl": 242,
                "rtt_ms": "52ms",
                "ports_probed": 55,
                "open_count": 1,
                "closed_count": 0,
                "filtered_count": 54,
                "open_services": [
                    {
                        "port": 443,
                        "service": "https",
                        "version": "Vercel",
                        "version_display": "Vercel (version hidden by server hardening)",
                        "stack": "HTTP/1.1 200 OK | Vercel-Region: fra1 | TLSv1.3 / TLS_AES_128_GCM_SHA256 / Cert: Let's Encrypt",
                    }
                ],
            }
        ],
    )
    rendered = format_terminal_summary(rep, color=False)
    assert "Vercel Edge Network | AMAZON-02 (AS16509)" in rendered
    assert "Detected Services, Versions & Stack:" in rendered
    assert "Cert: Let's Encrypt" in rendered
