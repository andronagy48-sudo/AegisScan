"""Pure-Python binary PCAP network traffic forensics engine (zero external dependencies)."""

from __future__ import annotations

import re
import socket
import struct
from collections import defaultdict
from pathlib import Path

from khopesh.models import EngineCategory, Finding, Severity

FTP_CRED_RE = re.compile(rb"(?i)\b(USER|PASS)\s+([^\r\n]+)")
HTTP_BASIC_RE = re.compile(rb"(?i)Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)")


def _ip_str(raw: bytes) -> str:
    try:
        return socket.inet_ntoa(raw)
    except OSError:
        return "0.0.0.0"


def scan_pcap_file(file_path: Path, rel_path: str | None = None) -> list[Finding]:
    """Parse standard libpcap (.pcap) captures to detect port scans, cleartext auth, and SMBv1."""
    label = rel_path or file_path.name
    if file_path.suffix.lower() not in {".pcap", ".cap"}:
        return []

    try:
        data = file_path.read_bytes()
    except OSError:
        return []

    if len(data) < 24:
        return []

    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        return []

    network_type = struct.unpack(f"{endian}IHHIIII", data[:24])[6]
    if network_type != 1:  # Ethernet II (LINKTYPE_ETHERNET)
        return []

    offset = 24
    pkt_index = 0
    syn_targets: dict[tuple[str, str], set[int]] = defaultdict(set)
    syn_first_pkt: dict[tuple[str, str], int] = {}
    cleartext_seen: set[tuple[str, str, int, str]] = set()
    smbv1_seen: set[tuple[str, str]] = set()
    findings: list[Finding] = []

    while offset + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
        offset += 16
        if incl_len <= 0 or offset + incl_len > len(data):
            break

        frame = data[offset : offset + incl_len]
        offset += incl_len
        pkt_index += 1

        if len(frame) < 34:
            continue
        eth_type = struct.unpack("!H", frame[12:14])[0]
        if eth_type != 0x0800:  # IPv4
            continue

        ip_hdr = frame[14:]
        ihl = (ip_hdr[0] & 0x0F) * 4
        if len(ip_hdr) < ihl + 4:
            continue
        proto = ip_hdr[9]
        src_ip = _ip_str(ip_hdr[12:16])
        dst_ip = _ip_str(ip_hdr[16:20])

        if proto != 6:  # TCP
            continue

        tcp_seg = ip_hdr[ihl:]
        if len(tcp_seg) < 20:
            continue
        src_port, dst_port, _, _, offset_flags = struct.unpack("!HHIIH", tcp_seg[:14])
        tcp_hdr_len = ((offset_flags >> 12) & 0x0F) * 4
        flags = offset_flags & 0x01FF
        payload = tcp_seg[tcp_hdr_len:] if len(tcp_seg) >= tcp_hdr_len else b""

        is_syn = bool(flags & 0x002)
        is_ack = bool(flags & 0x010)

        # 1. Track SYN-only packets across distinct destination ports (Reconnaissance)
        if is_syn and not is_ack:
            pair = (src_ip, dst_ip)
            syn_targets[pair].add(dst_port)
            syn_first_pkt.setdefault(pair, pkt_index)

        # 2. Detect cleartext FTP / HTTP Basic authentication (Credential Access)
        if payload:
            if dst_port == 21 or src_port == 21:
                m = FTP_CRED_RE.search(payload)
                if m:
                    verb = m.group(1).decode("latin1", errors="ignore").upper()
                    key = (src_ip, dst_ip, dst_port, f"FTP-{verb}")
                    if key not in cleartext_seen:
                        cleartext_seen.add(key)
                        findings.append(
                            Finding(
                                rule_id="KHOPESH-NET-002",
                                title=f"Cleartext FTP {verb} command captured in network traffic",
                                severity=Severity.CRITICAL,
                                category=EngineCategory.PCAP,
                                file_path=label,
                                line=pkt_index,
                                description=(
                                    f"Packet #{pkt_index} ({src_ip} -> {dst_ip}:{dst_port}) transmits unencrypted "
                                    "FTP authentication data over TCP."
                                ),
                                remediation="Decommission plaintext FTP on port 21 and migrate transfers to SFTP (SSH) or FTPS (TLS).",
                                cwe="CWE-319",
                                owasp="A02:2021-Cryptographic Failures",
                                snippet=f"Packet #{pkt_index}: {src_ip}:{src_port} -> {dst_ip}:{dst_port} [FTP {verb} <REDACTED>]",
                            )
                        )

            if HTTP_BASIC_RE.search(payload):
                key = (src_ip, dst_ip, dst_port, "HTTP-BASIC")
                if key not in cleartext_seen:
                    cleartext_seen.add(key)
                    findings.append(
                        Finding(
                            rule_id="KHOPESH-NET-002",
                            title="Cleartext HTTP Basic Authorization header captured",
                            severity=Severity.HIGH,
                            category=EngineCategory.PCAP,
                            file_path=label,
                            line=pkt_index,
                            description=(
                                f"Packet #{pkt_index} ({src_ip} -> {dst_ip}:{dst_port}) sends base64-encoded credentials "
                                "over unencrypted HTTP."
                            ),
                            remediation="Enforce HTTPS (TLS 1.2+/1.3) with HSTS and rotate exposed credentials.",
                            cwe="CWE-319",
                            owasp="A02:2021-Cryptographic Failures",
                            snippet=f"Packet #{pkt_index}: {src_ip}:{src_port} -> {dst_ip}:{dst_port} [Authorization: Basic <REDACTED>]",
                        )
                    )

            # 3. Detect legacy SMBv1 header (\xffSMB) on port 445 / 139
            if (dst_port in (445, 139) or src_port in (445, 139)) and b"\xffSMB" in payload:
                smb_pair = (src_ip, dst_ip)
                if smb_pair not in smbv1_seen:
                    smbv1_seen.add(smb_pair)
                    findings.append(
                        Finding(
                            rule_id="KHOPESH-NET-003",
                            title="Legacy SMBv1 protocol negotiation detected in traffic",
                            severity=Severity.HIGH,
                            category=EngineCategory.PCAP,
                            file_path=label,
                            line=pkt_index,
                            description=(
                                f"Packet #{pkt_index} ({src_ip} -> {dst_ip}) contains legacy `0xFF 'SMB'` SMBv1 framing, "
                                "which lacks modern encryption and is associated with EternalBlue (CVE-2017-0144)."
                            ),
                            remediation="Disable SMBv1 across endpoints and enforce SMBv3 with signing and encryption.",
                            cwe="CWE-327",
                            cve="CVE-2017-0144",
                            snippet=f"Packet #{pkt_index}: {src_ip}:{src_port} -> {dst_ip}:{dst_port} [SMBv1 \\xffSMB]",
                        )
                    )

    for (src_ip, dst_ip), ports in syn_targets.items():
        if len(ports) >= 10:
            first_pkt = syn_first_pkt[(src_ip, dst_ip)]
            sample_ports = ", ".join(str(p) for p in sorted(ports)[:8])
            findings.append(
                Finding(
                    rule_id="KHOPESH-NET-001",
                    title=f"TCP SYN port scan pattern detected ({len(ports)} distinct ports)",
                    severity=Severity.HIGH,
                    category=EngineCategory.PCAP,
                    file_path=label,
                    line=first_pkt,
                    description=(
                        f"Source `{src_ip}` sent TCP SYN probes to {len(ports)} distinct ports on `{dst_ip}` "
                        "(MITRE ATT&CK Reconnaissance)."
                    ),
                    remediation="Block offending scanner IPs at the perimeter firewall and review exposed services.",
                    cwe="CWE-200",
                    snippet=f"{src_ip} -> {dst_ip} SYN probes across {len(ports)} ports ({sample_ports}, ...)",
                )
            )

    return findings
