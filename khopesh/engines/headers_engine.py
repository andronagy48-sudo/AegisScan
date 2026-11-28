"""Passive HTTP Security Headers & TLS Configuration Compliance Auditor."""

from __future__ import annotations

import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime

from khopesh.models import EngineCategory, Finding, ScanReport, Severity


def evaluate_http_headers(
    url: str,
    headers: dict[str, str],
    set_cookies: list[str] | None = None,
    tls_version: str | None = None,
) -> list[Finding]:
    """Pure analyzer for HTTP response headers, cookies, and negotiated TLS version."""
    norm = {k.lower(): v for k, v in headers.items()}
    findings: list[Finding] = []
    is_https = url.lower().startswith("https://")

    if not is_https:
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-001",
                title="Unencrypted HTTP scheme used without HTTPS",
                severity=Severity.HIGH,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description="Target URL uses plaintext HTTP, exposing session data and traffic to interception.",
                remediation="Enforce HTTPS (TLS 1.2/1.3) with permanent 301 redirects from HTTP to HTTPS.",
                cwe="CWE-319",
                owasp="A02:2021-Cryptographic Failures",
            )
        )

    if tls_version and tls_version in ("SSLv3", "TLSv1", "TLSv1.1"):
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-002",
                title=f"Deprecated TLS protocol version negotiated ({tls_version})",
                severity=Severity.HIGH,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description=f"Server negotiated `{tls_version}`, which is deprecated and cryptographically weak.",
                remediation="Disable TLS 1.0 and TLS 1.1; allow only TLS 1.2 and TLS 1.3.",
                cwe="CWE-326",
                owasp="A02:2021-Cryptographic Failures",
                snippet=f"Negotiated protocol: {tls_version}",
            )
        )

    if is_https and "strict-transport-security" not in norm:
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-003",
                title="Missing Strict-Transport-Security (HSTS) header",
                severity=Severity.MEDIUM,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description="Without HSTS, browsers may attempt initial plaintext HTTP requests vulnerable to SSL stripping.",
                remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
                cwe="CWE-523",
                owasp="A05:2021-Security Misconfiguration",
            )
        )

    csp = norm.get("content-security-policy", "")
    if not csp:
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-004",
                title="Missing Content-Security-Policy (CSP) header",
                severity=Severity.MEDIUM,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description="No Content-Security-Policy header is present to mitigate Cross-Site Scripting (XSS) impact.",
                remediation="Deploy a strict nonce- or hash-based `Content-Security-Policy` header.",
                cwe="CWE-693",
                owasp="A05:2021-Security Misconfiguration",
            )
        )
    elif "'unsafe-eval'" in csp:
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-005",
                title="Content-Security-Policy permits 'unsafe-eval'",
                severity=Severity.LOW,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description="CSP contains `'unsafe-eval'`, weakening defense-in-depth against DOM XSS.",
                remediation="Remove `'unsafe-eval'` from production CSP directives where possible.",
                cwe="CWE-693",
                owasp="A05:2021-Security Misconfiguration",
                snippet=f"Content-Security-Policy: {csp[:160]}",
            )
        )

    if "x-frame-options" not in norm and "frame-ancestors" not in csp.lower():
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-006",
                title="Missing Clickjacking protection (X-Frame-Options / frame-ancestors)",
                severity=Severity.MEDIUM,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description="Page can be framed by arbitrary external sites, risking UI redressing (Clickjacking).",
                remediation="Set `Content-Security-Policy: frame-ancestors 'none'` or `X-Frame-Options: DENY`.",
                cwe="CWE-1021",
                owasp="A05:2021-Security Misconfiguration",
            )
        )

    if norm.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-007",
                title="Missing X-Content-Type-Options: nosniff header",
                severity=Severity.LOW,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description="Browsers may MIME-sniff responses away from the declared Content-Type.",
                remediation="Return `X-Content-Type-Options: nosniff` on all HTTP responses.",
                cwe="CWE-16",
                owasp="A05:2021-Security Misconfiguration",
            )
        )

    server_hdr = norm.get("server", "")
    if re.search(r"/\d+\.\d+", server_hdr):
        findings.append(
            Finding(
                rule_id="KHOPESH-WEB-008",
                title=f"Server version banner disclosure ({server_hdr})",
                severity=Severity.LOW,
                category=EngineCategory.WEB,
                file_path=url,
                line=1,
                description="Exposing exact web server version numbers aids automated vulnerability fingerprinting.",
                remediation="Suppress version tokens (`server_tokens off` in Nginx / `ServerTokens Prod` in Apache).",
                cwe="CWE-200",
                owasp="A05:2021-Security Misconfiguration",
                snippet=f"Server: {server_hdr}",
            )
        )

    for cookie in set_cookies or []:
        c_low = cookie.lower()
        name_part = cookie.split("=", 1)[0].strip()
        missing = [flag for flag in ("httponly", "secure", "samesite") if flag not in c_low]
        if missing:
            findings.append(
                Finding(
                    rule_id="KHOPESH-WEB-009",
                    title=f"Cookie '{name_part}' missing security flags ({', '.join(missing)})",
                    severity=Severity.MEDIUM,
                    category=EngineCategory.WEB,
                    file_path=url,
                    line=1,
                    description=f"Cookie `{name_part}` is set without `{', '.join(missing)}` protection attributes.",
                    remediation="Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session and sensitive cookies.",
                    cwe="CWE-614",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=f"Set-Cookie: {name_part}=<REDACTED>",
                )
            )

    return findings


def audit_url_headers(url: str, timeout: float = 8.0) -> ScanReport:
    """Perform a single passive HTTP GET/HEAD check on an authorized URL to audit TLS & headers."""
    start = time.perf_counter()
    if "://" not in url:
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)
    tls_ver: str | None = None

    if parsed.scheme == "https" and parsed.hostname:
        port = parsed.port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                    tls_ver = ssock.version()
        except OSError:
            tls_ver = None

    req = urllib.request.Request(url, headers={"User-Agent": "Khopesh-ComplianceAuditor/1.0"}, method="GET")
    headers_dict: dict[str, str] = {}
    cookies: list[str] = []
    final_url = url

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = resp.geturl()
            headers_dict = dict(resp.headers.items())
            cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as exc:
        headers_dict = dict(exc.headers.items()) if exc.headers else {}
        cookies = (exc.headers.get_all("Set-Cookie") or []) if exc.headers else []

    findings = sorted(
        evaluate_http_headers(final_url, headers_dict, set_cookies=cookies, tls_version=tls_ver),
        key=lambda x: (-x.severity.rank, x.rule_id),
    )

    return ScanReport(
        target_path=final_url,
        scanned_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_seconds=time.perf_counter() - start,
        files_scanned=1,
        findings=findings,
        engines_enabled=[EngineCategory.WEB.value],
    )
