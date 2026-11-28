"""Secret & Credential Leak Detection Engine (Regex Signatures + Shannon Entropy)."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from khopesh.models import EngineCategory, Finding, Severity

TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yml", ".yaml",
    ".env", ".ini", ".cfg", ".conf", ".toml", ".sh", ".ps1", ".cs", ".go", ".rb", ".php",
}

PLACEHOLDER_WORDS = {
    "example", "sample", "your_", "your-", "changeme", "placeholder",
    "dummy", "test_key", "fake", "xxxx", "000000", "<your", "todo",
}

SECRET_SIGNATURES: list[tuple[str, str, Severity, re.Pattern[str]]] = [
    (
        "KHOPESH-SEC-001",
        "AWS Access Key ID Detected",
        Severity.CRITICAL,
        re.compile(r"\b(A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b"),
    ),
    (
        "KHOPESH-SEC-002",
        "GitHub Personal Access / Fine-Grained Token",
        Severity.CRITICAL,
        re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b"),
    ),
    (
        "KHOPESH-SEC-003",
        "Stripe Secret / Live API Key",
        Severity.CRITICAL,
        re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,}|rk_live_[0-9a-zA-Z]{24,})\b"),
    ),
    (
        "KHOPESH-SEC-004",
        "Private Cryptographic Key Block",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "KHOPESH-SEC-005",
        "Slack Bot / Webhook Token",
        Severity.HIGH,
        re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,}\b"),
    ),
    (
        "KHOPESH-SEC-006",
        "Frontend-Exposed Server Secret (NEXT_PUBLIC_ / VITE_)",
        Severity.HIGH,
        re.compile(
            r"\b(NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|API_KEY)\s*=\s*['\"]?[^\s'\"]{8,}"
        ),
    ),
]

GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(api[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|jwt[_-]?secret|password|passwd|db[_-]?pass)\b\s*[:=]\s*['"]([A-Za-z0-9+/=_\-!@#$%^&*]{16,})['"]"""
)


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _mask_secret(line: str, secret_val: str) -> str:
    if len(secret_val) <= 8:
        masked = "***REDACTED***"
    else:
        masked = f"{secret_val[:4]}...{secret_val[-3:]} (redacted)"
    return line.replace(secret_val, masked).strip()[:200]


def _is_likely_placeholder(val: str) -> bool:
    lower = val.lower()
    return any(p in lower for p in PLACEHOLDER_WORDS)


def scan_file_secrets(file_path: Path, rel_path: str) -> list[Finding]:
    name_lower = file_path.name.lower()
    if file_path.suffix.lower() not in TEXT_EXTENSIONS and not name_lower.startswith(".env"):
        return []

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    findings: list[Finding] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        if "aegis:ignore" in line:
            continue

        matched_on_line = False
        for rule_id, title, sev, regex in SECRET_SIGNATURES:
            m = regex.search(line)
            if m:
                raw_match = m.group(0)
                if _is_likely_placeholder(raw_match):
                    continue
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        category=EngineCategory.SECRETS,
                        file_path=rel_path,
                        line=lineno,
                        description="Hardcoded credential or private key detected in source tree.",
                        remediation="Revoke/rotate the exposed credential immediately and load secrets via environment variables or a secret manager.",
                        cwe="CWE-798",
                        owasp="A07:2021-Identification and Authentication Failures",
                        snippet=_mask_secret(line, raw_match),
                    )
                )
                matched_on_line = True
                break

        if matched_on_line:
            continue

        gm = GENERIC_ASSIGNMENT_RE.search(line)
        if gm:
            var_name, candidate = gm.group(1), gm.group(2)
            if _is_likely_placeholder(candidate):
                continue
            ent = shannon_entropy(candidate)
            if ent >= 3.55 or (var_name.lower().startswith(("pass", "db_pass")) and len(candidate) >= 16):
                findings.append(
                    Finding(
                        rule_id="KHOPESH-SEC-007",
                        title=f"High-Entropy Hardcoded Secret ({var_name})",
                        severity=Severity.HIGH,
                        category=EngineCategory.SECRETS,
                        file_path=rel_path,
                        line=lineno,
                        description=f"Variable `{var_name}` is assigned a high-entropy string literal (entropy={ent:.2f} bits/char).",
                        remediation="Move sensitive credentials to `.env` (excluded via `.gitignore`) or cloud secret storage.",
                        cwe="CWE-798",
                        owasp="A02:2021-Cryptographic Failures",
                        snippet=_mask_secret(line, candidate),
                    )
                )

    return findings
