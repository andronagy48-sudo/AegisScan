"""Container & Infrastructure Configuration Hardening Engine (Dockerfile, Compose, Web Config)."""

from __future__ import annotations

import re
from pathlib import Path

from khopesh.models import EngineCategory, Finding, Severity

SENSITIVE_PORTS = {"21", "23", "139", "445", "3306", "3389", "5432", "6379", "27017"}


def _scan_dockerfile(lines: list[str], rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    has_user_directive = False
    last_user_is_root = False
    last_user_line = 1

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()

        if upper.startswith("FROM "):
            image_ref = stripped.split()[1] if len(stripped.split()) > 1 else ""
            if ":latest" in image_ref or (":" not in image_ref and "@" not in image_ref and image_ref.lower() != "scratch"):
                findings.append(
                    Finding(
                        rule_id="KHOPESH-CFG-001",
                        title="Unpinned container base image (:latest or missing tag)",
                        severity=Severity.MEDIUM,
                        category=EngineCategory.CONFIG,
                        file_path=rel_path,
                        line=lineno,
                        description=f"Base image `{image_ref}` is unpinned, risking supply-chain drift and unverified builds.",
                        remediation="Pin base images to an explicit version tag or immutable SHA-256 digest.",
                        cwe="CWE-1104",
                        owasp="A08:2021-Software and Data Integrity Failures",
                        snippet=stripped[:200],
                    )
                )

        elif upper.startswith("USER "):
            has_user_directive = True
            user_val = stripped.split(maxsplit=1)[1].strip().lower()
            last_user_is_root = user_val in ("root", "0", "0:0")
            last_user_line = lineno

        elif upper.startswith("ADD ") and ("http://" in stripped.lower() or "https://" in stripped.lower()):
            findings.append(
                Finding(
                    rule_id="KHOPESH-CFG-002",
                    title="Dockerfile ADD instruction fetches remote URL without checksum",
                    severity=Severity.MEDIUM,
                    category=EngineCategory.CONFIG,
                    file_path=rel_path,
                    line=lineno,
                    description="Using `ADD` with remote URLs skips cryptographic checksum verification.",
                    remediation="Use `RUN curl -fsSL ... && sha256sum -c` and `COPY` for local files.",
                    cwe="CWE-494",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    snippet=stripped[:200],
                )
            )

        elif upper.startswith("EXPOSE "):
            ports = re.findall(r"\b(\d{2,5})\b", stripped)
            for p in ports:
                if p in SENSITIVE_PORTS:
                    findings.append(
                        Finding(
                            rule_id="KHOPESH-CFG-003",
                            title=f"Sensitive administrative/database port exposed ({p})",
                            severity=Severity.MEDIUM,
                            category=EngineCategory.CONFIG,
                            file_path=rel_path,
                            line=lineno,
                            description=f"Container exposes port `{p}`, which is commonly targeted if published externally.",
                            remediation="Restrict sensitive ports to internal container networks and avoid host port publishing.",
                            cwe="CWE-284",
                            owasp="A05:2021-Security Misconfiguration",
                            snippet=stripped[:200],
                        )
                    )

    if lines and (not has_user_directive or last_user_is_root):
        findings.append(
            Finding(
                rule_id="KHOPESH-CFG-004",
                title="Container runs as root user",
                severity=Severity.HIGH,
                category=EngineCategory.CONFIG,
                file_path=rel_path,
                line=last_user_line,
                description="No non-root `USER` instruction is active, so container processes execute as UID 0 (root).",
                remediation="Create a dedicated unprivileged user (`RUN useradd -r appuser`) and set `USER appuser`.",
                cwe="CWE-250",
                owasp="A05:2021-Security Misconfiguration",
                snippet=_safe_line(lines, last_user_line),
            )
        )

    return findings


def _scan_compose(lines: list[str], rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if re.match(r"privileged\s*:\s*true\b", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="KHOPESH-CFG-005",
                    title="Privileged container enabled in Docker Compose",
                    severity=Severity.CRITICAL,
                    category=EngineCategory.CONFIG,
                    file_path=rel_path,
                    line=lineno,
                    description="`privileged: true` grants full host kernel capabilities and enables trivial container escape.",
                    remediation="Remove `privileged: true` and grant only minimal Linux capabilities via `cap_add`.",
                    cwe="CWE-250",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=stripped[:200],
                )
            )
        elif "/var/run/docker.sock" in stripped:
            findings.append(
                Finding(
                    rule_id="KHOPESH-CFG-006",
                    title="Docker daemon socket mounted inside container",
                    severity=Severity.CRITICAL,
                    category=EngineCategory.CONFIG,
                    file_path=rel_path,
                    line=lineno,
                    description="Mounting `/var/run/docker.sock` gives the container root-equivalent control over the host.",
                    remediation="Avoid mounting `docker.sock` or place a read-only socket proxy in front of the Docker API.",
                    cwe="CWE-250",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=stripped[:200],
                )
            )
    return findings


def _scan_web_config(lines: list[str], rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if "'unsafe-eval'" in stripped or '"unsafe-eval"' in stripped:
            findings.append(
                Finding(
                    rule_id="KHOPESH-CFG-007",
                    title="Content-Security-Policy allows 'unsafe-eval'",
                    severity=Severity.MEDIUM,
                    category=EngineCategory.CONFIG,
                    file_path=rel_path,
                    line=lineno,
                    description="Including `'unsafe-eval'` weakens CSP protection against DOM-based Cross-Site Scripting.",
                    remediation="Remove `'unsafe-eval'` from production CSP policies and use strict nonces/hashes.",
                    cwe="CWE-693",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=stripped[:200],
                )
            )
        if re.search(r"Access-Control-Allow-Origin['\"\s:=]+\*", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="KHOPESH-CFG-008",
                    title="Permissive wildcard CORS policy (Access-Control-Allow-Origin: *)",
                    severity=Severity.LOW,
                    category=EngineCategory.CONFIG,
                    file_path=rel_path,
                    line=lineno,
                    description="Wildcard CORS allows any external origin to read responses from public endpoints.",
                    remediation="Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted origins.",
                    cwe="CWE-942",
                    owasp="A05:2021-Security Misconfiguration",
                    snippet=stripped[:200],
                )
            )
    return findings


def _safe_line(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:200]
    return ""


def scan_file_config(file_path: Path, rel_path: str) -> list[Finding]:
    name_lower = file_path.name.lower()
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []

    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        return _scan_dockerfile(lines, rel_path)

    if name_lower in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        return _scan_compose(lines, rel_path)

    if name_lower in ("nginx.conf", "next.config.js", "next.config.mjs", "vercel.json", "netlify.toml"):
        return _scan_web_config(lines, rel_path)

    return []
