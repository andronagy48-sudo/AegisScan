"""Software Composition Analysis (SCA) & CVE Engine (OSV.dev Batch API + Offline Advisory DB)."""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from aegisscan.models import EngineCategory, Finding, Severity

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:==|===|~=)\s*([0-9][A-Za-z0-9_.\-]*)")
PINNED_SEMVER_RE = re.compile(r"^[\^~]?(\d+\.\d+\.\d+[A-Za-z0-9.\-]*)")


@dataclass(slots=True)
class DependencyRef:
    name: str
    version: str
    ecosystem: str  # "PyPI" or "npm"
    file_path: str
    line: int


# Curated offline high-impact advisories so air-gapped / --offline runs still catch critical CVEs
OFFLINE_ADVISORIES: dict[tuple[str, str], list[tuple[str, str, float, str, str]]] = {
    # (ecosystem, lower_name): [(max_vulnerable_version, cve_id, cvss, fixed_version, summary)]
    ("PyPI", "pyyaml"): [
        ("5.3.1", "CVE-2020-14343", 9.8, "5.4", "Arbitrary code execution in PyYAML full_load / load."),
    ],
    ("PyPI", "requests"): [
        ("2.31.0", "CVE-2024-35195", 5.6, "2.32.0", "Requests session verify=False persistence on subsequent requests."),
    ],
    ("PyPI", "urllib3"): [
        ("2.0.6", "CVE-2023-45803", 4.2, "2.0.7", "Request body not stripped on HTTP redirect after method change."),
    ],
    ("PyPI", "jinja2"): [
        ("3.1.3", "CVE-2024-34064", 5.4, "3.1.4", "HTML attribute injection in Jinja2 xmlattr filter."),
    ],
    ("PyPI", "cryptography"): [
        ("42.0.3", "CVE-2024-26130", 7.5, "42.0.4", "NULL pointer dereference in PKCS12 serialization."),
    ],
    ("PyPI", "django"): [
        ("4.2.10", "CVE-2024-27351", 7.5, "4.2.11", "Regular expression Denial-of-Service in Truncator."),
    ],
    ("PyPI", "flask"): [
        ("2.2.4", "CVE-2023-30861", 7.5, "2.2.5", "Session cookie disclosure under caching proxy conditions."),
    ],
    ("PyPI", "pillow"): [
        ("10.1.0", "CVE-2023-50447", 8.1, "10.2.0", "Arbitrary code execution via ImageMath.eval environment parameter."),
    ],
    ("npm", "lodash"): [
        ("4.17.20", "CVE-2021-23337", 7.2, "4.17.21", "Command injection via template function in lodash."),
    ],
    ("npm", "axios"): [
        ("1.5.1", "CVE-2023-45857", 6.5, "1.6.0", "CSRF token leakage in cross-site requests."),
    ],
    ("npm", "express"): [
        ("4.19.1", "CVE-2024-29041", 6.1, "4.19.2", "Open redirect bypass via malformed URLs in res.location."),
    ],
    ("npm", "next"): [
        ("14.1.0", "CVE-2024-34351", 7.5, "14.1.1", "Server-Side Request Forgery (SSRF) in Next.js Server Actions redirect."),
    ],
}


def _version_tuple(v: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", v)
    return tuple(int(x) for x in nums[:4]) if nums else (0,)


def _severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def parse_dependencies(file_path: Path, rel_path: str) -> list[DependencyRef]:
    name = file_path.name.lower()
    deps: list[DependencyRef] = []

    try:
        raw = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
        for lineno, line in enumerate(raw.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = REQ_LINE_RE.match(stripped)
            if m:
                deps.append(DependencyRef(m.group(1), m.group(2), "PyPI", rel_path, lineno))

    elif name == "pyproject.toml":
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            return []
        proj_deps = data.get("project", {}).get("dependencies", [])
        if isinstance(proj_deps, list):
            for entry in proj_deps:
                if isinstance(entry, str):
                    m = REQ_LINE_RE.match(entry)
                    if m:
                        deps.append(DependencyRef(m.group(1), m.group(2), "PyPI", rel_path, 1))

    elif name == "package.json":
        try:
            pkg = json.loads(raw)
        except json.JSONDecodeError:
            return []
        lines = raw.splitlines()
        for section in ("dependencies", "devDependencies"):
            sec_obj = pkg.get(section, {})
            if isinstance(sec_obj, dict):
                for pkg_name, ver_spec in sec_obj.items():
                    if not isinstance(ver_spec, str):
                        continue
                    vm = PINNED_SEMVER_RE.match(ver_spec.strip())
                    if vm:
                        lineno = next(
                            (i for i, ln in enumerate(lines, 1) if f'"{pkg_name}"' in ln),
                            1,
                        )
                        deps.append(DependencyRef(pkg_name, vm.group(1), "npm", rel_path, lineno))

    return deps


def _check_offline_advisories(dep: DependencyRef) -> list[Finding]:
    findings: list[Finding] = []
    key = (dep.ecosystem, dep.name.lower())
    for max_vuln, cve_id, cvss, fixed_ver, summary in OFFLINE_ADVISORIES.get(key, []):
        if _version_tuple(dep.version) <= _version_tuple(max_vuln):
            findings.append(
                Finding(
                    rule_id="AEGIS-SCA-001",
                    title=f"Vulnerable dependency: {dep.name}=={dep.version} ({cve_id})",
                    severity=_severity_from_cvss(cvss),
                    category=EngineCategory.SCA,
                    file_path=dep.file_path,
                    line=dep.line,
                    description=summary,
                    remediation=f"Upgrade `{dep.name}` to version `{fixed_ver}` or newer.",
                    cwe="CWE-1395",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    cve=cve_id,
                    cvss=cvss,
                    snippet=f"{dep.name}=={dep.version}",
                )
            )
    return findings


def _query_osv_batch(deps: list[DependencyRef], timeout: float = 6.0) -> list[Finding]:
    if not deps:
        return []

    payload = {
        "queries": [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
            for d in deps
        ]
    }
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "AegisScan/1.0"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return []

    results = body.get("results", [])
    findings: list[Finding] = []
    for dep, res in zip(deps, results):
        vulns = res.get("vulns", []) if isinstance(res, dict) else []
        for v in vulns[:3]:  # Cap per package to keep reports concise
            vuln_id = v.get("id", "OSV-UNKNOWN")
            aliases = v.get("aliases", [])
            cve_id = next((a for a in aliases if str(a).startswith("CVE-")), vuln_id)
            summary = v.get("summary") or f"Known vulnerability ({cve_id}) in {dep.name} {dep.version}."
            findings.append(
                Finding(
                    rule_id="AEGIS-SCA-002",
                    title=f"Vulnerable dependency: {dep.name}=={dep.version} ({cve_id})",
                    severity=Severity.HIGH,
                    category=EngineCategory.SCA,
                    file_path=dep.file_path,
                    line=dep.line,
                    description=summary,
                    remediation=f"Upgrade `{dep.name}` to the latest patched release (reference: {vuln_id}).",
                    cwe="CWE-1395",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    cve=cve_id,
                    snippet=f"{dep.name}=={dep.version}",
                )
            )
    return findings


def scan_dependencies_sca(deps: list[DependencyRef], offline: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    seen_keys: set[tuple[str, int, str]] = set()

    for dep in deps:
        for f in _check_offline_advisories(dep):
            k = (f.file_path, f.line, f.cve)
            if k not in seen_keys:
                seen_keys.add(k)
                findings.append(f)

    if not offline and deps:
        for f in _query_osv_batch(deps):
            k = (f.file_path, f.line, f.cve)
            if k not in seen_keys:
                seen_keys.add(k)
                findings.append(f)

    return findings
