"""Software Composition Analysis (SCA) & CVE Engine (Lockfiles, Ranges, OSV.dev CVSS + Offline DB)."""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegisscan.cve_intel import load_cve_database, severity_from_cvss
from aegisscan.models import EngineCategory, Finding, Severity
from aegisscan.versioning import is_version_affected

REQ_SPEC_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(===|==|~=|<=|>=|<)\s*([0-9][A-Za-z0-9_.\-]*)"
)
SEMVER_EXTRACT_RE = re.compile(r"^(?:[\^~]|>=|<=|=)?\s*(\d+\.\d+\.\d+(?:-[A-Za-z0-9.\-]+)?)")
YARN_HEADER_RE = re.compile(r'^"?(@?[A-Za-z0-9_.\-/]+)@[^:,\n]+(?:",\s*"?[^:\n]+)*"?:\s*$')
YARN_VERSION_RE = re.compile(r'^\s+version\s+"?([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.\-]*)"?\s*$')
PNPM_PKG_RE = re.compile(r"^\s*/?(@?[A-Za-z0-9_.\-/]+)@([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.\-]*)[:(]")


@dataclass(slots=True)
class DependencyRef:
    name: str
    version: str
    ecosystem: str  # "PyPI" or "npm"
    file_path: str
    line: int
    operator: str = "=="  # "==", "~=", "<=", ">=", "lock"


# 42 curated offline advisories using `(introduced_or_None, fixed_exclusive, cve, cvss, summary)`
OFFLINE_ADVISORIES: dict[tuple[str, str], list[tuple[str | None, str, str, float, str]]] = {
    # PyPI Advisories
    ("PyPI", "pyyaml"): [
        (None, "5.4", "CVE-2020-14343", 9.8, "Arbitrary code execution in PyYAML full_load / load."),
    ],
    ("PyPI", "requests"): [
        (None, "2.20.0", "CVE-2018-18074", 7.5, "Authorization header credential leak on HTTP-to-HTTPS redirect."),
        ("2.3.0", "2.31.0", "CVE-2023-32681", 6.1, "Proxy-Authorization header leaked to destination server on redirect."),
        ("2.0.0", "2.32.0", "CVE-2024-35195", 5.6, "Requests Session verify=False persists across subsequent requests."),
    ],
    ("PyPI", "urllib3"): [
        ("1.25.0", "1.26.18", "CVE-2023-45803", 4.2, "Request body not stripped on HTTP redirect after method change."),
        ("2.0.0", "2.0.7", "CVE-2023-45803", 4.2, "Request body not stripped on HTTP redirect after method change."),
        ("2.0.0", "2.2.2", "CVE-2024-37891", 4.4, "Proxy-Authorization header not stripped during cross-origin redirects."),
    ],
    ("PyPI", "jinja2"): [
        (None, "3.1.3", "CVE-2024-22195", 6.1, "Cross-site scripting via xmlattr filter keys containing spaces."),
        ("3.1.3", "3.1.4", "CVE-2024-34064", 5.4, "HTML attribute injection in Jinja2 xmlattr filter."),
        ("3.0.0", "3.1.5", "CVE-2024-56326", 6.8, "Jinja2 sandbox breakout via indirect format method execution."),
    ],
    ("PyPI", "cryptography"): [
        ("38.0.0", "41.0.6", "CVE-2023-49083", 7.5, "NULL pointer dereference loading PKCS7 certificates."),
        ("42.0.0", "42.0.4", "CVE-2024-26130", 7.5, "NULL pointer dereference in PKCS12 serialization."),
    ],
    ("PyPI", "django"): [
        ("3.2.0", "4.2.11", "CVE-2024-27351", 7.5, "Regular expression Denial-of-Service in django.utils.text.Truncator."),
        ("4.2.0", "4.2.15", "CVE-2024-42005", 9.8, "Potential SQL injection in QuerySet.values() and values_list()."),
        ("5.0.0", "5.0.8", "CVE-2024-42005", 9.8, "Potential SQL injection in QuerySet.values() and values_list()."),
    ],
    ("PyPI", "flask"): [
        (None, "2.2.5", "CVE-2023-30861", 7.5, "Session cookie disclosure under caching proxy conditions."),
        ("2.3.0", "2.3.2", "CVE-2023-30861", 7.5, "Session cookie disclosure under caching proxy conditions."),
    ],
    ("PyPI", "werkzeug"): [
        (None, "3.0.3", "CVE-2024-34069", 7.5, "Werkzeug debugger cross-origin RCE via crafted domain."),
        ("3.0.0", "3.0.6", "CVE-2024-49767", 7.5, "Resource exhaustion parsing multipart form data."),
    ],
    ("PyPI", "pillow"): [
        (None, "10.0.1", "CVE-2023-4863", 8.8, "Heap buffer overflow in WebP lossless codec (libwebp)."),
        ("10.0.0", "10.2.0", "CVE-2023-50447", 8.1, "Arbitrary code execution via ImageMath.eval environment parameter."),
        ("10.2.0", "10.3.0", "CVE-2024-28219", 6.5, "Buffer overflow in _imagingcms.c."),
    ],
    ("PyPI", "fastapi"): [
        (None, "0.109.1", "CVE-2024-24762", 7.5, "Content-Type header ReDoS via python-multipart handling."),
    ],
    ("PyPI", "starlette"): [
        ("0.13.0", "0.27.0", "CVE-2023-29159", 7.5, "Path traversal in StaticFiles on Windows."),
        ("0.28.0", "0.40.0", "CVE-2024-47874", 8.7, "Multipart form parser DoS without boundary size limits."),
    ],
    ("PyPI", "aiohttp"): [
        ("3.0.0", "3.9.2", "CVE-2024-23334", 7.5, "Directory traversal in aiohttp static file resolution when follow_symlinks=True."),
        ("3.9.2", "3.9.4", "CVE-2024-27306", 6.1, "XSS on index pages for static file handling."),
    ],
    ("PyPI", "paramiko"): [
        (None, "3.4.0", "CVE-2023-48795", 5.9, "Terrapin SSH prefix truncation vulnerability in Paramiko."),
    ],
    ("PyPI", "sqlalchemy"): [
        (None, "1.3.0", "CVE-2019-7164", 9.8, "SQL Injection via order_by / group_by parameter handling."),
    ],
    ("PyPI", "tornado"): [
        (None, "6.4.1", "CVE-2024-52804", 7.5, "Quadratic complexity DoS in cookie parsing."),
    ],
    ("PyPI", "gunicorn"): [
        (None, "22.0.0", "CVE-2024-1135", 7.5, "HTTP Request Smuggling via Transfer-Encoding header validation."),
    ],
    ("PyPI", "certifi"): [
        (None, "2023.7.22", "CVE-2023-37920", 7.5, "e-Tugra root CA trust removal security update."),
    ],
    # npm Advisories
    ("npm", "lodash"): [
        (None, "4.17.21", "CVE-2021-23337", 7.2, "Command injection via template function in lodash."),
    ],
    ("npm", "axios"): [
        ("0.8.1", "1.6.0", "CVE-2023-45857", 6.5, "CSRF token leakage in cross-site requests."),
        ("1.6.0", "1.7.4", "CVE-2024-39338", 7.5, "Server-Side Request Forgery (SSRF) via path-relative URLs."),
    ],
    ("npm", "express"): [
        (None, "4.19.2", "CVE-2024-29041", 6.1, "Open redirect bypass via malformed URLs in res.location."),
        ("4.19.2", "4.20.0", "CVE-2024-43796", 5.0, "XSS via untrusted redirect input in response.redirect()."),
    ],
    ("npm", "next"): [
        ("13.4.0", "14.1.1", "CVE-2024-34351", 7.5, "Server-Side Request Forgery (SSRF) in Next.js Server Actions redirect."),
        ("14.1.1", "14.2.10", "CVE-2024-46982", 7.5, "Cache poisoning of dynamic routes in Next.js Pages Router."),
        ("13.0.0", "14.2.25", "CVE-2025-29927", 9.1, "Next.js middleware authorization bypass via x-middleware-subrequest."),
    ],
    ("npm", "jsonwebtoken"): [
        (None, "9.0.0", "CVE-2022-23529", 7.6, "Remote code execution via crafted secretOrPublicKey object in jwt.verify."),
    ],
    ("npm", "ws"): [
        ("7.0.0", "7.5.10", "CVE-2024-37890", 7.5, "Denial of service when headers exceed maxHeadersCount threshold."),
        ("8.0.0", "8.17.1", "CVE-2024-37890", 7.5, "Denial of service when headers exceed maxHeadersCount threshold."),
    ],
    ("npm", "semver"): [
        (None, "7.5.2", "CVE-2023-26115", 7.5, "Regular Expression Denial of Service (ReDoS) in semver.coerce."),
    ],
    ("npm", "minimist"): [
        (None, "1.2.6", "CVE-2021-44906", 9.8, "Prototype pollution in minimist CLI argument parser."),
    ],
    ("npm", "tar"): [
        (None, "6.2.1", "CVE-2024-28863", 6.5, "Denial of service creating deeply nested sub-folders in node-tar."),
    ],
    ("npm", "vite"): [
        ("5.0.0", "5.2.6", "CVE-2024-31207", 5.3, "Arbitrary file read bypass via Vite dev server fs.deny."),
    ],
    ("npm", "braces"): [
        (None, "3.0.3", "CVE-2024-4068", 7.5, "Uncontrolled resource consumption / ReDoS in braces expansion."),
    ],
    ("npm", "micromatch"): [
        (None, "4.0.8", "CVE-2024-4067", 5.3, "Regular Expression Denial of Service (ReDoS) in micromatch."),
    ],
}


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


def _parse_osv_severity_and_cvss(vuln: dict[str, Any]) -> tuple[Severity, float | None]:
    """Extract accurate `Severity` and optional numeric `CVSS` from an OSV.dev advisory record."""
    label_map = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MODERATE": Severity.MEDIUM,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }

    # 1. Check numeric CVSS score if present in `severity` array
    sev_entries = vuln.get("severity")
    cvss_score: float | None = None
    vector_str = ""
    if isinstance(sev_entries, list):
        for entry in sev_entries:
            if not isinstance(entry, dict):
                continue
            raw_s = str(entry.get("score", "")).strip()
            try:
                cvss_score = float(raw_s)
                return _severity_from_cvss(cvss_score), cvss_score
            except ValueError:
                if raw_s.startswith("CVSS:"):
                    vector_str = raw_s

    # 2. Check GitHub / PyPA / npm `database_specific.severity` or `affected[].ecosystem_specific.severity`
    db_spec = vuln.get("database_specific")
    if isinstance(db_spec, dict):
        s_lbl = str(db_spec.get("severity", "")).upper().strip()
        if s_lbl in label_map:
            return label_map[s_lbl], cvss_score

    affected = vuln.get("affected")
    if isinstance(affected, list):
        for aff in affected:
            if not isinstance(aff, dict):
                continue
            for sub_key in ("ecosystem_specific", "database_specific"):
                sub = aff.get(sub_key)
                if isinstance(sub, dict):
                    s_lbl = str(sub.get("severity", "")).upper().strip()
                    if s_lbl in label_map:
                        return label_map[s_lbl], cvss_score

    # 3. Heuristic from CVSS v3 vector string when only vector is provided
    if vector_str:
        high_impacts = sum(1 for m in ("/C:H", "/I:H", "/A:H") if m in vector_str)
        if "/AV:N" in vector_str and "/PR:N" in vector_str and "/UI:N" in vector_str and high_impacts >= 2:
            return Severity.CRITICAL, 9.8
        if high_impacts >= 1 and "/AV:N" in vector_str:
            return Severity.HIGH, 7.5
        if any(m in vector_str for m in ("/C:L", "/I:L", "/A:L")):
            return Severity.MEDIUM, 5.3
        return Severity.LOW, 3.1

    return Severity.MEDIUM, None


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_dependencies(file_path: Path, rel_path: str) -> list[DependencyRef]:
    """Parse Python and Node.js manifests AND lockfiles into `DependencyRef` records."""
    name = file_path.name.lower()
    deps: list[DependencyRef] = []

    try:
        raw = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    # 1. requirements*.txt
    if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
        for lineno, line in enumerate(raw.splitlines(), start=1):
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            m = REQ_SPEC_RE.match(stripped)
            if m:
                deps.append(DependencyRef(m.group(1), m.group(3), "PyPI", rel_path, lineno, operator=m.group(2)))

    # 2. pyproject.toml (PEP 621 + Poetry dependencies)
    elif name == "pyproject.toml":
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            return []
        proj_deps = data.get("project", {}).get("dependencies", [])
        if isinstance(proj_deps, list):
            for entry in proj_deps:
                if isinstance(entry, str):
                    m = REQ_SPEC_RE.match(entry)
                    if m:
                        deps.append(DependencyRef(m.group(1), m.group(3), "PyPI", rel_path, 1, operator=m.group(2)))
        poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(poetry_deps, dict):
            for pkg_name, spec in poetry_deps.items():
                if pkg_name.lower() == "python":
                    continue
                ver_str = spec.get("version", "") if isinstance(spec, dict) else (spec if isinstance(spec, str) else "")
                vm = SEMVER_EXTRACT_RE.match(str(ver_str).strip())
                if vm:
                    op = ">=" if str(ver_str).strip().startswith(("^", ">=")) else "=="
                    deps.append(DependencyRef(pkg_name, vm.group(1), "PyPI", rel_path, 1, operator=op))

    # 3. poetry.lock / uv.lock (TOML `[[package]]`)
    elif name in ("poetry.lock", "uv.lock"):
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            return []
        packages = data.get("package", [])
        if isinstance(packages, list):
            for pkg in packages:
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) and isinstance(pkg.get("version"), str):
                    deps.append(DependencyRef(pkg["name"], pkg["version"], "PyPI", rel_path, 1, operator="lock"))

    # 4. Pipfile.lock (JSON)
    elif name == "pipfile.lock":
        try:
            pdata = json.loads(raw)
        except json.JSONDecodeError:
            return []
        for sec in ("default", "develop"):
            sec_obj = pdata.get(sec, {})
            if isinstance(sec_obj, dict):
                for pkg_name, meta in sec_obj.items():
                    if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                        ver = meta["version"].lstrip("=")
                        if ver:
                            deps.append(DependencyRef(pkg_name, ver, "PyPI", rel_path, 1, operator="lock"))

    # 5. package.json
    elif name == "package.json":
        try:
            pkg_json = json.loads(raw)
        except json.JSONDecodeError:
            return []
        lines = raw.splitlines()
        for section in ("dependencies", "devDependencies"):
            sec_obj = pkg_json.get(section, {})
            if isinstance(sec_obj, dict):
                for pkg_name, ver_spec in sec_obj.items():
                    if not isinstance(ver_spec, str):
                        continue
                    s_trim = ver_spec.strip()
                    vm = SEMVER_EXTRACT_RE.match(s_trim)
                    if vm:
                        lineno = next((i for i, ln in enumerate(lines, 1) if f'"{pkg_name}"' in ln), 1)
                        op = ">=" if s_trim.startswith(">=") else ("~=" if s_trim.startswith(("^", "~")) else "==")
                        deps.append(DependencyRef(pkg_name, vm.group(1), "npm", rel_path, lineno, operator=op))

    # 6. package-lock.json (npm v1 / v2 / v3)
    elif name == "package-lock.json":
        try:
            lock = json.loads(raw)
        except json.JSONDecodeError:
            return []
        pkgs_v2 = lock.get("packages")
        if isinstance(pkgs_v2, dict):
            for path_key, meta in pkgs_v2.items():
                if not path_key or not isinstance(meta, dict):
                    continue
                ver = meta.get("version")
                if not isinstance(ver, str):
                    continue
                pkg_name = meta.get("name") if isinstance(meta.get("name"), str) else path_key.split("node_modules/")[-1]
                if pkg_name:
                    deps.append(DependencyRef(pkg_name, ver, "npm", rel_path, 1, operator="lock"))
        elif isinstance(lock.get("dependencies"), dict):
            for pkg_name, meta in lock["dependencies"].items():
                if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                    deps.append(DependencyRef(pkg_name, meta["version"], "npm", rel_path, 1, operator="lock"))

    # 7. yarn.lock (v1 & Berry)
    elif name == "yarn.lock":
        current_pkg = ""
        header_line = 1
        for lineno, line in enumerate(raw.splitlines(), start=1):
            hm = YARN_HEADER_RE.match(line)
            if hm:
                current_pkg = hm.group(1)
                header_line = lineno
                continue
            if current_pkg:
                vm = YARN_VERSION_RE.match(line)
                if vm:
                    deps.append(DependencyRef(current_pkg, vm.group(1), "npm", rel_path, header_line, operator="lock"))
                    current_pkg = ""

    # 8. pnpm-lock.yaml
    elif name == "pnpm-lock.yaml":
        for lineno, line in enumerate(raw.splitlines(), start=1):
            pm = PNPM_PKG_RE.match(line)
            if pm:
                deps.append(DependencyRef(pm.group(1), pm.group(2), "npm", rel_path, lineno, operator="lock"))

    return deps


def _check_offline_advisories(dep: DependencyRef) -> list[Finding]:
    findings: list[Finding] = []
    norm_name = _normalize_pypi_name(dep.name) if dep.ecosystem == "PyPI" else dep.name.lower()
    _, pkg_db = load_cve_database()
    key = (dep.ecosystem, norm_name)

    matched_entries: list[tuple[str, str, float | None, Severity, str]] = []
    seen_cves: set[str] = set()

    # 1. Match structured CVE database (schema v1 or v2 with multi-range / last_affected / exact versions)
    for adv in pkg_db.get(key, []):
        if adv.cve in seen_cves:
            continue
        if adv.matches(dep.version):
            seen_cves.add(adv.cve)
            cvss_opt = adv.cvss if adv.cvss > 0 else None
            sev = adv.severity if adv.severity is not None else severity_from_cvss(cvss_opt)
            matched_entries.append((adv.fixed_for(dep.version), adv.cve, cvss_opt, sev, adv.summary))

    # 2. Inline fallback entries if not already matched
    for intro, fixed_ver, cve_id, cvss, summary in OFFLINE_ADVISORIES.get(key, []):
        if cve_id in seen_cves:
            continue
        if is_version_affected(dep.version, intro, fixed_ver):
            seen_cves.add(cve_id)
            matched_entries.append((fixed_ver, cve_id, cvss, severity_from_cvss(cvss), summary))

    for fixed_ver, cve_id, cvss_opt, sev, summary in matched_entries:
        if dep.operator == ">=":
            findings.append(
                Finding(
                    rule_id="AEGIS-SCA-003",
                    title=f"Unpinned floor `{dep.name}>={dep.version}` permits vulnerable versions (< {fixed_ver}, {cve_id})",
                    severity=Severity.MEDIUM,
                    category=EngineCategory.SCA,
                    file_path=dep.file_path,
                    line=dep.line,
                    description=f"Minimum version specifier `>={dep.version}` allows installing vulnerable `{dep.name} < {fixed_ver}` ({summary})",
                    remediation=f"Raise minimum version floor to `{dep.name}>={fixed_ver}` and commit a lockfile.",
                    cwe="CWE-1395",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    cve=cve_id,
                    cvss=cvss_opt,
                    snippet=f"{dep.name}>={dep.version}",
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="AEGIS-SCA-001",
                    title=f"Vulnerable dependency: {dep.name} {dep.version} ({cve_id})",
                    severity=sev,
                    category=EngineCategory.SCA,
                    file_path=dep.file_path,
                    line=dep.line,
                    description=summary,
                    remediation=f"Upgrade `{dep.name}` to version `{fixed_ver}` or newer.",
                    cwe="CWE-1395",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    cve=cve_id,
                    cvss=cvss_opt,
                    snippet=f"{dep.name} ({dep.version})",
                )
            )
    return findings


def _query_osv_batch(
    deps: list[DependencyRef],
    timeout: float = 6.0,
    warnings_out: list[str] | None = None,
) -> list[Finding]:
    concrete_deps = [d for d in deps if d.operator != ">="]
    if not concrete_deps:
        return []

    payload = {
        "queries": [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
            for d in concrete_deps
        ]
    }
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "AegisScan/1.1"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        if warnings_out is not None:
            warnings_out.append(
                f"Live OSV.dev advisory lookup failed ({exc}); SCA results reflect only the built-in offline CVE database "
                f"({len(OFFLINE_ADVISORIES)} packages). Pass `--offline` in air-gapped environments."
            )
        return []

    results = body.get("results", [])
    findings: list[Finding] = []
    for dep, res in zip(concrete_deps, results, strict=False):
        vulns = res.get("vulns", []) if isinstance(res, dict) else []
        for v in vulns[:5]:
            if not isinstance(v, dict):
                continue
            vuln_id = str(v.get("id", "OSV-UNKNOWN"))
            aliases = v.get("aliases", [])
            cve_id = next((str(a) for a in aliases if str(a).startswith("CVE-")), vuln_id)
            sev, cvss = _parse_osv_severity_and_cvss(v)
            summary = str(v.get("summary") or f"Known vulnerability ({cve_id}) in {dep.name} {dep.version}.")
            findings.append(
                Finding(
                    rule_id="AEGIS-SCA-002",
                    title=f"Vulnerable dependency: {dep.name} {dep.version} ({cve_id})",
                    severity=sev,
                    category=EngineCategory.SCA,
                    file_path=dep.file_path,
                    line=dep.line,
                    description=summary,
                    remediation=f"Upgrade `{dep.name}` to a patched release (advisory: {vuln_id}).",
                    cwe="CWE-1395",
                    owasp="A06:2021-Vulnerable and Outdated Components",
                    cve=cve_id,
                    cvss=cvss,
                    snippet=f"{dep.name} ({dep.version})",
                )
            )
    return findings


def scan_dependencies_sca(
    deps: list[DependencyRef],
    offline: bool = False,
    warnings_out: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for dep in deps:
        for f in _check_offline_advisories(dep):
            k = (f.file_path, dep.name.lower(), f.cve)
            if k not in seen_keys:
                seen_keys.add(k)
                findings.append(f)

    if not offline and deps:
        for f in _query_osv_batch(deps, warnings_out=warnings_out):
            k = (f.file_path, f.title.lower(), f.cve)
            # Avoid duplicating same CVE already caught by offline advisory on the same manifest
            dup_cve = any(existing.file_path == f.file_path and existing.cve == f.cve for existing in findings)
            if not dup_cve and k not in seen_keys:
                seen_keys.add(k)
                findings.append(f)

    return findings
