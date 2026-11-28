"""Static Application Security Testing (SAST) engine using Python AST & JS/TS rules."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from aegisscan.models import EngineCategory, Finding, Severity

SQL_KEYWORDS_RE = re.compile(
    r"\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b",
    re.IGNORECASE,
)


def _get_line_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:220]
    return ""


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_dynamic_sql(node: ast.AST) -> bool:
    """Detect f-strings, %-formatting, or string concatenation containing SQL statements."""
    if isinstance(node, ast.JoinedStr):
        literal_part = " ".join(
            c.value for c in node.values if isinstance(c, ast.Constant) and isinstance(c.value, str)
        )
        has_expr = any(isinstance(c, ast.FormattedValue) for c in node.values)
        return has_expr and bool(SQL_KEYWORDS_RE.search(literal_part))

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        text_chunks: list[str] = []
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                text_chunks.append(sub.value)
        return bool(SQL_KEYWORDS_RE.search(" ".join(text_chunks)))

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        if isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str):
            return bool(SQL_KEYWORDS_RE.search(node.func.value.value))

    return False


class _PythonASTVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[Finding] = []

    def _add(
        self,
        rule_id: str,
        title: str,
        severity: Severity,
        node: ast.AST,
        description: str,
        remediation: str,
        cwe: str,
        owasp: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category=EngineCategory.SAST,
                file_path=self.rel_path,
                line=lineno,
                column=col,
                description=description,
                remediation=remediation,
                cwe=cwe,
                owasp=owasp,
                snippet=_get_line_snippet(self.lines, lineno),
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted_name(node.func)

        # 1. Dynamic code execution: eval / exec
        if name in ("eval", "exec"):
            if not (node.args and isinstance(node.args[0], ast.Constant)):
                self._add(
                    "AEGIS-SAST-001",
                    f"Dangerous dynamic code execution via {name}()",
                    Severity.CRITICAL,
                    node,
                    f"Calling `{name}()` on non-constant input enables arbitrary Python code execution.",
                    "Replace `eval()` with `ast.literal_eval()` for safe data parsing or explicit dispatch tables.",
                    "CWE-95",
                    "A03:2021-Injection",
                )

        # 2. OS command injection: os.system / os.popen / subprocess(..., shell=True)
        elif name in ("os.system", "os.popen"):
            self._add(
                "AEGIS-SAST-002",
                f"OS command execution via {name}()",
                Severity.HIGH,
                node,
                f"`{name}()` invokes a system shell directly and is prone to command injection if untrusted input reaches it.",
                "Use `subprocess.run([cmd, arg1, ...], shell=False, check=True)` with an argument list.",
                "CWE-78",
                "A03:2021-Injection",
            )
        elif name.startswith("subprocess.") or name in ("Popen", "run", "call", "check_output", "check_call"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        "AEGIS-SAST-003",
                        "Subprocess invoked with shell=True",
                        Severity.HIGH,
                        node,
                        "Running subprocess commands with `shell=True` exposes the process to shell metacharacter injection.",
                        "Pass command arguments as a list and set `shell=False` (the default).",
                        "CWE-78",
                        "A03:2021-Injection",
                    )

        # 3. Unsafe deserialization: pickle.loads / pickle.load / marshal.loads / yaml.load without SafeLoader
        elif name in ("pickle.load", "pickle.loads", "cPickle.loads", "marshal.load", "marshal.loads"):
            self._add(
                "AEGIS-SAST-004",
                f"Unsafe deserialization using {name}()",
                Severity.CRITICAL,
                node,
                f"`{name}()` can execute arbitrary code when deserializing untrusted byte streams.",
                "Use safe data formats such as JSON (`json.loads`) or Cryptographically signed payloads.",
                "CWE-502",
                "A08:2021-Software and Data Integrity Failures",
            )
        elif name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in _dotted_name(kw.value) for kw in node.keywords
            )
            if not has_safe_loader:
                self._add(
                    "AEGIS-SAST-005",
                    "Unsafe YAML deserialization without SafeLoader",
                    Severity.HIGH,
                    node,
                    "`yaml.load()` without `SafeLoader` allows arbitrary Python object instantiation.",
                    "Use `yaml.safe_load(stream)` or pass `Loader=yaml.SafeLoader`.",
                    "CWE-502",
                    "A08:2021-Software and Data Integrity Failures",
                )

        # 4. SQL Injection via dynamic string construction in .execute() / .executemany() / .raw()
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany", "raw"):
            if node.args and _is_dynamic_sql(node.args[0]):
                self._add(
                    "AEGIS-SAST-006",
                    "Potential SQL Injection via dynamic query string",
                    Severity.CRITICAL,
                    node,
                    "SQL query is constructed dynamically using string interpolation/concatenation inside `.execute()`.",
                    "Use parameterized queries (`cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`).",
                    "CWE-89",
                    "A03:2021-Injection",
                )

        # 5. Weak cryptographic hashes: hashlib.md5 / hashlib.sha1
        elif name in ("hashlib.md5", "hashlib.sha1", "md5", "sha1"):
            used_for_sec = True
            for kw in node.keywords:
                if kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    used_for_sec = False
            if used_for_sec:
                self._add(
                    "AEGIS-SAST-007",
                    f"Weak cryptographic hash algorithm ({name})",
                    Severity.MEDIUM,
                    node,
                    "MD5 and SHA-1 are collision-prone and unsuitable for password hashing or security signatures.",
                    "Use `hashlib.sha256()` for integrity, or `argon2` / `bcrypt` / `hashlib.scrypt()` for passwords.",
                    "CWE-327",
                    "A02:2021-Cryptographic Failures",
                )

        # 6. Disabled TLS certificate verification (requests/httpx verify=False or ssl._create_unverified_context)
        elif name == "ssl._create_unverified_context":
            self._add(
                "AEGIS-SAST-008",
                "Disabled SSL/TLS certificate verification",
                Severity.HIGH,
                node,
                "`ssl._create_unverified_context()` disables certificate validation, enabling MITM interception.",
                "Use `ssl.create_default_context()` with valid CA trust stores.",
                "CWE-295",
                "A02:2021-Cryptographic Failures",
            )
        else:
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    self._add(
                        "AEGIS-SAST-008",
                        "TLS certificate verification disabled (verify=False)",
                        Severity.HIGH,
                        node,
                        "Setting `verify=False` in HTTP client requests exposes traffic to Man-in-the-Middle attacks.",
                        "Remove `verify=False` or configure a custom CA bundle path (`verify='/path/to/ca.pem'`).",
                        "CWE-295",
                        "A02:2021-Cryptographic Failures",
                    )

        # 7. Flask / Django debug=True in app.run(...)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "run":
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        "AEGIS-SAST-009",
                        "Application server started with debug=True",
                        Severity.HIGH,
                        node,
                        "Running web frameworks with `debug=True` in production can expose interactive debuggers (e.g. Werkzeug RCE) and stack traces.",
                        "Read debug mode from environment configuration and default to `False`.",
                        "CWE-489",
                        "A05:2021-Security Misconfiguration",
                    )

        # 8. Insecure tempfile.mktemp()
        if name in ("tempfile.mktemp", "mktemp"):
            self._add(
                "AEGIS-SAST-010",
                "Insecure temporary file creation via mktemp()",
                Severity.MEDIUM,
                node,
                "`tempfile.mktemp()` suffers from a time-of-check to time-of-use (TOCTOU) symlink race condition.",
                "Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()` instead.",
                "CWE-377",
                "A01:2021-Broken Access Control",
            )

        self.generic_visit(node)


JS_TS_RULES: list[tuple[str, str, Severity, re.Pattern[str], str, str, str, str]] = [
    (
        "AEGIS-SAST-101",
        "DOM-based XSS sink (dangerouslySetInnerHTML / innerHTML)",
        Severity.HIGH,
        re.compile(r"(dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()"),
        "Direct HTML injection sinks execute arbitrary JavaScript if populated with unsanitized user input.",
        "Render plain text via JSX/textContent, or sanitize untrusted HTML with `DOMPurify.sanitize()`.",
        "CWE-79",
        "A03:2021-Injection",
    ),
    (
        "AEGIS-SAST-102",
        "Dynamic JavaScript execution via eval() or new Function()",
        Severity.HIGH,
        re.compile(r"\b(eval\s*\(|new\s+Function\s*\()"),
        "Evaluating dynamic strings as JavaScript code introduces code injection and XSS risk.",
        "Use `JSON.parse()` for structured data and avoid dynamic code evaluation.",
        "CWE-95",
        "A03:2021-Injection",
    ),
    (
        "AEGIS-SAST-103",
        "Node.js child_process shell command execution",
        Severity.HIGH,
        re.compile(r"\bchild_process\b.*\b(exec|execSync)\s*\(|\b(exec|execSync)\s*\(\s*`"),
        "Passing template strings to `exec`/`execSync` invokes a shell and risks OS command injection.",
        "Use `execFile()` or `spawn()` with an argument array and `shell: false`.",
        "CWE-78",
        "A03:2021-Injection",
    ),
    (
        "AEGIS-SAST-104",
        "TLS certificate validation disabled (NODE_TLS_REJECT_UNAUTHORIZED=0)",
        Severity.HIGH,
        re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*['\"]?\s*[:=]\s*['\"]?0['\"]?|rejectUnauthorized\s*:\s*false"),
        "Disabling TLS certificate validation allows attackers on the network path to intercept encrypted traffic.",
        "Keep `rejectUnauthorized: true` and configure trusted root certificates properly.",
        "CWE-295",
        "A02:2021-Cryptographic Failures",
    ),
]


def scan_file_sast(file_path: Path, rel_path: str) -> list[Finding]:
    suffix = file_path.suffix.lower()
    if suffix not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs"}:
        return []

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    lines = content.splitlines()

    if suffix == ".py":
        try:
            tree = ast.parse(content, filename=rel_path)
        except SyntaxError:
            return []
        visitor = _PythonASTVisitor(rel_path, lines)
        visitor.visit(tree)
        return visitor.findings

    findings: list[Finding] = []
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        for rule_id, title, sev, pattern, desc, fix, cwe, owasp in JS_TS_RULES:
            if pattern.search(raw_line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        category=EngineCategory.SAST,
                        file_path=rel_path,
                        line=idx,
                        description=desc,
                        remediation=fix,
                        cwe=cwe,
                        owasp=owasp,
                        snippet=stripped[:220],
                    )
                )
    return findings
