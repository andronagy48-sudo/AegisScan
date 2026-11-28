"""Static Application Security Testing (SAST) engine with AST variable/taint tracking & JS/TS lexer."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from khopesh.models import EngineCategory, Finding, Severity

SQL_KEYWORDS_RE = re.compile(
    r"\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b",
    re.IGNORECASE | re.DOTALL,
)

NON_SECURITY_HASH_HINTS = (
    "cache", "etag", "checksum", "fingerprint", "avatar", "gravatar",
    "chunk", "shard", "bucket", "dedup", "content_id", "file_id", "slug",
)
SECURITY_HASH_HINTS = (
    "pass", "pwd", "secret", "token", "auth", "jwt", "sign", "hmac", "cred", "otp",
    "api_key", "secret_key", "priv_key", "signing_key",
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


@dataclass
class _ScopeState:
    func_name: str = ""
    params: set[str] = field(default_factory=set)
    var_exprs: dict[str, ast.AST] = field(default_factory=dict)
    var_is_dynamic: dict[str, bool] = field(default_factory=dict)
    var_sql_text: dict[str, str] = field(default_factory=dict)


def _extract_static_text(node: ast.AST, scope: _ScopeState, depth: int = 0) -> str:
    """Collect string literal fragments reachable from `node` (resolving local variables)."""
    if depth > 6:
        return ""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in scope.var_sql_text:
            return scope.var_sql_text[node.id]
        target = scope.var_exprs.get(node.id)
        return _extract_static_text(target, scope, depth + 1) if target is not None else ""
    if isinstance(node, ast.JoinedStr):
        return " ".join(_extract_static_text(v, scope, depth + 1) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _extract_static_text(node.left, scope, depth + 1) + " " + _extract_static_text(node.right, scope, depth + 1)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _extract_static_text(node.func.value, scope, depth + 1)
    return ""


def _is_compile_time_constant(node: ast.AST, scope: _ScopeState, depth: int = 0) -> bool:
    """Return True if `node` evaluates strictly to constant literals (no dynamic runtime variables)."""
    if depth > 6:
        return False
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_compile_time_constant(elt, scope, depth + 1) for elt in node.elts)
    if isinstance(node, ast.JoinedStr):
        return all(
            isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and _is_compile_time_constant(v.value, scope, depth + 1))
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_compile_time_constant(node.left, scope, depth + 1) and _is_compile_time_constant(node.right, scope, depth + 1)
    if isinstance(node, ast.Name):
        if node.id in scope.params:
            return False
        if scope.var_is_dynamic.get(node.id, False):
            return False
        if node.id in scope.var_exprs:
            return _is_compile_time_constant(scope.var_exprs[node.id], scope, depth + 1)
        return False
    return False


def _is_dynamic_sql_expr(node: ast.AST, scope: _ScopeState) -> bool:
    """Detect dynamic/interpolated SQL queries, including queries built in variables (`q = f'...'; execute(q)`)."""
    if _is_compile_time_constant(node, scope):
        return False
    sql_text = _extract_static_text(node, scope)
    return bool(SQL_KEYWORDS_RE.search(sql_text))


class _PythonASTVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.findings: list[Finding] = []
        self._scopes: list[_ScopeState] = [_ScopeState()]
        self._current_lhs_names: list[str] = []

    @property
    def scope(self) -> _ScopeState:
        return self._scopes[-1]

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

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        params = {a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs} - {"self", "cls"}
        if node.args.vararg:
            params.add(node.args.vararg.arg)
        if node.args.kwarg:
            params.add(node.args.kwarg.arg)

        # Inherit outer constants while isolating local assignments
        parent = self.scope
        child = _ScopeState(
            func_name=node.name,
            params=params,
            var_exprs=dict(parent.var_exprs),
            var_is_dynamic=dict(parent.var_is_dynamic),
            var_sql_text=dict(parent.var_sql_text),
        )
        self._scopes.append(child)
        for stmt in node.body:
            self.visit(stmt)
        self._scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        lhs_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        self._current_lhs_names = lhs_names
        self.visit(node.value)
        self._current_lhs_names = []

        is_dyn = not _is_compile_time_constant(node.value, self.scope)
        txt = _extract_static_text(node.value, self.scope)
        for var in lhs_names:
            self.scope.var_exprs[var] = node.value
            self.scope.var_is_dynamic[var] = is_dyn
            if txt:
                self.scope.var_sql_text[var] = txt

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        lhs_names = [node.target.id] if isinstance(node.target, ast.Name) else []
        if node.value is not None:
            self._current_lhs_names = lhs_names
            self.visit(node.value)
            self._current_lhs_names = []
            is_dyn = not _is_compile_time_constant(node.value, self.scope)
            txt = _extract_static_text(node.value, self.scope)
            for var in lhs_names:
                self.scope.var_exprs[var] = node.value
                self.scope.var_is_dynamic[var] = is_dyn
                if txt:
                    self.scope.var_sql_text[var] = txt

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            var = node.target.id
            prev_txt = self.scope.var_sql_text.get(var, "")
            add_txt = _extract_static_text(node.value, self.scope)
            self.scope.var_sql_text[var] = (prev_txt + " " + add_txt).strip()
            if not _is_compile_time_constant(node.value, self.scope):
                self.scope.var_is_dynamic[var] = True

    def _is_non_security_hash_context(self, node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                return True

        # Gather contextual identifiers (LHS target, enclosing function name, argument variable names)
        ctx_tokens: list[str] = [self.scope.func_name.lower(), *(n.lower() for n in self._current_lhs_names)]
        for arg in node.args:
            for sub in ast.walk(arg):
                if isinstance(sub, ast.Name):
                    ctx_tokens.append(sub.id.lower())
                elif isinstance(sub, ast.Attribute):
                    ctx_tokens.append(sub.attr.lower())

        joined = " ".join(ctx_tokens)
        if any(sec in joined for sec in SECURITY_HASH_HINTS):
            return False
        return any(hint in joined for hint in NON_SECURITY_HASH_HINTS)

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted_name(node.func)

        # 1. Dynamic code execution: eval / exec
        if name in ("eval", "exec"):
            if node.args and not _is_compile_time_constant(node.args[0], self.scope):
                self._add(
                    "KHOPESH-SAST-001",
                    f"Dangerous dynamic code execution via {name}()",
                    Severity.CRITICAL,
                    node,
                    f"Calling `{name}()` on non-constant input enables arbitrary Python code execution.",
                    "Replace `eval()` with `ast.literal_eval()` for safe data parsing or explicit dispatch tables.",
                    "CWE-95",
                    "A03:2021-Injection",
                )

        # 2. OS command injection: os.system / os.popen / subprocess(..., shell=True) — ONLY when command is non-constant!
        elif name in ("os.system", "os.popen"):
            if node.args and not _is_compile_time_constant(node.args[0], self.scope):
                self._add(
                    "KHOPESH-SAST-002",
                    f"OS command injection sink via dynamic {name}()",
                    Severity.HIGH,
                    node,
                    f"`{name}()` invokes a system shell with a dynamic/variable command string.",
                    "Use `subprocess.run([cmd, arg1, ...], shell=False, check=True)` with an argument list.",
                    "CWE-78",
                    "A03:2021-Injection",
                )
        elif name.startswith("subprocess.") or name in ("Popen", "run", "call", "check_output", "check_call"):
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            cmd_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "args"), None)
            if shell_true and cmd_arg is not None and not _is_compile_time_constant(cmd_arg, self.scope):
                self._add(
                    "KHOPESH-SAST-003",
                    "Subprocess invoked with shell=True and dynamic command",
                    Severity.HIGH,
                    node,
                    "Running subprocess commands with `shell=True` and non-constant input risks shell metacharacter injection.",
                    "Pass command arguments as a list and set `shell=False` (the default).",
                    "CWE-78",
                    "A03:2021-Injection",
                )

        # 3. Unsafe deserialization
        elif name in ("pickle.load", "pickle.loads", "cPickle.loads", "marshal.load", "marshal.loads"):
            self._add(
                "KHOPESH-SAST-004",
                f"Unsafe deserialization using {name}()",
                Severity.CRITICAL,
                node,
                f"`{name}()` can execute arbitrary code when deserializing untrusted byte streams.",
                "Use safe data formats such as JSON (`json.loads`) or cryptographically verified payloads.",
                "CWE-502",
                "A08:2021-Software and Data Integrity Failures",
            )
        elif name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in _dotted_name(kw.value) for kw in node.keywords
            )
            if not has_safe_loader:
                self._add(
                    "KHOPESH-SAST-005",
                    "Unsafe YAML deserialization without SafeLoader",
                    Severity.HIGH,
                    node,
                    "`yaml.load()` without `SafeLoader` allows arbitrary Python object instantiation.",
                    "Use `yaml.safe_load(stream)` or pass `Loader=yaml.SafeLoader`.",
                    "CWE-502",
                    "A08:2021-Software and Data Integrity Failures",
                )

        # 4. SQL Injection (direct OR via variable assignment / augmentation!)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany", "raw", "executescript"):
            if node.args and _is_dynamic_sql_expr(node.args[0], self.scope):
                self._add(
                    "KHOPESH-SAST-006",
                    "Potential SQL Injection via dynamic query string",
                    Severity.CRITICAL,
                    node,
                    "SQL query passed to `.execute()` is constructed dynamically via interpolation or concatenation.",
                    "Use parameterized queries (`cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))`).",
                    "CWE-89",
                    "A03:2021-Injection",
                )

        # 5. Context-aware weak cryptographic hashes (ignores cache/etag/checksum keys & usedforsecurity=False)
        elif name in ("hashlib.md5", "hashlib.sha1", "md5", "sha1"):
            if not self._is_non_security_hash_context(node):
                self._add(
                    "KHOPESH-SAST-007",
                    f"Weak cryptographic hash algorithm ({name})",
                    Severity.MEDIUM,
                    node,
                    "MD5 and SHA-1 are collision-prone and unsuitable for password hashing or security signatures.",
                    "Use `hashlib.sha256()` for integrity, `argon2`/`bcrypt`/`scrypt` for passwords, or pass `usedforsecurity=False` for cache keys.",
                    "CWE-327",
                    "A02:2021-Cryptographic Failures",
                )

        # 6. Disabled TLS certificate verification
        elif name == "ssl._create_unverified_context":
            self._add(
                "KHOPESH-SAST-008",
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
                        "KHOPESH-SAST-008",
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
                        "KHOPESH-SAST-009",
                        "Application server started with debug=True",
                        Severity.HIGH,
                        node,
                        "Running web frameworks with `debug=True` in production can expose interactive debuggers and stack traces.",
                        "Read debug mode from environment configuration and default to `False`.",
                        "CWE-489",
                        "A05:2021-Security Misconfiguration",
                    )

        # 8. Insecure tempfile.mktemp()
        if name in ("tempfile.mktemp", "mktemp"):
            self._add(
                "KHOPESH-SAST-010",
                "Insecure temporary file creation via mktemp()",
                Severity.MEDIUM,
                node,
                "`tempfile.mktemp()` suffers from a time-of-check to time-of-use (TOCTOU) symlink race condition.",
                "Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()` instead.",
                "CWE-377",
                "A01:2021-Broken Access Control",
            )

        self.generic_visit(node)


def strip_js_comments_and_static_strings(source: str) -> str:
    """Lexical state machine stripping JS/TS `//` & `/* */` comments and masking static `'...'` / `\"...\"` string contents.

    Preserves all newlines (`\\n`), template literal `${...}` expressions, and structural quotes so
    line numbers stay 100% accurate while comments like `// el.innerHTML = x` never false-positive.
    """
    out: list[str] = []
    n = len(source)
    i = 0
    state = "CODE"  # CODE, LINE_COMMENT, BLOCK_COMMENT, SINGLE_STR, DOUBLE_STR, TEMPLATE_STR

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if state == "CODE":
            if ch == "/" and nxt == "/":
                out.extend([" ", " "])
                i += 2
                state = "LINE_COMMENT"
            elif ch == "/" and nxt == "*":
                out.extend([" ", " "])
                i += 2
                state = "BLOCK_COMMENT"
            elif ch == "'":
                out.append("'")
                i += 1
                state = "SINGLE_STR"
            elif ch == '"':
                out.append('"')
                i += 1
                state = "DOUBLE_STR"
            elif ch == "`":
                out.append("`")
                i += 1
                state = "TEMPLATE_STR"
            else:
                out.append(ch)
                i += 1

        elif state == "LINE_COMMENT":
            if ch == "\n":
                out.append("\n")
                state = "CODE"
            else:
                out.append(" ")
            i += 1

        elif state == "BLOCK_COMMENT":
            if ch == "*" and nxt == "/":
                out.extend([" ", " "])
                i += 2
                state = "CODE"
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1

        elif state == "SINGLE_STR":
            if ch == "\\" and i + 1 < n:
                out.extend([" ", "\n" if nxt == "\n" else " "])
                i += 2
            elif ch == "'":
                out.append("'")
                i += 1
                state = "CODE"
            elif ch == "\n":
                out.append("\n")
                i += 1
                state = "CODE"
            else:
                # Keep `0` or `false` intact only for NODE_TLS_REJECT_UNAUTHORIZED='0' checks
                out.append(ch if ch == "0" else "_")
                i += 1

        elif state == "DOUBLE_STR":
            if ch == "\\" and i + 1 < n:
                out.extend([" ", "\n" if nxt == "\n" else " "])
                i += 2
            elif ch == '"':
                out.append('"')
                i += 1
                state = "CODE"
            elif ch == "\n":
                out.append("\n")
                i += 1
                state = "CODE"
            else:
                out.append(ch if ch == "0" else "_")
                i += 1

        elif state == "TEMPLATE_STR":
            if ch == "\\" and i + 1 < n:
                out.extend([" ", "\n" if nxt == "\n" else " "])
                i += 2
            elif ch == "`":
                out.append("`")
                i += 1
                state = "CODE"
            elif ch == "$" and nxt == "{":
                out.extend(["$", "{"])
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append("_")
                i += 1

    return "".join(out)


# Note: static `el.innerHTML = "___"` (with no `+` concatenation) is excluded by negative lookahead!
JS_TS_RULES: list[tuple[str, str, Severity, re.Pattern[str], str, str, str, str]] = [
    (
        "KHOPESH-SAST-101",
        "DOM-based XSS sink (dangerouslySetInnerHTML / dynamic innerHTML)",
        Severity.HIGH,
        re.compile(
            r"dangerouslySetInnerHTML"
            r"|\.innerHTML\s*=(?!\s*(?:'[_0]*'|\"[_0]*\"|`[_0]*`)\s*(?:;|$))"
            r"|document\.write\s*\((?!\s*(?:'[_0]*'|\"[_0]*\"|`[_0]*`)\s*\))"
        ),
        "Direct HTML injection sinks execute arbitrary JavaScript if populated with unsanitized dynamic data.",
        "Render plain text via JSX/textContent, or sanitize untrusted HTML with `DOMPurify.sanitize()`.",
        "CWE-79",
        "A03:2021-Injection",
    ),
    (
        "KHOPESH-SAST-102",
        "Dynamic JavaScript execution via eval() or new Function()",
        Severity.HIGH,
        re.compile(r"\b(eval\s*\(|new\s+Function\s*\()"),
        "Evaluating dynamic strings as JavaScript code introduces code injection and XSS risk.",
        "Use `JSON.parse()` for structured data and avoid dynamic code evaluation.",
        "CWE-95",
        "A03:2021-Injection",
    ),
    (
        "KHOPESH-SAST-103",
        "Node.js child_process shell command execution",
        Severity.HIGH,
        re.compile(r"\b(exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[A-Za-z_$][A-Za-z0-9_$.]*|\S+\s*\+)"),
        "Passing dynamic variables or interpolated template strings to `exec`/`execSync` invokes a shell and risks OS command injection.",
        "Use `execFile()` or `spawn()` with an argument array and `shell: false`.",
        "CWE-78",
        "A03:2021-Injection",
    ),
    (
        "KHOPESH-SAST-104",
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

    sanitized_js = strip_js_comments_and_static_strings(content)
    sanitized_lines = sanitized_js.splitlines()

    findings: list[Finding] = []
    for idx, clean_line in enumerate(sanitized_lines, start=1):
        if not clean_line.strip():
            continue
        raw_snippet = _get_line_snippet(lines, idx)
        for rule_id, title, sev, pattern, desc, fix, cwe, owasp in JS_TS_RULES:
            if pattern.search(clean_line):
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
                        snippet=raw_snippet,
                    )
                )
    return findings
