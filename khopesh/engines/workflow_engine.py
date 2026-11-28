"""GitHub Actions Workflow & Composite Action Supply-Chain Audit Engine.

Scans `.github/workflows/*.yml` / `.yaml` files and `action.yml` / `action.yaml`
metadata files for CI/CD supply-chain risks using a zero-dependency,
indentation-aware YAML line scanner.

Known parser limitations (zero-dependency stdlib-only scanner):
- YAML anchors, aliases, and merge keys (`&anchor`, `*alias`, `<<: *alias`) are
  not expanded.
- Multi-document YAML streams (`---`) are treated as a single document.
- Multi-line quoted scalars (e.g. a double-quoted string spanning several lines)
  are not joined; block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`) are supported.
- Dynamic `runs-on` values computed via expressions (e.g. `${{ matrix.os }}`) or
  `github-script` scripts loaded from external files are not statically resolved.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from khopesh.models import EngineCategory, Finding, Severity

_FIRST_PARTY_OWNERS = frozenset({"actions", "github"})
_PRIVILEGED_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})
_PR_TRIGGERS = frozenset({"pull_request", "pull_request_target"})

_OWASP_PPE = "CICD-SEC-4: Poisoned Pipeline Execution"
_OWASP_DCA = "CICD-SEC-3: Dependency Chain Abuse"
_OWASP_PBAC = "CICD-SEC-5: Insufficient PBAC"

# Key-value line matcher: supports unquoted or single/double quoted keys.
_KV_RE = re.compile(r"""^(?:(?P<q>['"])(?P<qkey>[A-Za-z0-9_.-]+)(?P=q)|(?P<key>[A-Za-z0-9_.-]+))\s*:(?:\s+(?P<val>.*)|\s*)$""")
_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-]?\d*|\d*[+-]?)$")
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_ACTION_REF_RE = re.compile(r"^([^/@]+)/([^@]+)@(.+)$")
_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}")

_UNTRUSTED_CHECKOUT_REF_RE = re.compile(
    r"\b("
    r"github\.event\.pull_request\.head\.(?:sha|ref)"
    r"|github\.head_ref"
    r"|github\.event\.workflow_run\.head_(?:sha|branch)"
    r")\b",
    re.IGNORECASE,
)

_HIGH_INJECTION_CONTEXT_RE = re.compile(
    r"\b("
    r"github\.event\.issue\.(?:title|body)"
    r"|github\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|github\.event\.comment\.body"
    r"|github\.event\.review\.body"
    r"|github\.event\.review_comment\.body"
    r"|github\.event\.pages(?:\.\*|\[\d+\])\.page_name"
    r"|github\.event\.commits(?:\.\*|\[\d+\])\.(?:message|author\.email|author\.name)"
    r"|github\.event\.head_commit\.(?:message|author\.email|author\.name)"
    r"|github\.event\.discussion\.(?:title|body)"
    r"|github\.head_ref"
    r"|github\.event\.workflow_run\.(?:head_branch|head_commit\.message)"
    r")\b",
    re.IGNORECASE,
)

_MEDIUM_INJECTION_CONTEXT_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_.])github\.event\.inputs\.[A-Za-z0-9_-]+"
    r"|(?<![A-Za-z0-9_.])inputs\.[A-Za-z0-9_-]+)",
    re.IGNORECASE,
)

_UNSECURE_COMMANDS_RE = re.compile(
    r"""\bACTIONS_ALLOW_UNSECURE_COMMANDS\s*[:=]\s*['"]?true['"]?(?:\s|$|;|"|')""",
    re.IGNORECASE,
)


@dataclass(slots=True)
class _StepRecord:
    uses: str | None = None
    uses_line: int = 0
    uses_snippet: str = ""
    with_ref_line: int = 0
    with_ref_val: str = ""
    with_ref_snippet: str = ""
    persist_credentials_false: bool = False
    run_lines: list[tuple[int, str, str]] = field(default_factory=list)
    script_lines: list[tuple[int, str, str]] = field(default_factory=list)


def is_workflow_file(rel_path: str) -> bool:
    """Return True for `.github/workflows/*.yml|*.yaml` (any prefix) or `action.yml|action.yaml` anywhere."""
    norm = rel_path.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p and p != "."]
    if not parts:
        return False
    filename = parts[-1]
    if filename in ("action.yml", "action.yaml"):
        return True
    if (
        len(parts) >= 3
        and parts[-3] == ".github"
        and parts[-2] == "workflows"
        and filename.endswith((".yml", ".yaml"))
        and filename not in (".yml", ".yaml")
    ):
        return True
    return False


def _is_github_workflow(rel_path: str) -> bool:
    """Return True only for workflow files under `.github/workflows/` (excludes `action.yml`)."""
    norm = rel_path.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p and p != "."]
    if len(parts) < 3:
        return False
    filename = parts[-1]
    return (
        parts[-3] == ".github"
        and parts[-2] == "workflows"
        and filename.endswith((".yml", ".yaml"))
        and filename not in (".yml", ".yaml")
    )


def _strip_yaml_comment(line: str) -> str:
    """Strip YAML `# ...` comments outside single/double quoted strings."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _unquote(val: str) -> str:
    """Strip surrounding whitespace and matching single/double quotes."""
    s = val.strip()
    if len(s) >= 2 and ((s[0] == "'" and s[-1] == "'") or (s[0] == '"' and s[-1] == '"')):
        return s[1:-1].strip()
    return s


def _parse_kv(text: str) -> tuple[str, str] | None:
    """Parse a YAML `key: value` segment, returning `(key, value)` or None."""
    m = _KV_RE.match(text)
    if not m:
        return None
    key = m.group("qkey") or m.group("key") or ""
    val = (m.group("val") or "").strip()
    return key, val


def _extract_flow_items(text: str) -> list[str]:
    """Extract scalar items from a YAML flow sequence `[a, b]` or flow mapping `{a: {}, b: {}}`."""
    s = text.strip()
    if s.startswith("["):
        s = s[1:]
    if s.endswith("]"):
        s = s[:-1]
    if s.startswith("{"):
        s = s[1:]
    if s.endswith("}"):
        s = s[:-1]
    items: list[str] = []
    for raw_part in s.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if ":" in part:
            part = part.split(":", 1)[0].strip()
        cleaned = _unquote(part)
        if cleaned:
            items.append(cleaned)
    return items


def _find_injection_matches(text: str) -> tuple[list[str], list[str]]:
    """Return `(high_matches, medium_matches)` of untrusted contexts inside `${{ ... }}`."""
    high_hits: list[str] = []
    medium_hits: list[str] = []
    for expr_match in _EXPR_RE.finditer(text):
        expr = expr_match.group(1)
        for hm in _HIGH_INJECTION_CONTEXT_RE.finditer(expr):
            high_hits.append(hm.group(1))
        for mm in _MEDIUM_INJECTION_CONTEXT_RE.finditer(expr):
            medium_hits.append(mm.group(0))
    return high_hits, medium_hits


def _is_checkout_action(uses: str | None) -> bool:
    if not uses:
        return False
    return _unquote(uses).lower().startswith("actions/checkout@")


def _is_github_script_action(uses: str | None) -> bool:
    if not uses:
        return False
    return _unquote(uses).lower().startswith("actions/github-script@")


def _safe_line(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:200]
    return ""


def _add_finding(findings: list[Finding], seen: set[tuple[str, int]], finding: Finding) -> None:
    key = (finding.rule_id, finding.line)
    if key not in seen:
        seen.add(key)
        findings.append(finding)


def _check_uses_pin(
    uses_val: str,
    lineno: int,
    snippet: str,
    rel_path: str,
    findings: list[Finding],
    seen: set[tuple[str, int]],
) -> None:
    ref_str = _unquote(uses_val)
    if not ref_str or ref_str.startswith("./") or ref_str.startswith(".\\"):
        return

    if ref_str.lower().startswith("docker://"):
        if _DOCKER_DIGEST_RE.search(ref_str):
            return
        _add_finding(
            findings,
            seen,
            Finding(
                rule_id="KHOPESH-GHA-003",
                title="Action not pinned to a full-length commit SHA",
                severity=Severity.MEDIUM,
                category=EngineCategory.CICD,
                file_path=rel_path,
                line=lineno,
                description=f"Docker action `{ref_str}` is not pinned to an immutable `@sha256:` digest.",
                remediation="Pin Docker actions to an immutable image digest (`docker://image@sha256:<64-hex>`).",
                cwe="CWE-829",
                owasp=_OWASP_DCA,
                snippet=snippet,
            ),
        )
        return

    m = _ACTION_REF_RE.match(ref_str)
    if not m:
        return
    owner, _repo_path, ref = m.group(1), m.group(2), m.group(3)
    if _SHA40_RE.match(ref):
        return

    is_first_party = owner.lower() in _FIRST_PARTY_OWNERS
    severity = Severity.LOW if is_first_party else Severity.MEDIUM
    party_label = "First-party" if is_first_party else "Third-party"
    _add_finding(
        findings,
        seen,
        Finding(
            rule_id="KHOPESH-GHA-003",
            title="Action not pinned to a full-length commit SHA",
            severity=severity,
            category=EngineCategory.CICD,
            file_path=rel_path,
            line=lineno,
            description=(
                f"{party_label} action/workflow `{ref_str}` uses mutable ref `{ref}` "
                "instead of an immutable 40-character commit SHA."
            ),
            remediation="Pin the action or reusable workflow to a full 40-character commit SHA (with an optional version comment).",
            cwe="CWE-829",
            owasp=_OWASP_DCA,
            snippet=snippet,
        ),
    )


def _check_injection_lines(
    code_lines: list[tuple[int, str, str]],
    rel_path: str,
    context_label: str,
    findings: list[Finding],
    seen: set[tuple[str, int]],
) -> None:
    for lineno, scan_text, snippet in code_lines:
        high_hits, medium_hits = _find_injection_matches(scan_text)
        if high_hits:
            expr_list = ", ".join(dict.fromkeys(high_hits))
            _add_finding(
                findings,
                seen,
                Finding(
                    rule_id="KHOPESH-GHA-002",
                    title="Script injection via untrusted GitHub context in run step",
                    severity=Severity.HIGH,
                    category=EngineCategory.CICD,
                    file_path=rel_path,
                    line=lineno,
                    description=(
                        f"Untrusted GitHub expression (`{expr_list}`) is interpolated directly "
                        f"inside a `{context_label}` body, enabling command or script injection."
                    ),
                    remediation='Pass untrusted values through an `env:` variable and quote `"$VAR"` in shell commands.',
                    cwe="CWE-94",
                    owasp=_OWASP_PPE,
                    snippet=snippet,
                    confidence="HIGH",
                ),
            )
        elif medium_hits:
            expr_list = ", ".join(dict.fromkeys(medium_hits))
            _add_finding(
                findings,
                seen,
                Finding(
                    rule_id="KHOPESH-GHA-002",
                    title="Script injection via untrusted GitHub context in run step",
                    severity=Severity.MEDIUM,
                    category=EngineCategory.CICD,
                    file_path=rel_path,
                    line=lineno,
                    description=(
                        f"Workflow/action input expression (`{expr_list}`) is interpolated directly "
                        f"inside a `{context_label}` body, which may allow script injection if caller-controlled."
                    ),
                    remediation='Pass input values through an `env:` variable and quote `"$VAR"` in shell commands.',
                    cwe="CWE-94",
                    owasp=_OWASP_PPE,
                    snippet=snippet,
                    confidence="MEDIUM",
                ),
            )


def _scan_workflow_lines(lines: list[str], rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    triggers: set[str] = set()
    has_top_level_permissions = False
    has_non_empty_content = False

    steps: list[_StepRecord] = []
    current_step: _StepRecord | None = None
    self_hosted_lines: list[tuple[int, str]] = []

    # Block scalar state
    in_block_scalar = False
    block_key = ""
    block_key_indent = -1
    block_in_with = False

    # Top-level `on:` state
    in_on_block = False
    on_child_indent: int | None = None
    in_on_flow = False
    on_flow_buf = ""

    # `steps:` section state
    in_steps = False
    steps_key_indent = -1
    step_dash_indent: int | None = None
    step_key_indent: int | None = None

    # `with:` and `env:` section state inside a step or job
    in_with = False
    with_key_indent = -1
    in_env = False
    env_key_indent = -1

    # `runs-on:` block state
    in_runs_on = False
    runs_on_indent = -1

    for lineno, raw_line in enumerate(lines, start=1):
        expanded = raw_line.expandtabs(2)
        stripped_raw = expanded.strip()
        indent = len(expanded) - len(expanded.lstrip(" "))

        # 1. Handle active block scalar body
        if in_block_scalar:
            if not stripped_raw:
                continue
            if indent > block_key_indent:
                line_snippet = raw_line.strip()[:200]
                if current_step is not None:
                    if block_key == "run" and not block_in_with:
                        current_step.run_lines.append((lineno, raw_line, line_snippet))
                    elif block_key == "script" and block_in_with:
                        current_step.script_lines.append((lineno, raw_line, line_snippet))
                if _UNSECURE_COMMANDS_RE.search(raw_line):
                    _add_finding(
                        findings,
                        seen,
                        Finding(
                            rule_id="KHOPESH-GHA-005",
                            title="Insecure workflow commands re-enabled",
                            severity=Severity.HIGH,
                            category=EngineCategory.CICD,
                            file_path=rel_path,
                            line=lineno,
                            description="Setting `ACTIONS_ALLOW_UNSECURE_COMMANDS=true` re-enables deprecated `set-env` and `add-path` workflow commands.",
                            remediation="Remove `ACTIONS_ALLOW_UNSECURE_COMMANDS` and use `$GITHUB_ENV` / `$GITHUB_PATH` instead.",
                            cwe="CWE-77",
                            owasp=_OWASP_PPE,
                            snippet=line_snippet,
                        ),
                    )
                continue
            in_block_scalar = False
            block_key = ""
            block_key_indent = -1
            block_in_with = False

        # 2. Strip YAML comments for non-block-scalar lines
        code = _strip_yaml_comment(expanded)
        stripped = code.strip()
        if not stripped:
            continue

        has_non_empty_content = True
        snippet = raw_line.strip()[:200]

        # 3. Handle multi-line flow sequence/mapping for `on:`
        if in_on_flow:
            on_flow_buf += " " + stripped
            if "]" in stripped or "}" in stripped:
                for trig in _extract_flow_items(on_flow_buf):
                    triggers.add(trig.lower())
                in_on_flow = False
                on_flow_buf = ""
            continue

        # 4. Close indent-scoped sections when indentation dedents
        if in_on_block and indent == 0 and not stripped.startswith("-"):
            in_on_block = False
            on_child_indent = None

        if in_runs_on and indent <= runs_on_indent and not stripped.startswith("-"):
            in_runs_on = False
            runs_on_indent = -1

        if in_with and indent <= with_key_indent:
            in_with = False
            with_key_indent = -1

        if in_env and indent <= env_key_indent:
            in_env = False
            env_key_indent = -1

        if in_steps:
            is_dash_at_steps = stripped == "-" or stripped.startswith("- ")
            if step_dash_indent is not None:
                if indent < step_dash_indent or (indent == step_dash_indent and not is_dash_at_steps):
                    in_steps = False
                    steps_key_indent = -1
                    step_dash_indent = None
                    step_key_indent = None
                    current_step = None
            elif indent <= steps_key_indent and not is_dash_at_steps:
                in_steps = False
                steps_key_indent = -1
                current_step = None

        # 5. Collect triggers inside `on:` block
        if in_on_block:
            if on_child_indent is None:
                on_child_indent = indent
            if indent == on_child_indent:
                if stripped.startswith("- "):
                    trig = _unquote(stripped[2:])
                    if trig:
                        triggers.add(trig.lower())
                else:
                    kv_on = _parse_kv(stripped)
                    if kv_on is not None:
                        triggers.add(kv_on[0].lower())
            continue

        # 6. Collect `self-hosted` inside multi-line `runs-on:` block
        if in_runs_on:
            if stripped.startswith("- "):
                item_val = _unquote(stripped[2:]).lower()
                if item_val == "self-hosted":
                    self_hosted_lines.append((lineno, snippet))
            else:
                kv_ro = _parse_kv(stripped)
                if kv_ro is not None and kv_ro[0].lower() == "labels" and kv_ro[1]:
                    ro_items = [x.lower() for x in _extract_flow_items(kv_ro[1])]
                    if "self-hosted" in ro_items:
                        self_hosted_lines.append((lineno, snippet))
            continue

        # 7. Check for `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` anywhere outside comments
        if _UNSECURE_COMMANDS_RE.search(stripped):
            _add_finding(
                findings,
                seen,
                Finding(
                    rule_id="KHOPESH-GHA-005",
                    title="Insecure workflow commands re-enabled",
                    severity=Severity.HIGH,
                    category=EngineCategory.CICD,
                    file_path=rel_path,
                    line=lineno,
                    description="Setting `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` re-enables deprecated `set-env` and `add-path` workflow commands.",
                    remediation="Remove `ACTIONS_ALLOW_UNSECURE_COMMANDS` and use `$GITHUB_ENV` / `$GITHUB_PATH` instead.",
                    cwe="CWE-77",
                    owasp=_OWASP_PPE,
                    snippet=snippet,
                ),
            )

        # 8. Unpack list item marker `- ` if present
        is_list_item = stripped == "-" or stripped.startswith("- ")
        effective_indent = indent
        content = stripped
        if is_list_item:
            if in_steps:
                if step_dash_indent is None:
                    step_dash_indent = indent
                if indent == step_dash_indent:
                    current_step = _StepRecord()
                    steps.append(current_step)
                    in_with = False
                    with_key_indent = -1
                    in_env = False
                    env_key_indent = -1
                    step_key_indent = None
            after_dash = stripped[1:]
            lead_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
            effective_indent = indent + 1 + lead_after_dash
            content = after_dash.strip()
            if not content:
                continue

        # 9. Parse key: value
        kv = _parse_kv(content)
        if kv is None:
            continue
        key, val = kv
        key_lower = key.lower()

        if in_steps and current_step is not None and step_key_indent is None:
            step_key_indent = effective_indent

        # Top-level `on:`
        if indent == 0 and key_lower == "on":
            if not val:
                in_on_block = True
                on_child_indent = None
            elif val.startswith("[") or val.startswith("{"):
                if "]" in val or "}" in val:
                    for trig in _extract_flow_items(val):
                        triggers.add(trig.lower())
                else:
                    in_on_flow = True
                    on_flow_buf = val
            else:
                trig = _unquote(val)
                if trig:
                    triggers.add(trig.lower())
            continue

        # `permissions:` (top-level presence & write-all anywhere)
        if key_lower == "permissions":
            if indent == 0:
                has_top_level_permissions = True
            if _unquote(val).lower() == "write-all":
                _add_finding(
                    findings,
                    seen,
                    Finding(
                        rule_id="KHOPESH-GHA-004",
                        title="Workflow grants overly broad write-all permissions",
                        severity=Severity.HIGH,
                        category=EngineCategory.CICD,
                        file_path=rel_path,
                        line=lineno,
                        description="`permissions: write-all` grants write access to every GITHUB_TOKEN scope.",
                        remediation="Replace `write-all` with explicit least-privilege scopes (e.g. `permissions: { contents: read }`).",
                        cwe="CWE-250",
                        owasp=_OWASP_PBAC,
                        snippet=snippet,
                    ),
                )
            continue

        # `secrets: inherit`
        if key_lower == "secrets" and not in_with and not in_env:
            if _unquote(val).lower() == "inherit":
                _add_finding(
                    findings,
                    seen,
                    Finding(
                        rule_id="KHOPESH-GHA-006",
                        title="Reusable workflow call inherits all secrets",
                        severity=Severity.LOW,
                        category=EngineCategory.CICD,
                        file_path=rel_path,
                        line=lineno,
                        description="`secrets: inherit` forwards all repository and organization secrets to the called reusable workflow.",
                        remediation="Pass only the specific secrets required by the called workflow explicitly under `secrets:`.",
                        cwe="CWE-200",
                        owasp=_OWASP_PBAC,
                        snippet=snippet,
                    ),
                )
            continue

        # `runs-on:`
        if key_lower == "runs-on" and not in_with and not in_env:
            if not val:
                in_runs_on = True
                runs_on_indent = effective_indent
            elif val.startswith("["):
                ro_items = [x.lower() for x in _extract_flow_items(val)]
                if "self-hosted" in ro_items:
                    self_hosted_lines.append((lineno, snippet))
            else:
                if _unquote(val).lower() == "self-hosted":
                    self_hosted_lines.append((lineno, snippet))
            continue

        # `steps:` section entry
        if key_lower == "steps" and not val and not in_with and not in_env:
            in_steps = True
            steps_key_indent = effective_indent
            step_dash_indent = None
            step_key_indent = None
            current_step = None
            continue

        # `with:` and `env:` section entry
        if key_lower == "with" and not val and not in_with and not in_env:
            in_with = True
            with_key_indent = effective_indent
            continue

        if key_lower == "env" and not val and not in_with:
            in_env = True
            env_key_indent = effective_indent
            continue

        # `uses:` (both step-level actions and job-level reusable workflows)
        if key_lower == "uses" and not in_with and not in_env:
            if current_step is not None and in_steps:
                current_step.uses = val
                current_step.uses_line = lineno
                current_step.uses_snippet = snippet
            _check_uses_pin(val, lineno, snippet, rel_path, findings, seen)
            continue

        # Block scalar start for any key (must be tracked even for non-run keys to avoid misparsing body)
        if val and _BLOCK_SCALAR_RE.match(val):
            in_block_scalar = True
            block_key = key_lower
            block_key_indent = effective_indent
            block_in_with = in_with
            continue

        # Step-level `run:` (inline)
        if key_lower == "run" and in_steps and current_step is not None and not in_with and not in_env:
            if val:
                current_step.run_lines.append((lineno, val, snippet))
            continue

        # Inside `with:` block of a step
        if in_with and current_step is not None:
            if key_lower == "ref" and val:
                current_step.with_ref_line = lineno
                current_step.with_ref_val = val
                current_step.with_ref_snippet = snippet
            elif key_lower == "persist-credentials":
                if _unquote(val).lower() == "false":
                    current_step.persist_credentials_false = True
            elif key_lower == "script" and val:
                current_step.script_lines.append((lineno, val, snippet))

    # Post-pass: step-level rules (001, 002, 007)
    has_privileged_trigger = bool(triggers & _PRIVILEGED_TRIGGERS)
    has_pr_trigger = bool(triggers & _PR_TRIGGERS)

    for step in steps:
        # KHOPESH-GHA-002: run body script injection
        if step.run_lines:
            _check_injection_lines(step.run_lines, rel_path, "run", findings, seen)

        # KHOPESH-GHA-002: actions/github-script `script:` body injection
        if _is_github_script_action(step.uses) and step.script_lines:
            _check_injection_lines(step.script_lines, rel_path, "actions/github-script", findings, seen)

        # KHOPESH-GHA-001 & KHOPESH-GHA-007: privileged checkout checks
        if has_privileged_trigger and _is_checkout_action(step.uses):
            if step.with_ref_line and any(
                _UNTRUSTED_CHECKOUT_REF_RE.search(m.group(1)) for m in _EXPR_RE.finditer(step.with_ref_val)
            ):
                _add_finding(
                    findings,
                    seen,
                    Finding(
                        rule_id="KHOPESH-GHA-001",
                        title="Untrusted PR code checked out in privileged pull_request_target workflow",
                        severity=Severity.CRITICAL,
                        category=EngineCategory.CICD,
                        file_path=rel_path,
                        line=step.with_ref_line,
                        description=(
                            "Workflow triggered by a privileged event (`pull_request_target` or `workflow_run`) "
                            "checks out untrusted PR/head code, risking secret exfiltration and repository takeover."
                        ),
                        remediation="Avoid checking out untrusted PR head refs in privileged triggers, or separate untrusted build and privileged publish workflows.",
                        cwe="CWE-829",
                        owasp=_OWASP_PPE,
                        snippet=step.with_ref_snippet,
                    ),
                )

            if not step.persist_credentials_false and step.uses_line:
                _add_finding(
                    findings,
                    seen,
                    Finding(
                        rule_id="KHOPESH-GHA-007",
                        title="Credentials persisted by actions/checkout in privileged trigger",
                        severity=Severity.MEDIUM,
                        category=EngineCategory.CICD,
                        file_path=rel_path,
                        line=step.uses_line,
                        description=(
                            "`actions/checkout` persists the privileged GITHUB_TOKEN in `.git/config` by default "
                            "when `persist-credentials: false` is not set."
                        ),
                        remediation="Add `persist-credentials: false` under the `actions/checkout` step's `with:` block.",
                        cwe="CWE-522",
                        owasp=_OWASP_PPE,
                        snippet=step.uses_snippet,
                    ),
                )

    # Post-pass: KHOPESH-GHA-008 (self-hosted runner on PR triggers)
    if has_pr_trigger:
        for ro_line, ro_snippet in self_hosted_lines:
            _add_finding(
                findings,
                seen,
                Finding(
                    rule_id="KHOPESH-GHA-008",
                    title="Self-hosted runner exposed to pull requests from forks",
                    severity=Severity.HIGH,
                    category=EngineCategory.CICD,
                    file_path=rel_path,
                    line=ro_line,
                    description=(
                        "A workflow triggered by `pull_request` or `pull_request_target` executes on a "
                        "`self-hosted` runner, exposing the runner host and internal network to untrusted fork PRs."
                    ),
                    remediation="Use GitHub-hosted ephemeral runners for pull request workflows or restrict self-hosted runners to trusted internal branches.",
                    cwe="CWE-284",
                    owasp=_OWASP_PPE,
                    snippet=ro_snippet,
                ),
            )

    # Post-pass: KHOPESH-GHA-004 (missing top-level permissions in .github/workflows/*)
    if _is_github_workflow(rel_path) and has_non_empty_content and not has_top_level_permissions:
        _add_finding(
            findings,
            seen,
            Finding(
                rule_id="KHOPESH-GHA-004",
                title="Workflow has no explicit least-privilege permissions",
                severity=Severity.MEDIUM,
                category=EngineCategory.CICD,
                file_path=rel_path,
                line=1,
                description="Workflow omits a top-level `permissions:` block and relies on repository default token permissions.",
                remediation="Add a top-level `permissions: read-all` or explicit minimal scopes (e.g. `permissions: { contents: read }`).",
                cwe="CWE-250",
                owasp=_OWASP_PBAC,
                snippet=_safe_line(lines, 1),
            ),
        )

    return findings


def scan_file_workflow(file_path: Path, rel_path: str) -> list[Finding]:
    """Audit a GitHub Actions workflow or action metadata file for CI/CD supply-chain risks."""
    if not is_workflow_file(rel_path):
        return []
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    return _scan_workflow_lines(lines, rel_path)
