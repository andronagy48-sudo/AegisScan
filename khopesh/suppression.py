"""Suppression, `.khopeshignore` path filtering, and `--baseline` diffing for Khopesh."""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path

from khopesh.models import Finding

# Matches inline suppression comments in Python/YAML/Shell (#), JS/TS (// or /* ... */)
# Examples:
#   # khopesh: ignore
#   # khopesh: ignore[KHOPESH-SAST-001, KHOPESH-SAST-007]
#   # khopesh: ignore-next-line[KHOPESH-GHA-*]
#   // khopesh: ignore[KHOPESH-SAST-101]
#   /* khopesh: ignore */
_INLINE_IGNORE_RE = re.compile(
    r"(?:#|//|/\*)\s*khopesh\s*:\s*(ignore(?:-next-line)?)(?:\s*\[\s*([^\]]+)\s*\])?",
    re.IGNORECASE,
)

_PURE_COMMENT_RE = re.compile(r"^\s*(?:#|//|/\*).*$")


def load_ignore_patterns(root: Path, extra_patterns: list[str] | None = None) -> list[str]:
    """Load glob patterns from `<root>/.khopeshignore` plus any CLI `--exclude` patterns."""
    patterns: list[str] = []
    ignore_file = (root if root.is_dir() else root.parent) / ".khopeshignore"
    if ignore_file.is_file():
        try:
            for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line.replace("\\", "/"))
        except OSError:
            pass

    if extra_patterns:
        for pat in extra_patterns:
            cleaned = pat.strip().replace("\\", "/")
            if cleaned:
                patterns.append(cleaned)

    return patterns


def is_path_ignored(rel_path: str, patterns: list[str]) -> bool:
    """Return True if a POSIX relative path matches any `.khopeshignore` or `--exclude` pattern."""
    if not patterns:
        return False
    norm = rel_path.replace("\\", "/").lstrip("./")
    parts = norm.split("/")
    filename = parts[-1] if parts else norm

    for raw_pat in patterns:
        pat = raw_pat.lstrip("./")
        if not pat:
            continue
        # Directory prefix rule (e.g. "tests/" or "vendor/legacy/")
        if pat.endswith("/"):
            dir_pat = pat.rstrip("/")
            if norm.startswith(dir_pat + "/") or dir_pat in parts[:-1]:
                return True
            continue
        # Exact or glob match against full relative path
        if fnmatch.fnmatch(norm, pat):
            return True
        # Match against basename when pattern has no slash (e.g. "*.min.js", "secrets.example.env")
        if "/" not in pat and fnmatch.fnmatch(filename, pat):
            return True
        # Support `**/foo` matching at root too
        if pat.startswith("**/") and fnmatch.fnmatch(norm, pat[3:]):
            return True
        # Match any directory component (e.g. "fixtures" matches "tests/fixtures/a.py")
        if "/" not in pat and any(fnmatch.fnmatch(seg, pat) for seg in parts[:-1]):
            return True
    return False


def _rule_matches_spec(rule_id: str, spec: str) -> bool:
    """Match a finding's `rule_id` against a comma-separated rule spec (supports `*` wildcards)."""
    if spec == "*":
        return True
    ru = rule_id.upper()
    for token in spec.split(","):
        t = token.strip().upper()
        if not t:
            continue
        if t == "ALL" or fnmatch.fnmatch(ru, t):
            return True
    return False


def parse_inline_suppressions(text: str) -> dict[int, list[str]]:
    """Parse `# khopesh: ignore[...]` directives into `{target_line_number: [rule_spec, ...]}`."""
    suppressions: dict[int, list[str]] = {}
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        m = _INLINE_IGNORE_RE.search(line)
        if not m:
            continue
        directive = m.group(1).lower()
        spec = m.group(2).strip() if m.group(2) else "*"

        if directive == "ignore-next-line":
            suppressions.setdefault(lineno + 1, []).append(spec)
        elif _PURE_COMMENT_RE.match(line):
            # A standalone comment line suppresses both itself and the next code line
            suppressions.setdefault(lineno, []).append(spec)
            suppressions.setdefault(lineno + 1, []).append(spec)
        else:
            # Trailing inline comment suppresses the current line
            suppressions.setdefault(lineno, []).append(spec)
    return suppressions


def filter_inline_suppressions(
    findings: list[Finding],
    base_dir: Path,
) -> tuple[list[Finding], int]:
    """Drop findings suppressed via inline `# khopesh: ignore[...]` comments in source files."""
    if not findings:
        return [], 0

    file_cache: dict[str, dict[int, list[str]]] = {}
    kept: list[Finding] = []
    suppressed = 0

    for f in findings:
        if f.file_path not in file_cache:
            fp = base_dir / f.file_path
            if fp.is_file():
                try:
                    raw = fp.read_text(encoding="utf-8", errors="ignore")
                    file_cache[f.file_path] = parse_inline_suppressions(raw)
                except OSError:
                    file_cache[f.file_path] = {}
            else:
                file_cache[f.file_path] = {}

        specs = file_cache[f.file_path].get(f.line, [])
        if any(_rule_matches_spec(f.rule_id, spec) for spec in specs):
            suppressed += 1
        else:
            kept.append(f)

    return kept, suppressed


def load_baseline_keys(baseline_path: Path) -> tuple[set[str], set[str]]:
    """Load stable baseline keys and exact fingerprints from a previous Khopesh JSON report."""
    raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("findings"), list):
        raise ValueError(f"Invalid Khopesh baseline JSON format: {baseline_path}")

    stable_keys: set[str] = set()
    fingerprints: set[str] = set()
    for item in raw["findings"]:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule_id", ""))
        file_path = str(item.get("file_path", ""))
        cve = str(item.get("cve", ""))
        line = int(item.get("line", 0) or 0)
        snippet = " ".join(str(item.get("snippet", "")).split())[:160]
        stable_keys.add(f"{rule_id}|{file_path}|{cve}|{snippet}")
        fingerprints.add(f"{rule_id}:{file_path}:{line}:{cve}")

    return stable_keys, fingerprints


def apply_baseline(
    findings: list[Finding],
    baseline_path: Path,
) -> tuple[list[Finding], int]:
    """Filter out findings already present in `baseline_path`, returning `(new_findings, filtered_count)`."""
    stable_keys, fingerprints = load_baseline_keys(baseline_path)
    kept: list[Finding] = []
    filtered = 0
    for f in findings:
        if f.baseline_key() in stable_keys or f.fingerprint() in fingerprints:
            filtered += 1
        else:
            kept.append(f)
    return kept, filtered
