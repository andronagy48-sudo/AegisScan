"""SAST & Secrets benchmark runner for AegisScan with optional Bandit comparison."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aegisscan.engines.sast_engine import scan_file_sast  # noqa: E402
from aegisscan.engines.secrets_engine import scan_file_secrets  # noqa: E402

EXPECT_RE = re.compile(r"^\s*(?:#|//)\s*EXPECT:\s*([A-Za-z0-9_-]+)\s*$")

# Map equivalent CWEs to a canonical CWE for fair cross-tool comparison.
CWE_EQUIVALENCE: dict[str, str] = {
    "CWE-328": "CWE-327",  # Reversible/weak hash -> Use of a Broken or Risky Cryptographic Algorithm
    "CWE-94": "CWE-95",    # Code injection -> Eval injection
    "CWE-259": "CWE-798",  # Hard-coded password -> Hard-coded credentials
    "CWE-321": "CWE-798",  # Hard-coded cryptographic key -> Hard-coded credentials
}

# Bandit maps a few rules to broader CWEs (e.g., B102/B307 -> CWE-78, B506 -> CWE-20).
# Override those specific Bandit test IDs to match the corpus canonical CWEs fairly.
BANDIT_TEST_CWE_OVERRIDE: dict[str, str] = {
    "B102": "CWE-95",
    "B307": "CWE-95",
    "B506": "CWE-502",
}


@dataclass(slots=True)
class ToolFinding:
    file: str
    cwe: str
    rule_id: str
    line: int
    snippet: str = ""


@dataclass(slots=True)
class Metrics:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }


@dataclass(slots=True)
class EvalResult:
    tool: str
    files_evaluated: int
    overall: Metrics = field(default_factory=Metrics)
    per_cwe: dict[str, Metrics] = field(default_factory=dict)
    misses: list[dict[str, Any]] = field(default_factory=list)
    false_positives: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "files_evaluated": self.files_evaluated,
            "overall": self.overall.to_dict(),
            "per_cwe": {k: v.to_dict() for k, v in sorted(self.per_cwe.items())},
            "misses": self.misses,
            "false_positives": self.false_positives,
        }


def normalize_cwe(cwe: str) -> str:
    clean = cwe.strip().upper()
    if clean.isdigit():
        clean = f"CWE-{clean}"
    return CWE_EQUIVALENCE.get(clean, clean)


def parse_ground_truth(file_path: Path) -> list[str]:
    """Read `# EXPECT:` or `// EXPECT:` header annotations from a corpus file."""
    expected: list[str] = []
    for line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines()[:15]:
        m = EXPECT_RE.match(line)
        if not m:
            continue
        token = m.group(1).strip().upper()
        if token == "NONE":
            return []
        expected.append(normalize_cwe(token))
    return expected


def run_aegisscan(files: list[Path], corpus_dir: Path) -> dict[str, list[ToolFinding]]:
    by_file: dict[str, list[ToolFinding]] = {}
    for fp in files:
        rel = fp.relative_to(corpus_dir).as_posix()
        raw_findings = scan_file_sast(fp, rel) + scan_file_secrets(fp, rel)
        by_file[rel] = [
            ToolFinding(
                file=rel,
                cwe=normalize_cwe(f.cwe),
                rule_id=f.rule_id,
                line=f.line,
                snippet=f.snippet,
            )
            for f in raw_findings
            if f.cwe
        ]
    return by_file


def run_bandit(py_files: list[Path], corpus_dir: Path) -> tuple[str | None, dict[str, list[ToolFinding]] | None]:
    bandit_bin = shutil.which("bandit")
    if not bandit_bin or not py_files:
        return None, None

    ver_proc = subprocess.run([bandit_bin, "--version"], capture_output=True, text=True, check=False)
    ver_raw = (ver_proc.stdout or ver_proc.stderr).splitlines()[0].strip() if (ver_proc.stdout or ver_proc.stderr) else ""
    ver_match = re.search(r"(\d+\.\d+(?:\.\d+)?)", ver_raw)
    ver_line = ver_match.group(1) if ver_match else (ver_raw or "unknown")

    cmd = [bandit_bin, "-f", "json", "-q", *[str(p) for p in py_files]]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    raw = proc.stdout.strip()
    if not raw:
        return ver_line, None

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return ver_line, None

    by_file: dict[str, list[ToolFinding]] = {p.relative_to(corpus_dir).as_posix(): [] for p in py_files}
    for issue in payload.get("results", []):
        fn_path = Path(issue.get("filename", "")).resolve()
        try:
            rel = fn_path.relative_to(corpus_dir.resolve()).as_posix()
        except ValueError:
            rel = fn_path.name
        test_id = str(issue.get("test_id", ""))
        cwe_obj = issue.get("issue_cwe") or {}
        cwe_id = cwe_obj.get("id")
        if test_id in BANDIT_TEST_CWE_OVERRIDE:
            cwe = normalize_cwe(BANDIT_TEST_CWE_OVERRIDE[test_id])
        elif cwe_id is not None:
            cwe = normalize_cwe(f"CWE-{cwe_id}")
        else:
            continue
        by_file.setdefault(rel, []).append(
            ToolFinding(
                file=rel,
                cwe=cwe,
                rule_id=test_id,
                line=int(issue.get("line_number", 0)),
                snippet=str(issue.get("issue_text", ""))[:160],
            )
        )
    return ver_line, by_file


def evaluate_tool(
    tool_name: str,
    ground_truth: dict[str, list[str]],
    findings_by_file: dict[str, list[ToolFinding]],
) -> EvalResult:
    result = EvalResult(tool=tool_name, files_evaluated=len(ground_truth))
    per_cwe: dict[str, Metrics] = defaultdict(Metrics)

    for rel, expected_list in sorted(ground_truth.items()):
        actual_list = findings_by_file.get(rel, [])
        exp_counts = Counter(expected_list)
        act_counts = Counter(f.cwe for f in actual_list)

        for cwe in sorted(set(exp_counts) | set(act_counts)):
            e_n = exp_counts[cwe]
            a_n = act_counts[cwe]
            tp = min(e_n, a_n)
            fp = max(0, a_n - e_n)
            fn = max(0, e_n - a_n)

            per_cwe[cwe].tp += tp
            per_cwe[cwe].fp += fp
            per_cwe[cwe].fn += fn

            result.overall.tp += tp
            result.overall.fp += fp
            result.overall.fn += fn

            if fn > 0:
                result.misses.append({"file": rel, "expected_cwe": cwe, "missed_count": fn})
            if fp > 0:
                matching = [f for f in actual_list if f.cwe == cwe]
                for extra in matching[e_n:]:
                    result.false_positives.append(
                        {
                            "file": rel,
                            "cwe": extra.cwe,
                            "rule_id": extra.rule_id,
                            "line": extra.line,
                            "snippet": extra.snippet,
                        }
                    )

    result.per_cwe = dict(sorted(per_cwe.items()))
    return result


def _fmt_pct(val: float) -> str:
    return f"{val * 100:.1f}%"


def render_markdown(
    aegis_all: EvalResult,
    aegis_py: EvalResult,
    bandit_py: EvalResult | None,
    bandit_version: str | None,
    corpus_count: int,
    py_count: int,
    js_count: int,
) -> str:
    lines: list[str] = [
        "# AegisScan SAST & Secrets Benchmark Results",
        "",
        f"- **Generated:** {datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"- **Corpus:** {corpus_count} files ({py_count} Python, {js_count} JavaScript/TypeScript)",
        "",
        "## Overall Accuracy",
        "",
        "| Tool | Scope | Files | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| AegisScan | All (Python + JS/TS) | {aegis_all.files_evaluated} | "
            f"{aegis_all.overall.tp} | {aegis_all.overall.fp} | {aegis_all.overall.fn} | "
            f"{_fmt_pct(aegis_all.overall.precision)} | {_fmt_pct(aegis_all.overall.recall)} | {_fmt_pct(aegis_all.overall.f1)} |"
        ),
        (
            f"| AegisScan | Python only | {aegis_py.files_evaluated} | "
            f"{aegis_py.overall.tp} | {aegis_py.overall.fp} | {aegis_py.overall.fn} | "
            f"{_fmt_pct(aegis_py.overall.precision)} | {_fmt_pct(aegis_py.overall.recall)} | {_fmt_pct(aegis_py.overall.f1)} |"
        ),
    ]
    if bandit_py is not None:
        label = f"Bandit ({bandit_version})" if bandit_version else "Bandit"
        lines.append(
            f"| {label} | Python only | {bandit_py.files_evaluated} | "
            f"{bandit_py.overall.tp} | {bandit_py.overall.fp} | {bandit_py.overall.fn} | "
            f"{_fmt_pct(bandit_py.overall.precision)} | {_fmt_pct(bandit_py.overall.recall)} | {_fmt_pct(bandit_py.overall.f1)} |"
        )

    lines.extend(
        [
            "",
            "## AegisScan Per-CWE Breakdown (All Files)",
            "",
            "| CWE | TP | FP | FN | Precision | Recall | F1 |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for cwe, m in aegis_all.per_cwe.items():
        lines.append(
            f"| {cwe} | {m.tp} | {m.fp} | {m.fn} | {_fmt_pct(m.precision)} | {_fmt_pct(m.recall)} | {_fmt_pct(m.f1)} |"
        )

    lines.extend(["", "## AegisScan Misses (False Negatives)", ""])
    if aegis_all.misses:
        lines.append("| File | Expected CWE | Missed |")
        lines.append("| --- | --- | ---: |")
        for miss in aegis_all.misses:
            lines.append(f"| `{miss['file']}` | {miss['expected_cwe']} | {miss['missed_count']} |")
    else:
        lines.append("None.")

    lines.extend(["", "## AegisScan False Positives", ""])
    if aegis_all.false_positives:
        lines.append("| File | Reported CWE | Rule | Line | Snippet |")
        lines.append("| --- | --- | --- | ---: | --- |")
        for fp in aegis_all.false_positives:
            snip = str(fp["snippet"]).replace("|", "\\|")
            lines.append(f"| `{fp['file']}` | {fp['cwe']} | {fp['rule_id']} | {fp['line']} | `{snip}` |")
    else:
        lines.append("None.")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AegisScan SAST + Secrets benchmark.")
    parser.add_argument(
        "--corpus",
        type=Path,
        default=Path(__file__).resolve().parent / "sast_corpus",
        help="Path to labeled SAST corpus directory.",
    )
    parser.add_argument("--markdown", type=Path, default=None, help="Write Markdown summary to FILE.")
    parser.add_argument("--json", type=Path, default=None, help="Write JSON results to FILE.")
    parser.add_argument("--no-bandit", action="store_true", help="Skip side-by-side Bandit comparison.")
    args = parser.parse_args(argv)

    corpus_dir: Path = args.corpus
    files = sorted(
        p for p in corpus_dir.rglob("*") if p.is_file() and p.suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs"}
    )
    py_files = [p for p in files if p.suffix.lower() == ".py"]
    js_files = [p for p in files if p.suffix.lower() != ".py"]

    gt_all: dict[str, list[str]] = {p.relative_to(corpus_dir).as_posix(): parse_ground_truth(p) for p in files}
    gt_py: dict[str, list[str]] = {p.relative_to(corpus_dir).as_posix(): gt_all[p.relative_to(corpus_dir).as_posix()] for p in py_files}

    aegis_findings = run_aegisscan(files, corpus_dir)
    aegis_all = evaluate_tool("AegisScan (All)", gt_all, aegis_findings)
    aegis_py = evaluate_tool("AegisScan (Python)", gt_py, aegis_findings)

    bandit_ver: str | None = None
    bandit_py: EvalResult | None = None
    if not args.no_bandit:
        bandit_ver, bandit_findings = run_bandit(py_files, corpus_dir)
        if bandit_findings is not None:
            bandit_py = evaluate_tool("Bandit (Python)", gt_py, bandit_findings)

    md = render_markdown(aegis_all, aegis_py, bandit_py, bandit_ver, len(files), len(py_files), len(js_files))
    print(md)

    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(md, encoding="utf-8")

    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "corpus": {
                "total_files": len(files),
                "python_files": len(py_files),
                "js_ts_files": len(js_files),
            },
            "aegisscan_all": aegis_all.to_dict(),
            "aegisscan_python": aegis_py.to_dict(),
            "bandit_python": bandit_py.to_dict() if bandit_py is not None else None,
            "bandit_version": bandit_ver,
        }
        args.json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
