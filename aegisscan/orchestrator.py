"""Multi-engine scan orchestrator for AegisScan."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from aegisscan.engines.config_engine import scan_file_config
from aegisscan.engines.pcap_engine import scan_pcap_file
from aegisscan.engines.sast_engine import scan_file_sast
from aegisscan.engines.sca_engine import DependencyRef, parse_dependencies, scan_dependencies_sca
from aegisscan.engines.secrets_engine import scan_file_secrets
from aegisscan.models import EngineCategory, Finding, ScanReport

DEFAULT_IGNORED_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache",
    "node_modules", ".venv", "venv", "env", "dist", "build", ".next", ".vercel",
}

MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024       # 2 MB cap for source/config files
MAX_PCAP_SIZE_BYTES = 25 * 1024 * 1024      # 25 MB cap for binary packet captures
PCAP_EXTENSIONS = {".pcap", ".cap"}


def collect_target_files(root: Path, extra_ignores: set[str] | None = None) -> list[Path]:
    if root.is_file():
        return [root]

    ignored = DEFAULT_IGNORED_DIRS | (extra_ignores or set())
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ignored]
        for fn in filenames:
            fp = Path(dirpath) / fn
            try:
                if not fp.is_file():
                    continue
                cap = MAX_PCAP_SIZE_BYTES if fp.suffix.lower() in PCAP_EXTENSIONS else MAX_FILE_SIZE_BYTES
                if fp.stat().st_size <= cap:
                    files.append(fp)
            except OSError:
                continue
    return sorted(files)


def run_scan(
    target: Path,
    enabled_engines: set[EngineCategory] | None = None,
    offline: bool = False,
    max_workers: int = 8,
) -> ScanReport:
    start = time.perf_counter()
    target = target.resolve()
    base_dir = target if target.is_dir() else target.parent
    engines = enabled_engines or {
        EngineCategory.SAST,
        EngineCategory.SECRETS,
        EngineCategory.SCA,
        EngineCategory.CONFIG,
        EngineCategory.PCAP,
    }

    files = collect_target_files(target)
    all_findings: list[Finding] = []
    all_deps: list[DependencyRef] = []

    def _process_file(fp: Path) -> tuple[list[Finding], list[DependencyRef]]:
        rel = fp.relative_to(base_dir).as_posix() if fp != target or target.is_dir() else fp.name
        local_findings: list[Finding] = []
        local_deps: list[DependencyRef] = []

        if fp.suffix.lower() in PCAP_EXTENSIONS:
            if EngineCategory.PCAP in engines:
                local_findings.extend(scan_pcap_file(fp, rel))
            return local_findings, local_deps

        if EngineCategory.SAST in engines:
            local_findings.extend(scan_file_sast(fp, rel))
        if EngineCategory.SECRETS in engines:
            local_findings.extend(scan_file_secrets(fp, rel))
        if EngineCategory.CONFIG in engines:
            local_findings.extend(scan_file_config(fp, rel))
        if EngineCategory.SCA in engines:
            local_deps.extend(parse_dependencies(fp, rel))

        return local_findings, local_deps

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for file_findings, file_deps in pool.map(_process_file, files):
            all_findings.extend(file_findings)
            all_deps.extend(file_deps)

    scan_warnings: list[str] = []
    if EngineCategory.SCA in engines and all_deps:
        all_findings.extend(scan_dependencies_sca(all_deps, offline=offline, warnings_out=scan_warnings))

    # Deduplicate and sort by severity descending, then path & line
    deduped: dict[str, Finding] = {}
    for f in all_findings:
        deduped.setdefault(f.fingerprint(), f)

    sorted_findings = sorted(
        deduped.values(),
        key=lambda x: (-x.severity.rank, x.file_path, x.line, x.rule_id),
    )

    elapsed = time.perf_counter() - start
    return ScanReport(
        target_path=str(target),
        scanned_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_seconds=elapsed,
        files_scanned=len(files),
        findings=sorted_findings,
        engines_enabled=sorted(e.value for e in engines),
        warnings=scan_warnings,
    )
