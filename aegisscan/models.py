"""Core domain models for AegisScan findings, severities, and scan reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return order[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


class EngineCategory(StrEnum):
    SAST = "SAST"
    SECRETS = "SECRETS"
    SCA = "SCA"
    CONFIG = "CONFIG"
    PCAP = "PCAP"
    NETWORK = "NETWORK"
    WEB = "WEB"
    CICD = "CICD"


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: EngineCategory
    file_path: str
    line: int
    description: str
    remediation: str
    cwe: str = ""
    owasp: str = ""
    cve: str = ""
    cvss: float | None = None
    snippet: str = ""
    column: int = 1
    confidence: str = "HIGH"
    kev: bool = False
    kev_date_added: str = ""
    kev_ransomware: str = ""
    epss: float | None = None
    epss_percentile: float | None = None

    def fingerprint(self) -> str:
        return f"{self.rule_id}:{self.file_path}:{self.line}:{self.cve}"

    def baseline_key(self) -> str:
        """Stable identity across line-number shifts for `--baseline` diffing."""
        norm_snippet = " ".join(self.snippet.split())[:160]
        return f"{self.rule_id}|{self.file_path}|{self.cve}|{norm_snippet}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["category"] = self.category.value
        return data


@dataclass(slots=True)
class ScanReport:
    target_path: str
    scanned_at: str
    duration_seconds: float
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    engines_enabled: list[str] = field(default_factory=list)
    host_profiles: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    suppressed_count: int = 0
    baseline_filtered_count: int = 0

    @property
    def kev_count(self) -> int:
        return sum(1 for f in self.findings if f.kev)

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    @property
    def counts_by_category(self) -> dict[str, int]:
        counts = {c.value: 0 for c in EngineCategory}
        for f in self.findings:
            counts[f.category.value] += 1
        return counts

    @property
    def security_score(self) -> int:
        """Compute a 0-100 posture score (100 = cleanest, 0 = highest risk)."""
        weights = {
            Severity.CRITICAL: 22,
            Severity.HIGH: 12,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }
        penalty = sum(weights[f.severity] for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        score = self.security_score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": "AegisScan",
            "target_path": self.target_path,
            "scanned_at": self.scanned_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "files_scanned": self.files_scanned,
            "engines_enabled": self.engines_enabled,
            "security_score": self.security_score,
            "grade": self.grade,
            "summary": {
                "total": len(self.findings),
                "kev_count": self.kev_count,
                "suppressed_count": self.suppressed_count,
                "baseline_filtered_count": self.baseline_filtered_count,
                "by_severity": self.counts_by_severity,
                "by_category": self.counts_by_category,
            },
            "host_profiles": self.host_profiles,
            "warnings": self.warnings,
            "findings": [f.to_dict() for f in self.findings],
        }
