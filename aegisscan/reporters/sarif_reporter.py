"""OASIS SARIF v2.1.0 exporter compatible with GitHub Code Scanning."""

from __future__ import annotations

import json
from typing import Any

from aegisscan import __version__
from aegisscan.models import ScanReport


def to_sarif_json(report: ScanReport) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            tags = ["security", f.category.value.lower()]
            if f.cwe:
                tags.append(f"external/cwe/{f.cwe.lower()}")
            if f.kev:
                tags.append("cisa-kev")
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f"Remediation: {f.remediation}"},
                "defaultConfiguration": {"level": f.severity.sarif_level},
                "properties": {"tags": tags, "security-severity": _sarif_score(f.severity.value, f.cvss)},
            }

        res_props: dict[str, Any] = {}
        if f.kev:
            res_props["kev"] = True
            if f.kev_date_added:
                res_props["kev_date_added"] = f.kev_date_added
            if f.kev_ransomware:
                res_props["kev_ransomware"] = f.kev_ransomware
        if f.epss is not None:
            res_props["epss"] = f.epss
            if f.epss_percentile is not None:
                res_props["epss_percentile"] = f.epss_percentile

        result_obj: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {"text": f"{f.title}. {f.description} Fix: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": max(1, f.line), "startColumn": max(1, f.column)},
                    }
                }
            ],
        }
        if res_props:
            result_obj["properties"] = res_props
        results.append(result_obj)

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisScan",
                        "version": __version__,
                        "informationUri": "https://andro-dev.com/",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def _sarif_score(sev: str, cvss: float | None) -> str:
    if cvss is not None:
        return f"{cvss:.1f}"
    mapping = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}
    return mapping.get(sev, "5.0")
