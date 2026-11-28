"""CycloneDX v1.5 JSON SBOM (Software Bill of Materials) exporter."""

from __future__ import annotations

import json
import urllib.parse
import uuid
from datetime import UTC, datetime
from typing import Any

from aegisscan import __version__
from aegisscan.engines.sca_engine import DependencyRef
from aegisscan.models import Finding


def _build_purl(dep: DependencyRef) -> str:
    eco_map = {"PyPI": "pypi", "npm": "npm"}
    eco = eco_map.get(dep.ecosystem, dep.ecosystem.lower())
    name = dep.name.strip()
    if eco == "npm" and name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        encoded = f"{urllib.parse.quote(scope, safe='')}/{urllib.parse.quote(pkg, safe='')}"
    else:
        encoded = urllib.parse.quote(name.lower() if eco == "pypi" else name, safe="")
    return f"pkg:{eco}/{encoded}@{urllib.parse.quote(dep.version.strip(), safe='')}"


def to_cyclonedx_json(
    target_name: str,
    deps: list[DependencyRef],
    findings: list[Finding] | None = None,
) -> str:
    """Serialize discovered dependencies (and optional SCA vulnerabilities) into CycloneDX 1.5 JSON."""
    seen_purls: dict[str, dict[str, Any]] = {}
    pkg_to_bom_refs: dict[tuple[str, str], list[str]] = {}

    for dep in deps:
        purl = _build_purl(dep)
        if purl not in seen_purls:
            seen_purls[purl] = {
                "type": "library",
                "bom-ref": purl,
                "name": dep.name,
                "version": dep.version,
                "purl": purl,
                "properties": [
                    {"name": "aegisscan:ecosystem", "value": dep.ecosystem},
                    {"name": "aegisscan:source_file", "value": dep.file_path},
                    {"name": "aegisscan:specifier", "value": dep.operator},
                ],
            }
            pkg_to_bom_refs.setdefault((dep.ecosystem.lower(), dep.name.lower()), []).append(purl)

    vulnerabilities: list[dict[str, Any]] = []
    if findings:
        seen_cves: set[str] = set()
        for f in findings:
            if not f.cve or f.cve in seen_cves:
                continue
            seen_cves.add(f.cve)
            ratings: list[dict[str, Any]] = [
                {
                    "severity": f.severity.value.lower(),
                    **({"score": f.cvss, "method": "CVSSv31"} if f.cvss is not None else {}),
                }
            ]
            # Match affected components by name appearance in snippet or title
            affects: list[dict[str, str]] = []
            hay = f"{f.snippet} {f.title}".lower()
            for (_eco, pkg_low), refs in pkg_to_bom_refs.items():
                if pkg_low in hay:
                    for ref in refs:
                        affects.append({"ref": ref})

            vuln_obj: dict[str, Any] = {
                "id": f.cve,
                "source": {"name": "NVD" if f.cve.startswith("CVE-") else "OSV"},
                "ratings": ratings,
                "description": f.description,
                "recommendation": f.remediation,
            }
            if affects:
                vuln_obj["affects"] = affects
            if f.kev or f.epss is not None:
                props: list[dict[str, str]] = []
                if f.kev:
                    props.append({"name": "cisa:kev", "value": "true"})
                    if f.kev_date_added:
                        props.append({"name": "cisa:kev_date_added", "value": f.kev_date_added})
                if f.epss is not None:
                    props.append({"name": "first:epss", "value": f"{f.epss:.5f}"})
                vuln_obj["properties"] = props
            vulnerabilities.append(vuln_obj)

    bom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "Andro Nagy",
                    "name": "AegisScan",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": target_name,
            },
        },
        "components": list(seen_purls.values()),
    }
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities

    return json.dumps(bom, indent=2)
