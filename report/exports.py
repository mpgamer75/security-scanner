"""Exports for other tools: SARIF 2.1.0 and DefectDojo generic findings."""
from __future__ import annotations

import hashlib
import json
from datetime import date
from typing import Dict, List

from .models import Assessment, Finding, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
# GitHub code scanning reads this CVSS-like value to rank security results.
_SARIF_SCORE = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
    Severity.LOW: "2.5", Severity.INFO: "0.0",
}


def fingerprint(finding: Dict) -> str:
    """Stable identity of a finding (its to_dict form) across runs."""
    issue = finding.get("template_id") or finding.get("title") or ""
    parts = [finding.get("source") or "", issue.strip().lower(),
             finding.get("host") or "", str(finding.get("port") or "")]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def _rule_id(finding: Finding) -> str:
    if finding.template_id:
        return finding.template_id
    digest = hashlib.sha256(finding.title.encode("utf-8")).hexdigest()[:12]
    return "%s-%s" % (finding.source or "finding", digest)


def _location(assessment: Assessment, finding: Finding) -> str:
    host = finding.host or assessment.target or "target"
    if ":" in host:
        host = "[%s]" % host
    return "%s:%d" % (host, finding.port) if finding.port else host


def render_sarif(assessment: Assessment) -> str:
    rules: Dict[str, Dict] = {}
    results: List[Dict] = []
    for finding in assessment.findings:
        rule = _rule_id(finding)
        rules.setdefault(rule, {
            "id": rule,
            "shortDescription": {"text": finding.title},
            "properties": {
                "tags": ["security"] + finding.cves,
                "security-severity": _SARIF_SCORE[finding.severity],
            },
        })
        location = _location(assessment, finding)
        results.append({
            "ruleId": rule,
            "level": _SARIF_LEVEL[finding.severity],
            "message": {"text": "%s (%s)" % (finding.title, location)},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": "network://" + location}},
                "logicalLocations": [{"fullyQualifiedName": location, "kind": "resource"}],
            }],
            "partialFingerprints": {"findingIdentity/v1": fingerprint(finding.to_dict())},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "security-scanner",
                "version": assessment.version,
                "informationUri": "https://github.com/mpgamer75/security-scanner",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }, indent=2, ensure_ascii=False)


def render_defectdojo(assessment: Assessment) -> str:
    """DefectDojo's "Generic Findings Import" JSON format."""
    findings = []
    for finding in assessment.findings:
        item = {
            "title": finding.title[:511],
            "severity": finding.severity.label.capitalize(),
            "description": finding.evidence or finding.title,
            "mitigation": finding.remediation or "",
            "references": "\n".join(finding.references),
            "date": date.today().isoformat(),
            "vuln_id_from_tool": _rule_id(finding),
            "unique_id_from_tool": fingerprint(finding.to_dict()),
            "vulnerability_ids": [{"vulnerability_id": cve} for cve in finding.cves],
            "active": True,
            "verified": False,
            "static_finding": False,
            "dynamic_finding": True,
        }
        host = finding.host or assessment.target
        if host and "/" not in host:  # a scanned range is not a host
            endpoint = {"host": host}
            if finding.port:
                endpoint["port"] = finding.port
            item["endpoints"] = [endpoint]
        findings.append(item)
    return json.dumps({"findings": findings}, indent=2, ensure_ascii=False)
