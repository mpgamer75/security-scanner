"""Parse nikto's ``+``-prefixed output lines into findings.

Nikto rates nothing and verifies little: most lines are "this path answered".
So an item is informational unless its text describes a weakness, nothing goes
above medium except default credentials, and repeated hits of one check become
one finding (a server that answers every path alike triggers dozens).
"""
from __future__ import annotations

import re
from typing import Dict, List

from ..models import Finding, Severity
from ..severity import extract_cves

# Leading text (after "+ ") that identifies a banner/summary line, not a finding.
_SKIP_PREFIXES = (
    "target ip",
    "target hostname",
    "target port",
    "platform:",
    "start time",
    "end time",
    "server:",
    "retrieved",
    "ssl info",
    "root page",
    "allowed http",
    "no cgi",
    "scan terminated",
    "ssl certificate",
    "error:",
    "[fail]",
)
_SUMMARY_RE = re.compile(r"\d+\s+(requests?:|items? checked|host\(s\) tested)", re.IGNORECASE)
# "[001361] /cgi-bin/: message" (2.6), "OSVDB-3092: /admin/: message" (older)
_ITEM_RE = re.compile(r"^(?:\[(\d+)\]|OSVDB-(\d+):)?\s*(?:(/\S*?):\s+)?(.+)$")
_SEE_RE = re.compile(r"\s*See:\s+(\S+)\s*$")
_MISSING_HEADER_RE = re.compile(
    r"(?:security header missing: ([\w-]+)|\b(x-[\w-]+|[\w-]+-policy|strict-transport-security)"
    r" header is not (?:present|set|defined))", re.IGNORECASE)

# First match wins; anything else is informational.
_RULES = [
    (Severity.INFO, re.compile(r"header is deprecated|uncommon header")),
    (Severity.HIGH, re.compile(r"default (account|credential|password|login)|default user(name)?/password")),
    (Severity.LOW, re.compile(r"\bheader\b|\bcookie\b|outdated|directory indexing|\btrace\b|phpinfo|"
                              r"server-status|debug|http method")),
    (Severity.MEDIUM, re.compile(r"\bxss\b|cross.site|injection|traversal|file inclusion|\brce\b|"
                                 r"remote (code|command|file)|command execution|overflow|arbitrary|"
                                 r"(authentication|authorization) bypass")),
    (Severity.MEDIUM, re.compile(r"credentials|private key|\.env\b|/\.git/|\.htpasswd|\bbackup\b|"
                                 r"\.sql\b|database (dump|file)")),
    (Severity.LOW, re.compile(r"\badmin|login page|default file|readme|config")),
]


def _severity_for(text: str) -> Severity:
    lower = text.lower()
    return next((sev for sev, rule in _RULES if rule.search(lower)), Severity.INFO)


def parse(text: str) -> List[Finding]:
    groups: Dict[tuple, Dict] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("+ "):
            continue
        body = line[2:].strip()
        if body.lower().startswith(_SKIP_PREFIXES) or _SUMMARY_RE.search(body):
            continue
        new_id, old_id, path, message = _ITEM_RE.match(body).groups()
        see = _SEE_RE.search(message)
        message = _SEE_RE.sub("", message).strip()
        header = _MISSING_HEADER_RE.search(message)
        check = new_id or (old_id and "OSVDB-" + old_id)
        key = ("headers",) if header else (check, message.lower())
        group = groups.setdefault(key, {"check": check, "message": message, "paths": [],
                                        "headers": [], "refs": [], "lines": []})
        group["lines"].append(body)
        if see and see.group(1) not in group["refs"]:
            group["refs"].append(see.group(1))
        if header:
            name = (header.group(1) or header.group(2)).lower()
            if name not in group["headers"]:
                group["headers"].append(name)
        elif path and path not in group["paths"]:
            group["paths"].append(path)
    return [_finding(group) for group in groups.values()]


def _finding(group: Dict) -> Finding:
    paths = group["paths"]
    if group["headers"]:
        title, severity = "Missing security headers: " + ", ".join(group["headers"]), Severity.LOW
    else:
        severity = _severity_for(" ".join(paths[:1] + [group["message"]]))
        if len(paths) > 1:
            title = "%s (%d paths, e.g. %s)" % (group["message"], len(paths), paths[0])
        else:
            title = "%s: %s" % (paths[0], group["message"]) if paths else group["message"]
    evidence = "\n".join(group["lines"])
    return Finding(
        title=title[:300],
        severity=severity,
        # A CVE quoted by an informational item is background reading: listing
        # it as the target's own would be wrong. It stays in the evidence.
        cves=extract_cves(evidence) if severity >= Severity.MEDIUM else [],
        references=group["refs"],
        source="nikto",
        template_id=None if group["headers"] else group["check"],
        evidence=evidence[:2000],
    )
