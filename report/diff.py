"""Compare two runs: what is new, what is gone, what is still open."""
from __future__ import annotations

import json
import os
import sys
from typing import Dict, List, Optional

from .exports import fingerprint

_ORDER = ["critical", "high", "medium", "low", "info"]


def load(run_dir: str) -> Dict:
    with open(os.path.join(run_dir, "reports", "findings.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _ports(data: Dict) -> set:
    return {
        "%s %s/%s" % (host.get("ip") or data.get("target") or "target", svc["port"], svc["proto"])
        for host in data.get("hosts", []) for svc in host.get("services", [])
    }


def _sorted(findings: List[Dict]) -> List[Dict]:
    return sorted(findings, key=lambda f: (_ORDER.index(f["severity"]), f["title"]))


def compare(old: Dict, new: Dict) -> Dict:
    before = {fingerprint(f): f for f in old.get("findings", [])}
    after = {fingerprint(f): f for f in new.get("findings", [])}
    old_ports, new_ports = _ports(old), _ports(new)
    return {
        "same_target": old.get("target") == new.get("target"),
        "same_mode": old.get("scan_mode") == new.get("scan_mode"),
        "new": _sorted([after[k] for k in after.keys() - before.keys()]),
        "gone": _sorted([before[k] for k in before.keys() - after.keys()]),
        "remaining": _sorted([after[k] for k in after.keys() & before.keys()]),
        "ports_opened": sorted(new_ports - old_ports),
        "ports_closed": sorted(old_ports - new_ports),
    }


def render_markdown(result: Dict) -> str:
    lines = ["# Comparison with a previous run", ""]
    if not result["same_target"]:
        lines += ["> **Warning:** the two runs have different targets.", ""]
    if not result["same_mode"]:
        lines += ["> **Warning:** the scan modes differ, so coverage does too.", ""]
    lines += ["%d new, %d no longer detected, %d still open." % (
        len(result["new"]), len(result["gone"]), len(result["remaining"])), "",
        "_\"No longer detected\" is not proof of a fix: confirm before closing._", ""]
    for key, title in (("new", "New"), ("gone", "No longer detected"), ("remaining", "Still open")):
        lines += ["## %s" % title, ""]
        for finding in result[key]:
            where = finding.get("host") or "n/a"
            if finding.get("port"):
                where += ":%s" % finding["port"]
            lines.append("- **[%s]** %s (`%s`)" % (finding["severity"].upper(), finding["title"], where))
        lines += ["_None._"] * (not result[key]) + [""]
    lines += ["## Ports", ""]
    lines += ["- opened: `%s`" % p for p in result["ports_opened"]]
    lines += ["- closed: `%s`" % p for p in result["ports_closed"]]
    if not (result["ports_opened"] or result["ports_closed"]):
        lines.append("_No change._")
    return "\n".join(lines) + "\n"


def main(old_dir: str, new_dir: str, output: Optional[str] = None) -> int:
    try:
        text = render_markdown(compare(load(old_dir), load(new_dir)))
    except (OSError, ValueError) as exc:
        print("[ERROR] cannot compare runs: %s" % exc, file=sys.stderr)
        return 1
    print(text)
    if output:
        with open(output, "w", encoding="utf-8") as handle:
            handle.write(text)
    return 0
