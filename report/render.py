"""Render an Assessment to a self-contained offline HTML report (+ JSON + Markdown).

Design goals: everything HTML-escaped (no injection), no external resources
(CDN fonts / stylesheets), severity always carried by a labelled chip.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
from datetime import datetime
from typing import Dict, List

from . import mitre
from . import severity as sev
from .models import Assessment, Finding, Severity

_TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")

# (letter, label) per severity — the mandatory secondary encoding.
_SEV_META = {
    Severity.CRITICAL: ("C", "critical"),
    Severity.HIGH: ("H", "high"),
    Severity.MEDIUM: ("M", "medium"),
    Severity.LOW: ("L", "low"),
    Severity.INFO: ("I", "info"),
}
_SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
_ACCENT_CLASS = {
    Severity.CRITICAL: "crit-accent",
    Severity.HIGH: "high-accent",
    Severity.MEDIUM: "med-accent",
    Severity.LOW: "low-accent",
    Severity.INFO: "info-accent",
}

_TACTIC_NAMES = {
    "TA0043": "Reconnaissance",
    "TA0042": "Resource Development",
    "TA0001": "Initial Access",
}

# Remediation notes for a few well-known issues.
_GUIDANCE = {
    "CVE-2017-0143": ("EternalBlue / MS17-010 — SMBv1 RCE.",
                      "Patch MS17-010 and disable SMBv1. Public exploits exist: "
                      "treat as urgent."),
    "CVE-2021-44228": ("Log4Shell — Log4j JNDI RCE.",
                       "Upgrade Log4j >= 2.17. Confirm with an out-of-band callback "
                       "before asserting exploitability."),
    "CVE-2019-0708": ("BlueKeep — RDP pre-auth RCE.",
                      "Patch and enable NLA. Treat as critical exposure on 3389/tcp."),
    "CVE-2014-0160": ("Heartbleed — TLS memory disclosure.",
                      "Update OpenSSL, rotate keys/certs, and force credential resets."),
}


def _esc(value) -> str:
    return html.escape("" if value is None else str(value))


def _mitre_url(technique_id: str) -> str:
    if "." in technique_id:
        base, sub = technique_id.split(".", 1)
        return "https://attack.mitre.org/techniques/%s/%s" % (base, sub)
    return "https://attack.mitre.org/techniques/%s" % technique_id


def _load_asset(name: str) -> str:
    with open(os.path.join(_TEMPLATE_DIR, name), "r", encoding="utf-8") as handle:
        return handle.read()


def _severity_counts(findings: List[Finding]) -> Dict[str, int]:
    counts = {meta[1]: 0 for meta in _SEV_META.values()}
    for finding in findings:
        counts[finding.severity.label] += 1
    return counts


def _risk_level(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def _rating(findings: List[Finding]):
    """(score, level). No finding is "not rated", never "low risk": an empty
    result does not show that the target is secure."""
    score = sev.risk_score(findings)
    return score, _risk_level(score) if findings else "not rated"


def _rating_text(score: int, level: str) -> str:
    if level == "not rated":
        return "not rated (no findings: this does not show that the target is secure)"
    return "%d/100 (%s)" % (score, level.upper())


def _loc(finding: Finding) -> str:
    host = finding.host or ""
    if finding.port and ":" in host:
        host = "[%s]" % host
    return "%s:%s" % (host, finding.port) if finding.port else host


def _known(finding: Finding):
    """(plain name, fix) for a well-known issue, else None."""
    return next((_GUIDANCE[c.upper()] for c in finding.cves if c.upper() in _GUIDANCE), None)


# --------------------------------------------------------------------------- #
# HTML fragments
# --------------------------------------------------------------------------- #
def _sev_chip(severity: Severity) -> str:
    letter, label = _SEV_META[severity]
    return (
        '<span class="sev sev-%s"><span class="glyph" aria-hidden="true">%s</span>%s</span>'
        % (label, letter, label.upper())
    )


def _gauge(score: int, level: str, partial: bool) -> str:
    # The arc is drawn at its score; app.js replays it from 0. Nothing is drawn
    # for 0 (a round cap would leave a dot).
    rated = level != "not rated"
    color = "var(--sev-%s)" % level if rated else "var(--ink-3)"
    arc = (
        '<path id="gauge-arc" class="gauge-arc" d="M8 60 A 52 52 0 0 1 112 60" fill="none" '
        'stroke="%s" stroke-width="10" stroke-linecap="round" pathLength="100" '
        'stroke-dasharray="%d 100" data-score="%d"/>' % (color, score, score) if score else ""
    )
    number = '%d<span class="gauge-max">/100</span>' % score if rated else "&mdash;"
    label = "Risk score %d of 100, %s" % (score, level) if rated else "Risk not rated: no findings"
    return (
        '<div class="gauge">'
        '<svg viewBox="0 0 120 72" width="120" height="72" role="img" aria-label="%s">'
        '<path d="M8 60 A 52 52 0 0 1 112 60" fill="none" stroke="var(--hair-strong)" '
        'stroke-width="10" stroke-linecap="round"/>%s</svg>'
        '<div class="gauge-score num" id="gauge-score" data-score="%d">%s</div>'
        '<div class="gauge-level" style="color:%s">%s</div>%s</div>'
        % (label, arc, score, number, color, level.upper() + (" RISK" if rated else ""),
           '<div class="gauge-partial">partial coverage</div>' if partial else "")
    )


def _spine(counts: Dict[str, int], total: int) -> str:
    rows = []
    for severity in _SEV_ORDER:
        label = severity.label
        count = counts[label]
        # min flex so empty tiers stay visible/clickable but tiny
        grow = max(count, 0.2)
        if count == 0:
            rows.append(
                '<div class="spine-seg empty seg-%s" data-sev-filter="%s" style="flex:%s">'
                '<span class="lbl">%s</span><span>0</span></div>'
                % (label, label, grow, label.upper())
            )
        else:
            rows.append(
                '<button class="spine-seg seg-%s" data-sev-filter="%s" aria-pressed="false" '
                'style="flex:%s" title="Filter to %s findings">'
                '<span class="lbl">%s</span><span class="num">%d</span></button>'
                % (label, label, grow, label, label.upper(), count)
            )
    return (
        '<aside class="spine"><div class="spine-title">Severity</div>'
        '<div class="spine-bar" role="group" aria-label="Findings by severity">%s</div>'
        '<div class="spine-hint">%d findings.%s</div></aside>'
        % ("".join(rows), total, " Click a band to filter." if total else "")
    )


def _attack_strip(findings: List[Finding]) -> str:
    tally: Dict[str, Dict] = {}
    for finding in findings:
        for tech in finding.mitre:
            tid = tech.get("technique", "")
            if not tid:
                continue
            entry = tally.setdefault(
                tid,
                {"name": tech.get("name", tid), "tactic": tech.get("tactic", ""), "count": 0},
            )
            entry["count"] += 1
    if not tally:
        return ""
    cells = []
    for tid in sorted(tally):
        entry = tally[tid]
        indicated = " indicated" if entry["tactic"] == "TA0001" else ""
        cells.append(
            '<a class="tactic%s" href="%s" target="_blank" rel="noopener">'
            '<span class="id mono">%s</span><span class="n">%s</span>'
            '<span class="c num">%d</span></a>'
            % (indicated, _mitre_url(tid), _esc(tid), _esc(entry["name"]), entry["count"])
        )
    return '<nav class="attack wrap" aria-label="ATT&amp;CK coverage">%s</nav>' % "".join(cells)


def _cve_links(cves: List[str]) -> str:
    if not cves:
        return '<span class="f-src">&mdash;</span>'
    parts = []
    shown = 3 if len(cves) > 4 else len(cves)
    for cve in cves:
        cve_e = _esc(cve)
        parts.append(
            '<span><a href="https://nvd.nist.gov/vuln/detail/%s" target="_blank" '
            'rel="noopener">%s</a> '
            '<a href="https://www.exploit-db.com/search?cve=%s" target="_blank" '
            'rel="noopener" title="Exploit-DB">[edb]</a></span>'
            % (cve_e, cve_e, cve_e)
        )
    more = ""
    if len(parts) > shown:
        more = ('<details><summary>+%d more</summary><div class="cve-list">%s</div></details>'
                % (len(parts) - shown, "".join(parts[shown:])))
    return '<div class="cve-list">%s%s</div>' % ("".join(parts[:shown]), more)


def _tech_cell(finding: Finding) -> str:
    if not finding.mitre:
        return "&mdash;"
    links = []
    for tech in finding.mitre:
        tid = tech.get("technique", "")
        if tid:
            links.append(
                '<a href="%s" target="_blank" rel="noopener" title="%s">%s</a>'
                % (_mitre_url(tid), _esc(tech.get("name", "")), _esc(tid))
            )
    return " ".join(links)


def _finding_ids(findings: List[Finding]) -> List[str]:
    """Anchors derived from content, so a shared link survives a re-render."""
    ids, seen = [], {}
    for f in findings:
        key = "|".join([f.host or "", str(f.port or ""), f.title, ",".join(sorted(f.cves))])
        base = "f-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]
        seen[base] = seen.get(base, 0) + 1
        ids.append(base if seen[base] == 1 else "%s-%d" % (base, seen[base]))
    return ids


def _details(finding: Finding) -> str:
    """Content of the expandable row: fix, metadata, raw evidence."""
    known = _known(finding)
    fix = finding.remediation or (known[1] if known else None)
    meta = [("CVSS", finding.cvss), ("Check", finding.template_id), ("OWASP", finding.owasp)]
    parts = []
    if fix:
        parts.append('<p class="ev-fix"><b>What to do:</b> %s</p>' % _esc(fix))
    meta_html = " · ".join("%s: %s" % (k, _esc(v)) for k, v in meta if v)
    if meta_html:
        parts.append('<p class="ev-meta">%s</p>' % meta_html)
    if finding.evidence:
        parts.append('<div class="evidence">%s</div>' % _esc(finding.evidence))
    return "".join(parts)


_EXPORTS = ('<button type="button" class="btn" id="export-json">Export JSON</button>'
            '<button type="button" class="btn" id="copy-markdown">Copy Markdown</button>')


def _th(key: str, label: str) -> str:
    return ('<th scope="col" class="sortable" data-sort="%s">'
            '<button type="button" class="th-btn">%s</button></th>' % (key, label))


def _findings_table(assessment: Assessment) -> str:
    findings = assessment.findings
    if not findings:
        gaps = ""
        if assessment.gaps:
            gaps = " %d step(s) gave no usable result: see the coverage notice above." % len(assessment.gaps)
        return (
            '<div class="toolbar">%s</div><div class="empty-hint">No findings recorded. This does not show '
            "that the target is secure: only that the completed checks reported nothing.%s</div>"
            % (_EXPORTS, gaps)
        )
    body = []
    for i, (f, fid) in enumerate(zip(findings, _finding_ids(findings))):
        loc = _loc(f)
        known = _known(f)
        search_hay = " ".join(
            filter(None, [f.title, loc, f.host, str(f.port or ""), f.source, f.severity.label, f.service,
                          f.template_id, known[0] if known else None, " ".join(f.cves),
                          " ".join(t.get("technique", "") for t in f.mitre)])
        )
        ev_id = "ev-%d" % i
        details = _details(f)
        expand = (
            '<button type="button" class="expand-btn" data-target="%s" aria-controls="%s" '
            'aria-expanded="true" aria-label="Details of %s">\u2212</button>' % (ev_id, ev_id, _esc(f.title))
            if details else '<span class="expand-gap"></span>'
        )
        body.append(
            '<tr class="frow %s" id="%s" data-severity="%d" data-sev="%s" data-host="%s" data-port="%s" '
            'data-title="%s" data-source="%s" data-search="%s">'
            "<td>%s</td>"
            '<td class="f-loc">%s</td>'
            '<td class="f-title"><div class="f-main">%s<div>%s <a class="f-link" href="#%s" '
            'aria-label="Link to this finding">#</a>%s</div></div></td>'
            '<td class="%s">%s</td>'
            '<td class="f-tech">%s</td>'
            '<td class="f-src">%s</td>'
            "</tr>"
            % (
                _ACCENT_CLASS[f.severity], fid, int(f.severity), f.severity.label, _esc(f.host or ""),
                _esc(f.port or 0), _esc(f.title.lower()), _esc((f.source or "").lower()),
                _esc(search_hay.lower()),
                _sev_chip(f.severity), _esc(loc) or "&mdash;", expand, _esc(f.title), fid,
                '<div class="f-plain">%s</div>' % _esc(known[0]) if known else "",
                "f-cve" if f.cves else "f-cve is-empty", _cve_links(f.cves), _tech_cell(f), _esc(f.source or ""),
            )
        )
        if details:
            # Visible by default: only app.js (html.js) collapses it, so the
            # report stays complete where scripts are blocked.
            body.append('<tr class="evidence-row" id="%s"><td colspan="6">%s</td></tr>' % (ev_id, details))
    filters = "".join(
        '<button type="button" class="chip" data-sev-filter="%s" aria-pressed="false">'
        '<span class="dot" style="background:var(--sev-%s)"></span>%s</button>'
        % (s.label, s.label, s.label) for s in _SEV_ORDER
    )
    return (
        '<div class="toolbar">'
        '<input id="finding-search" class="search" type="search" '
        'placeholder="search: host:port, CVE, title, source…" aria-label="Search findings">'
        '<div class="filters" role="group" aria-label="Filter by severity">%s</div>'
        '<button type="button" class="btn hidden" id="clear-filters">✕ Clear filters</button>%s</div>'
        '<table class="tbl" id="findings-table"><thead><tr>%s%s%s'
        '<th scope="col" class="w-cve">CVE</th><th scope="col" class="w-tech">ATT&amp;CK</th>%s'
        "</tr></thead><tbody>%s</tbody></table>"
        '<div class="empty-hint hidden" id="findings-empty">No findings match the current filter.</div>'
        % (filters, _EXPORTS, _th("severity", "Severity"), _th("host", "Host:Port"), _th("title", "Finding"),
           _th("source", "Source"), "".join(body))
    )


def _surface(assessment: Assessment) -> str:
    if not assessment.hosts or not any(h.services for h in assessment.hosts):
        return '<div class="empty-hint">No open services recorded.</div>'
    blocks = []
    for host in assessment.hosts:
        if not host.services:
            continue
        rows = []
        for svc in host.services:
            crit = " crit" if svc.is_critical else ""
            tag = '<br><span class="tag">sensitive port</span>' if svc.is_critical else ""
            rows.append(
                '<tr class="%s"><td>%s/%s%s</td><td>%s</td><td>%s</td></tr>'
                % (crit.strip(), _esc(svc.port), _esc(svc.proto), tag, _esc(svc.name or "—"),
                   _esc(svc.version or "—"))
            )
        os_line = '<span class="os">%s</span>' % _esc(host.os) if host.os else ""
        blocks.append(
            '<div class="host-block"><div class="host-head"><span>%s</span>%s'
            '<span class="os">%d services</span></div>'
            '<table class="svc-tbl"><thead><tr><th scope="col">Port</th>'
            '<th scope="col">Service</th><th scope="col">Version</th></tr></thead><tbody>%s</tbody></table></div>'
            % (_esc(host.ip or assessment.target), os_line, len(host.services), "".join(rows))
        )
    return "".join(blocks)


def _mitre_matrix(findings: List[Finding]) -> str:
    cov = mitre.coverage(findings)
    if not cov:
        return '<div class="empty-hint">No ATT&amp;CK techniques recorded.</div>'
    order = ["TA0043", "TA0042", "TA0001"]
    tactics = [t for t in order if t in cov] + [t for t in cov if t not in order]
    cols = []
    for tactic in tactics:
        entry = cov[tactic]
        cells = []
        for tid, data in sorted(entry["techniques"].items()):
            indicated = " indicated" if tactic == "TA0001" else ""
            cells.append(
                '<a class="tech-cell%s" href="%s" target="_blank" rel="noopener" '
                'title="%s findings">'
                '<span class="mono tech-id">%s</span>'
                '<span class="tech-name">%s</span>'
                '<span class="c num">%d</span></a>'
                % (indicated, mitre.technique_url(tid), data["count"],
                   _esc(tid), _esc(data["name"]), data["count"])
            )
        cols.append(
            '<div class="matrix-col"><div class="matrix-tactic">'
            '<span class="mono">%s</span> %s</div>%s</div>'
            % (_esc(tactic), _esc(entry["name"]), "".join(cells))
        )
    return '<div class="matrix">%s</div>' % "".join(cols)


def _more(items: List[str], limit: int) -> str:
    if len(items) <= limit:
        return ""
    return '<li class="more">+%d more in assessment.json</li>' % (len(items) - limit)


def _osint(assessment: Assessment) -> str:
    a = assessment.assets
    cards = []
    if a.waf:
        cards.append(
            '<div class="card"><h3>WAF / Edge</h3><div class="pill-list">'
            '<span class="pill">%s</span></div></div>' % _esc(a.waf)
        )
    if a.subdomains:
        items = "".join("<li>%s</li>" % _esc(s) for s in a.subdomains[:200]) + _more(a.subdomains, 200)
        cards.append(
            '<div class="card"><h3>Subdomains (%d)</h3><ul>%s</ul></div>'
            % (len(a.subdomains), items)
        )
    if a.emails:
        items = "".join("<li>%s</li>" % _esc(e) for e in a.emails[:100]) + _more(a.emails, 100)
        cards.append(
            '<div class="card"><h3>Emails (%d)</h3><ul>%s</ul></div>'
            % (len(a.emails), items)
        )
    if not cards:
        return '<div class="empty-hint">No OSINT assets collected.</div>'
    return '<div class="cards">%s</div>' % "".join(cards)


def _guidance(findings: List[Finding]) -> str:
    """One card per issue, listing every affected host."""
    groups: Dict[str, List[Finding]] = {}
    for f in findings:
        if f.severity >= Severity.HIGH:
            known = _known(f)
            groups.setdefault(known[0] if known else f.title, []).append(f)
    if not groups:
        return '<div class="empty-hint">No high or critical findings were recorded.</div>'
    limit = 40
    items = []
    for name, group in list(groups.items())[:limit]:
        f = max(group, key=lambda g: g.severity)
        known = _known(f)
        if known:
            detail = known[1]
        elif f.template_id == "vulners":
            detail = ("Deduced from the version banner only; the fix may have been backported. "
                      "Check the installed package version.")
        else:
            detail = ("Reported by %s, not verified by exploitation. Check the evidence and the "
                      "vendor advisory, then patch or mitigate." % (f.source or "the scanner"))
        places = list(dict.fromkeys(_loc(g) for g in group if _loc(g)))
        where = ", ".join(places[:12]) + (" +%d more" % (len(places) - 12) if len(places) > 12 else "")
        techs = " ".join(dict.fromkeys(t.get("technique", "") for g in group for t in g.mitre))
        items.append(
            '<div class="guidance-item%s"><h3>%s %s</h3>'
            '<div class="gmeta"><span>%s</span><span>%s</span></div><p>%s</p></div>'
            % (" crit" if f.severity == Severity.CRITICAL else "", _sev_chip(f.severity), _esc(name),
               _esc(where) or "&mdash;", _esc(techs), _esc(detail))
        )
    if len(groups) > limit:
        items.append('<div class="empty-hint">Showing %d of %d issues; the rest are in the findings table.</div>'
                     % (limit, len(groups)))
    return "".join(items)


def _recommendations(assessment: Assessment) -> str:
    findings = assessment.findings
    recs = []
    counts = _severity_counts(findings)
    if counts["critical"]:
        recs.append(("Remediate critical findings now",
                     "Patch or isolate the %d critical issue(s) immediately; they are the "
                     "most severe issues reported." % counts["critical"]))
    if counts["high"]:
        recs.append(("Prioritize high-severity patching",
                     "Establish an SLA to remediate the %d high-severity issue(s) within days."
                     % counts["high"]))
    crit_ports = sorted({s.port for h in assessment.hosts for s in h.services if s.is_critical})
    if crit_ports:
        recs.append(("Reduce exposed sensitive services",
                     "Restrict or firewall exposed management/database ports (%s). Disable "
                     "legacy protocols such as SMBv1 and Telnet." %
                     ", ".join(str(p) for p in crit_ports)))
    if assessment.assets.waf:
        recs.append(("WAF present — tune assumptions",
                     "A %s WAF was detected; validate that findings are not false positives "
                     "and that the WAF is not the only control." % assessment.assets.waf))
    total_ports = sum(len(h.services) for h in assessment.hosts)
    if total_ports > 10:
        recs.append(("Shrink the attack surface",
                     "%d open services were observed. Decommission unused services and apply "
                     "least-exposure network segmentation." % total_ports))
    recs.append(("Strengthen authentication",
                 "Enforce MFA on remote-access and administrative services; replace default "
                 "credentials."))
    recs.append(("Re-test after remediation",
                 "Re-run this assessment once fixes land to confirm closure and catch "
                 "regressions."))
    return "".join(
        '<div class="rec"><b>%s</b><p>%s</p></div>' % (_esc(t), _esc(d)) for t, d in recs
    )


# --------------------------------------------------------------------------- #
# Public renderers
# --------------------------------------------------------------------------- #
def _summary_dict(assessment: Assessment) -> Dict:
    counts = _severity_counts(assessment.findings)
    counts["ports"] = sum(len(h.services) for h in assessment.hosts)
    counts["subdomains"] = len(assessment.assets.subdomains)
    return counts


def render_json(assessment: Assessment) -> str:
    data = assessment.to_dict()
    data["risk_score"], data["risk_level"] = _rating(assessment.findings)
    data["summary"] = _summary_dict(assessment)
    data["generated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return json.dumps(data, indent=2, ensure_ascii=False)


def render_navigator(assessment: Assessment) -> str:
    """ATT&CK Navigator layer JSON (loadable at mitre-attack.github.io/attack-navigator)."""
    layer = mitre.navigator_layer(
        assessment.findings, name="security-scanner: %s" % (assessment.target or "target")
    )
    return json.dumps(layer, indent=2, ensure_ascii=False)


def render_markdown(assessment: Assessment) -> str:
    risk, level = _rating(assessment.findings)
    counts = _severity_counts(assessment.findings)
    lines = [
        "# Security Assessment — %s" % assessment.target,
        "",
        "- **Target:** %s" % assessment.target,
    ]
    if assessment.engagement:
        lines.append("- **Engagement:** %s" % assessment.engagement)
    if assessment.authorized_by:
        lines.append("- **Authorized by:** %s" % assessment.authorized_by)
    if assessment.url:
        lines.append("- **URL:** %s" % assessment.url)
    if assessment.domain:
        lines.append("- **Domain:** %s" % assessment.domain)
    if assessment.gaps:
        lines += ["", "> **Incomplete coverage.** These steps gave no usable result, so the absence "
                  "of findings there proves nothing: "
                  + "; ".join("%s (%s)" % (g["name"], g["status"]) for g in assessment.gaps), ""]
    lines += [
        "- **Mode:** %s" % assessment.scan_mode,
        "- **Date:** %s" % datetime.now().strftime("%Y-%m-%d %H:%M"),
        "- **Risk score:** %s" % _rating_text(risk, level),
        "",
        "## Summary",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---|---|---|---|---|",
        "| %d | %d | %d | %d | %d |" % (counts["critical"], counts["high"],
                                        counts["medium"], counts["low"], counts["info"]),
        "",
        "## Findings",
        "",
    ]
    if assessment.findings:
        for f in assessment.findings:
            loc = f.host or ""
            if f.port:
                loc += ":" + str(f.port)
            cves = (" — " + ", ".join(f.cves)) if f.cves else ""
            techs = (" [" + ", ".join(t.get("technique", "") for t in f.mitre) + "]") if f.mitre else ""
            lines.append("- **[%s]** %s (`%s`, %s)%s%s"
                         % (f.severity.label.upper(), f.title, loc or "n/a", f.source or "?", cves, techs))
    else:
        lines.append("_No findings recorded._")
    lines += ["", "## Attack Surface", ""]
    for host in assessment.hosts:
        for svc in host.services:
            flag = " *(sensitive port)*" if svc.is_critical else ""
            lines.append("- `%s` %s/%s %s %s%s"
                         % (host.ip or assessment.target, svc.port, svc.proto,
                            svc.name or "", svc.version or "", flag))
    return "\n".join(lines) + "\n"


def render_summary(assessment: Assessment) -> str:
    """Plain-text summary, from the same findings as every other report."""
    risk, level = _rating(assessment.findings)
    counts = _summary_dict(assessment)
    lines = ["SECURITY ASSESSMENT SUMMARY", "=" * 60]
    for label, value in (("Engagement", assessment.engagement), ("Authorized by", assessment.authorized_by),
                         ("Target", assessment.target), ("URL", assessment.url),
                         ("Domain", assessment.domain), ("Mode", assessment.scan_mode),
                         ("Date", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))):
        if value:
            lines.append("%-14s %s" % (label + ":", value))
    lines += ["", "Risk score:    %s" % _rating_text(risk, level),
              "Findings:      " + ", ".join("%d %s" % (counts[k], k) for k in
                                            ("critical", "high", "medium", "low", "info")),
              "Open ports:    %d" % counts["ports"], "Subdomains:    %d" % counts["subdomains"]]
    if assessment.gaps:
        lines += ["", "INCOMPLETE COVERAGE - no finding here does not mean no flaw:"]
        lines += ["  - %s: %s" % (g["name"], g["status"]) for g in assessment.gaps]
    lines += ["", "TOP FINDINGS"]
    for finding in assessment.findings[:20]:
        where = finding.host or assessment.target
        if finding.port:
            where += ":%d" % finding.port
        lines.append("  [%s] %s (%s)" % (finding.severity.label.upper(), finding.title, where))
    if not assessment.findings:
        lines.append("  none")
    lines += ["", "OPEN SERVICES"]
    services = ["  %s:%d/%s %s %s" % (host.ip, svc.port, svc.proto, svc.name or "", svc.version or "")
                for host in assessment.hosts for svc in host.services]
    lines += [line.rstrip() for line in services] or ["  none"]
    return "\n".join(lines) + "\n"


def _gaps_banner(assessment: Assessment) -> str:
    if not assessment.gaps:
        return ""
    items = "".join("<li>%s: %s</li>" % (_esc(g["name"]), _esc(g["status"])) for g in assessment.gaps)
    return ('<div class="wrap"><div class="gaps" role="note"><b>Incomplete coverage.</b> These steps gave '
            'no usable result: the absence of findings there proves nothing.<ul>%s</ul></div></div>\n' % items)


def render_html(assessment: Assessment) -> str:
    risk, level = _rating(assessment.findings)
    counts = _severity_counts(assessment.findings)
    total_findings = len(assessment.findings)
    total_ports = sum(len(h.services) for h in assessment.hosts)
    n_subs = len(assessment.assets.subdomains)
    tactics_touched = len({t.get("technique") for f in assessment.findings for t in f.mitre if t.get("technique")})

    styles = _load_asset("styles.css")
    app_js = _load_asset("app.js")

    # Embedded machine-readable data (escape < > & so it can't break out of <script>).
    def _script_safe(text: str) -> str:
        return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")

    payload_safe = _script_safe(render_json(assessment))
    navigator_safe = _script_safe(render_navigator(assessment))
    markdown_safe = _esc(render_markdown(assessment))

    dossier = ['<div><span class="k">Target</span><span class="v">%s</span></div>' % _esc(assessment.target)]
    if assessment.engagement:
        dossier.append('<div><span class="k">Engagement</span><span class="v">%s</span></div>'
                       % _esc(assessment.engagement))
    if assessment.authorized_by:
        dossier.append('<div><span class="k">Authorized by</span><span class="v">%s</span></div>'
                       % _esc(assessment.authorized_by))
    if assessment.url:
        dossier.append('<div><span class="k">URL</span><span class="v">%s</span></div>' % _esc(assessment.url))
    if assessment.domain:
        dossier.append('<div><span class="k">Domain</span><span class="v">%s</span></div>' % _esc(assessment.domain))
    dossier.append('<div><span class="k">Mode</span><span class="v">%s</span></div>' % _esc(assessment.scan_mode))
    dossier.append('<div><span class="k">Date</span><span class="v">%s</span></div>'
                   % _esc(datetime.now().strftime("%Y-%m-%d %H:%M")))

    # Each stat is an interactive control: severity stats toggle the findings
    # filter; the others jump to their section. app.js wires the behaviour;
    # with JS off they are inert but still readable.
    def _stat(count: int, label: str, attr: str) -> str:
        if attr.startswith("data-sev"):
            attr += ' aria-pressed="false"' if count else " disabled"
        return '<button type="button" class="stat" %s><b>%d</b> %s</button>' % (attr, count, label)

    _sep = '<span class="sep" aria-hidden="true">·</span>'
    statusline = _sep.join([
        _stat(counts["critical"], "CRIT", 'data-sev="critical"'),
        _stat(counts["high"], "HIGH", 'data-sev="high"'),
        _stat(counts["medium"], "MED", 'data-sev="medium"'),
        _stat(counts["low"], "LOW", 'data-sev="low"'),
        _stat(counts["info"], "INFO", 'data-sev="info"'),
        _stat(total_ports, "PORTS", 'data-jump="surface"'),
        _stat(n_subs, "SUBDOMAINS", 'data-jump="osint"'),
        _stat(tactics_touched, "ATT&amp;CK", 'data-jump="attack"'),
    ])

    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="light dark">\n'
        "<title>Security Assessment — %(target)s</title>\n"
        '<script>document.documentElement.classList.add("js")</script>\n'
        "<style>%(styles)s</style>\n</head>\n<body>\n"
        '<div class="roe">Authorized assessment · Handle per rules of engagement</div>\n'
        '<header class="masthead wrap">\n'
        '<div class="masthead-id"><div class="eyebrow">Security Assessment // Field Report</div>'
        "<h1>%(target)s</h1><div class=\"dossier\">%(dossier)s</div></div>\n"
        '<div class="masthead-side">%(gauge)s'
        '<button class="theme-toggle" type="button">☾ Dark</button></div>\n'
        "</header>\n"
        '<div class="statusline wrap">%(statusline)s</div>\n'
        "%(gaps)s%(attack)s\n"
        '<main class="layout wrap">\n%(spine)s\n<div class="content">\n'
        '<section id="findings"><div class="section-head"><h2><span class="idx">01</span>Findings</h2>'
        '<span class="meta" id="findings-count" role="status" data-total="%(nfind)d">%(nfind)d total</span></div>%(findings)s</section>\n'
        '<section id="recommendations"><div class="section-head"><h2><span class="idx">02</span>Recommendations</h2></div>%(recs)s</section>\n'
        '<section id="attack"><div class="section-head"><h2><span class="idx">03</span>ATT&amp;CK Coverage</h2>'
        '%(navbtn)s</div>%(matrix)s</section>\n'
        '<section id="surface"><div class="section-head"><h2><span class="idx">04</span>Attack Surface</h2>'
        '<span class="meta">%(nports)d services</span></div>%(surface)s</section>\n'
        '<section id="osint"><div class="section-head"><h2><span class="idx">05</span>OSINT &amp; Assets</h2></div>%(osint)s</section>\n'
        '<section id="guidance"><div class="section-head"><h2><span class="idx">06</span>Guidance</h2>'
        '<span class="meta">remediation notes, not exploitation</span></div>%(guidance)s</section>\n'
        "</div>\n</main>\n"
        '<footer class="foot wrap"><span>Security Scanner v%(version)s · Field Report</span>'
        "<span>Generated %(gen)s · Authorized testing only</span></footer>\n"
        '<script id="report-data" type="application/json">%(payload)s</script>\n'
        '<script id="navigator-data" type="application/json">%(navigator)s</script>\n'
        '<pre id="markdown-source" hidden>%(markdown)s</pre>\n'
        "<script>%(app)s</script>\n</body>\n</html>\n"
        % {
            "target": _esc(assessment.target),
            "styles": styles,
            "dossier": "".join(dossier),
            "navbtn": ('<button type="button" class="btn" id="export-navigator">Export ATT&amp;CK Layer</button>'
                       if tactics_touched else ""),
            "gauge": _gauge(risk, level, bool(assessment.gaps)),
            "statusline": statusline,
            "gaps": _gaps_banner(assessment),
            "attack": _attack_strip(assessment.findings),
            "spine": _spine(counts, total_findings),
            "findings": _findings_table(assessment),
            "matrix": _mitre_matrix(assessment.findings),
            "surface": _surface(assessment),
            "osint": _osint(assessment),
            "guidance": _guidance(assessment.findings),
            "recs": _recommendations(assessment),
            "nfind": total_findings,
            "nports": total_ports,
            "version": _esc(assessment.version),
            "gen": _esc(datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "payload": payload_safe,
            "navigator": navigator_safe,
            "markdown": markdown_safe,
            "app": app_js,
        }
    )
