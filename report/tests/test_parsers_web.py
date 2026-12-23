"""Tests for nuclei and nikto output parsing."""
import unittest

from report.parsers import nuclei, nikto
from report.models import Severity

NUCLEI = """[CVE-2021-44228] [http] [critical] https://10.0.0.5:8443/api
[apache-detect] [http] [info] http://10.0.0.5 [Apache/2.4.7]
[tomcat-manager-default-creds] [http] [high] http://10.0.0.5:8080/manager/html
[tls-version] [ssl] [info] 10.0.0.5:443

Some noise line that is not a finding
"""

NIKTO = """- Nikto v2.5.0
+ Target IP:          10.0.0.5
+ Target Port:        80
+ Server: Apache/2.4.7 (Ubuntu)
+ Retrieved x-powered-by header: PHP/5.5.9
+ /admin/: Admin login page/section found.
+ OSVDB-3268: /icons/: Directory indexing found.
+ /backup.sql: Database backup file found.
+ 7962 requests: 0 error(s) and 3 item(s) reported on remote host
+ End Time:           2025-01-01 (2 seconds)
"""


class TestNuclei(unittest.TestCase):
    def test_parses_four_findings(self):
        self.assertEqual(len(nuclei.parse(NUCLEI)), 4)

    def test_severity_mapping(self):
        findings = {f.template_id: f for f in nuclei.parse(NUCLEI)}
        self.assertEqual(findings["CVE-2021-44228"].severity, Severity.CRITICAL)
        self.assertEqual(findings["tomcat-manager-default-creds"].severity, Severity.HIGH)
        self.assertEqual(findings["apache-detect"].severity, Severity.INFO)

    def test_extracts_cve_from_template_id(self):
        findings = {f.template_id: f for f in nuclei.parse(NUCLEI)}
        self.assertIn("CVE-2021-44228", findings["CVE-2021-44228"].cves)

    def test_parses_host_and_port(self):
        findings = {f.template_id: f for f in nuclei.parse(NUCLEI)}
        log4j = findings["CVE-2021-44228"]
        self.assertEqual(log4j.host, "10.0.0.5")
        self.assertEqual(log4j.port, 8443)
        self.assertEqual(findings["apache-detect"].port, 80)

    def test_source_is_nuclei(self):
        self.assertTrue(all(f.source == "nuclei" for f in nuclei.parse(NUCLEI)))

    def test_empty(self):
        self.assertEqual(nuclei.parse(""), [])


class TestNikto(unittest.TestCase):
    def test_skips_banner_and_summary_lines(self):
        titles = [f.title for f in nikto.parse(NIKTO)]
        joined = " ".join(titles)
        self.assertNotIn("Target IP", joined)
        self.assertNotIn("Nikto v", joined)
        self.assertNotIn("requests:", joined)
        self.assertNotIn("End Time", joined)

    def test_finds_the_three_real_items(self):
        titles = [f.title for f in nikto.parse(NIKTO)]
        self.assertEqual(len(titles), 3)
        self.assertTrue(any("admin" in t.lower() for t in titles))
        self.assertTrue(any("backup" in t.lower() for t in titles))

    def test_source_is_nikto(self):
        self.assertTrue(all(f.source == "nikto" for f in nikto.parse(NIKTO)))

    def test_backup_file_is_at_least_low(self):
        backup = next(f for f in nikto.parse(NIKTO) if "backup" in f.title.lower())
        self.assertGreaterEqual(backup.severity, Severity.LOW)

    def test_empty(self):
        self.assertEqual(nikto.parse(""), [])

    # Captured from Nikto 2.6.1 and 2.1.5 against a plain test server.
    MODERN = """+ Platform:           Unknown
+ [013587] /: Suggested security header missing: referrer-policy. See: https://x/Referrer-Policy
+ [013587] /: Suggested security header missing: permissions-policy. See: https://x/Permissions-Policy
+ [600720] SimpleHTTP/0.6 appears to be outdated (current is at least 1.2).
+ [001361] /cgi.cgi/: CGI Directory found. See: https://nvd.nist.gov/vuln/detail/CVE-2004-1607
+ [001361] /webcgi/: CGI Directory found. See: https://nvd.nist.gov/vuln/detail/CVE-2004-1607
+ [007226] /.env: .env file found. The .env file may contain credentials.
+ [007342] /: X-Frame-Options header is deprecated and was replaced with the CSP header.
+ 27310 requests: 4 errors and 33 items reported on the remote host
+ 1 host(s) tested
"""

    def test_modern_output_is_grouped_and_rated(self):
        found = {f.title: f for f in nikto.parse(self.MODERN)}
        self.assertEqual({t: f.severity.label for t, f in found.items()}, {
            "Missing security headers: referrer-policy, permissions-policy": "low",
            "SimpleHTTP/0.6 appears to be outdated (current is at least 1.2).": "low",
            "CGI Directory found. (2 paths, e.g. /cgi.cgi/)": "info",
            "/.env: .env file found. The .env file may contain credentials.": "medium",
            "/: X-Frame-Options header is deprecated and was replaced with the CSP header.": "info",
        })
        cgi = found["CGI Directory found. (2 paths, e.g. /cgi.cgi/)"]
        self.assertEqual((cgi.cves, cgi.template_id), ([], "001361"))
        self.assertIn("/webcgi/", cgi.evidence)

    def test_repeated_legacy_hits_are_one_info_finding(self):
        text = "".join("+ OSVDB-10944: /cgi%d/: text goes here\n" % n for n in range(22))
        text = "+ ERROR: Host maximum execution time reached\n" + text + "+ 6469 items checked: 4 error(s)\n"
        finding, = nikto.parse(text)
        self.assertEqual(finding.severity, Severity.INFO)

    def test_claims_are_medium_at_most_and_default_credentials_high(self):
        for line, expected in (
            ("/a.jsp: Versions 2.7 and earlier contain XSS vulnerabilities.", Severity.MEDIUM),
            ("/b.php: Allows remote code execution. CVE-2017-0143", Severity.MEDIUM),
            ("/manager/: Default account found for 'Tomcat' (ID 'tomcat', PW 'tomcat').", Severity.HIGH),
            ("/x/: Directory indexing found.", Severity.LOW),
            ("/robots.txt: contains 3 entries which should be manually viewed.", Severity.INFO),
        ):
            self.assertEqual(nikto.parse("+ " + line)[0].severity, expected, line)


if __name__ == "__main__":
    unittest.main()
