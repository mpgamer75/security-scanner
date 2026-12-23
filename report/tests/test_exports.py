import json
import unittest

from report import diff, exports, render
from report.models import Assessment, Finding, Host, Service, Severity


def _assessment(findings, ports=(80,)):
    return Assessment(target="10.0.0.5", findings=findings, engagement="T-1",
                      hosts=[Host(ip="10.0.0.5", services=[Service(port=p) for p in ports])])


LOG4J = Finding(title="Log4Shell", severity=Severity.CRITICAL, host="10.0.0.5", port=443,
                cves=["CVE-2021-44228"], source="nuclei", template_id="CVE-2021-44228")
HEADER = Finding(title="Missing header", severity=Severity.LOW, source="nikto")


class TestExports(unittest.TestCase):
    def test_sarif(self):
        run = json.loads(exports.render_sarif(_assessment([LOG4J, HEADER, LOG4J])))["runs"][0]
        rules = [r["id"] for r in run["tool"]["driver"]["rules"]]
        self.assertEqual(len(rules), 2)
        self.assertTrue(all(r["ruleId"] in rules for r in run["results"]))
        self.assertEqual([r["level"] for r in run["results"]], ["error", "note", "error"])
        uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "network://10.0.0.5:443")

    def test_defectdojo(self):
        first, second = json.loads(exports.render_defectdojo(_assessment([LOG4J, HEADER])))["findings"]
        self.assertEqual(first["severity"], "Critical")
        self.assertEqual(first["endpoints"], [{"host": "10.0.0.5", "port": 443}])
        self.assertEqual(first["vulnerability_ids"], [{"vulnerability_id": "CVE-2021-44228"}])
        self.assertEqual(second["severity"], "Low")
        self.assertNotEqual(first["unique_id_from_tool"], second["unique_id_from_tool"])

    def test_a_range_is_not_an_endpoint(self):
        assessment = Assessment(target="10.0.0.0/24", findings=[HEADER])
        self.assertNotIn("endpoints", json.loads(exports.render_defectdojo(assessment))["findings"][0])

    def test_empty(self):
        self.assertEqual(json.loads(exports.render_sarif(_assessment([])))["runs"][0]["results"], [])
        self.assertEqual(json.loads(exports.render_defectdojo(_assessment([])))["findings"], [])


class TestDiff(unittest.TestCase):
    def test_compare(self):
        old = json.loads(render.render_json(_assessment([LOG4J], ports=(80, 21))))
        new = json.loads(render.render_json(_assessment([HEADER], ports=(80, 443))))
        result = diff.compare(old, new)
        self.assertEqual([f["title"] for f in result["new"]], ["Missing header"])
        self.assertEqual([f["title"] for f in result["gone"]], ["Log4Shell"])
        self.assertEqual(result["ports_opened"], ["10.0.0.5 443/tcp"])
        self.assertEqual(result["ports_closed"], ["10.0.0.5 21/tcp"])
        self.assertIn("1 new, 1 no longer detected, 0 still open", diff.render_markdown(result))

    def test_identical_runs(self):
        data = json.loads(render.render_json(_assessment([LOG4J, HEADER])))
        result = diff.compare(data, data)
        self.assertEqual((result["new"], result["gone"], len(result["remaining"])), ([], [], 2))


if __name__ == "__main__":
    unittest.main()
