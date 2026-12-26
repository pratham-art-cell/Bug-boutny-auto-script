"""End-to-end detector tests: an unauthenticated scan of the vulnerable test
app must find every planted hole and must not report any of the safe twins."""

# This suite exercises the local test application. Expected outcomes refer only to that
# application's synthetic data.
import json
import unittest

from tests.helpers import must
from tests.support import App, scan, tempdir


class AnonymousScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """One scan without a login for all tests of this class."""
        cls.app = App()
        cls.addClassCleanup(cls.app.close)
        cls.r = scan(cls.app, tempdir(cls), benchmark_needs=())

    def test_scan_completes(self):
        """Nothing stopped the scan."""
        self.assertEqual(self.r.code, 0, self.r.output[-2000:])

    def test_every_planted_hole_found_and_no_false_positive(self):
        """The app comes with an answer key: all of it, and nothing else."""
        missed, false = self.r.missed_and_false(self.app)
        self.assertEqual(missed, [], "planted holes not found")
        self.assertEqual(false, [], "safe cases reported")
        acc = must(self.r.metrics)["accuracy"]
        self.assertEqual((acc["fp"], acc["fn"]), (0, 0))

    def test_boolean_sqli_on_a_small_page_change_is_high_confidence(self):
        # /item differs by one short line ("No such item") between true and false
        hits = self.r.find("sqli", "/item", "id")
        self.assertEqual([f["confidence"] for f in hits], ["high"])

    def test_stored_xss_is_not_reported_as_reflected(self):
        """The comment is shown on a later page, so it is stored."""
        self.assertTrue(self.r.find("xss-stored", "/comments", "text", method="POST"))
        self.assertFalse(self.r.find("xss", "/comments"))

    def test_safe_twins_stay_silent(self):
        """The same pages without the hole."""
        for path in ("/item_safe", "/search_safe"):
            with self.subTest(path=path):
                bad = [f for f in self.r.findings if f["url"].endswith(path)
                       and f["type"] not in ("reflection", "anomaly")]
                self.assertEqual(bad, [])

    def test_cors_is_tested_on_api_routes(self):
        """The start page has no such header; the API found in a script has."""
        self.assertTrue(self.r.find("cors", "/api/me"))

    def test_api_spec_import_reaches_json_path_and_xml_points(self):
        """These places appear in no link, only in the API description."""
        self.assertTrue(self.r.find("sqli", "/api/items", "name", location="json"))
        self.assertTrue(self.r.find("sqli", "/api/items/1", "seg3", location="path"))
        self.assertTrue(self.r.find("xxe", "/api/xml", location="xml"))

    def test_tech_detection_has_no_cookie_name_guess(self):
        tech = [f["evidence"] for f in self.r.find("info") if f.get("detail") == "tech"]
        self.assertTrue(tech)
        self.assertNotIn("django", tech[0])     # only a generic 'sessionid' cookie is set

    def test_each_finding_has_proof_severity_and_fix(self):
        """And the evidence record at the stored position belongs to the finding."""
        evidence = self.r.report_dir / "evidence.jsonl"
        self.assertTrue(evidence.exists())
        for f in self.r.findings:
            with self.subTest(id=f["id"], type=f["type"]):
                self.assertIn(f["severity"], ("info", "low", "medium", "high", "critical"))
                self.assertTrue(f.get("remediation") or f["severity"] == "info")
                if f.get("evidence_offset") is not None:
                    with open(evidence, "rb") as fh:
                        fh.seek(f["evidence_offset"])
                        rec = json.loads(fh.readline())
                    self.assertEqual(rec["finding"], f["id"])
                    self.assertIn("request", rec)
                    self.assertIn("response", rec)

    def test_reports_and_live_files_written(self):
        """All files are there, and SARIF contains every finding."""
        for name in ("report.md", "report.sarif", "findings.jsonl",
                     "requests.jsonl.gz", "state.json"):
            with self.subTest(name=name):
                self.assertTrue((self.r.report_dir / name).exists())
        sarif = json.loads((self.r.report_dir / "report.sarif").read_text(encoding="utf-8"))
        self.assertEqual(len(sarif["runs"][0]["results"]),
                         len([f for f in self.r.findings]))

    def test_request_log_has_times_and_checks(self):
        """Every request says when it was sent and which check sent it."""
        reqs = self.r.requests()
        self.assertGreater(len(reqs), 100)
        self.assertTrue(all("t" in r and "method" in r for r in reqs))
        checks = {r.get("check") for r in reqs}
        self.assertTrue({"crawl", "sqli-boolean", "xss"} <= checks)
        self.assertNotIn(None, {r.get("check") for r in reqs if not r.get("skipped")})


if __name__ == "__main__":
    unittest.main()
