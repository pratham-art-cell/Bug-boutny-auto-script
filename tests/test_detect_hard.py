"""End-to-end accuracy on the hard cases (testapp/hardapp.py): blind and oddly
quoted injections must be found, and the look-alike pages must stay silent."""

# One scan is shared by all tests here. hardapp.py knows the correct answer for every page.
import unittest

from tests.support import Result, run_cli, serve_in_background, tempdir

import hardapp  # testapp/hardapp.py; tests.support puts that folder on the path


class HardCases(unittest.TestCase):
    """Pages with one unusual hole each, and pages that only look like it."""
    @classmethod
    def setUpClass(cls):
        """One scan for all tests; hardapp.score() compares it with the answer key."""
        cls.server = hardapp.serve(0)
        serve_in_background(cls.server)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        base = f"http://127.0.0.1:{cls.server.server_address[1]}/"
        work = tempdir(cls)
        code, output = run_cli(
            base, "--authorized", "--delay", "0", "--workers", "6", "--sleep", "1", "--quiet",
            "--max-pages", "100", "--token-samples", "0", "--max-time", "150",
            "--report-dir", work / "report", "--out", work / "findings.json")
        cls.result = Result(work, code, output)
        cls.found, cls.missed, cls.wrong = hardapp.score(cls.result.findings)
        cls.requests = cls.server.requests

    def test_every_hole_is_found(self):
        """Nothing is missing."""
        self.assertEqual(self.missed, [], self.result.output[-2000:])
        self.assertEqual(len(self.found), len(hardapp.HOLES))

    def test_no_trap_is_reported(self):
        """Nothing is too much."""
        self.assertEqual(self.wrong, [])

    def test_the_scan_stays_small(self):
        """About 24 requests for each injection point, all phases included.
        More than this means that a check became wasteful."""
        self.assertLess(self.requests, 30 * len(hardapp.PAGES))

    def test_findings_explain_themselves(self):
        """Every hole comes with the payload that showed it and a proof."""
        for f in self.result.findings:
            if f["type"] in ("sqli", "cmdi", "ssti", "lfi", "open-redirect", "ssrf"):
                with self.subTest(url=f["url"], type=f["type"]):
                    self.assertTrue(f.get("payload"))
                    self.assertTrue(f["evidence"])


if __name__ == "__main__":
    unittest.main()
