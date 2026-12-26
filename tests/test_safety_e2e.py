"""End-to-end safety tests against the local test app: safe mode and the
do-not-touch list, request and time budgets, resuming an interrupted scan
without losing findings, and stopping when the site starts blocking."""

# These tests involve a local server. The separate test_safety.py module checks request
# policy with mocks and no server.
import json
import unittest
from urllib.parse import urlsplit

from tests.helpers import must
from tests.support import App, Result, run_cli, scan, tempdir

READ_ONLY = {"GET", "HEAD", "OPTIONS"}


def sent(result):
    """The requests that were really sent."""
    return [r for r in result.requests() if not r.get("skipped")]


class SafeModeAndExclusions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """One scan with --safe and a forbidden path for all tests of this class."""
        cls.app = App()
        cls.addClassCleanup(cls.app.close)
        cls.r = scan(cls.app, tempdir(cls), "--safe", "--exclude", "^/ping")

    def test_scan_completes(self):
        """Nothing stopped the scan."""
        self.assertEqual(self.r.code, 0, self.r.output[-2000:])

    def test_only_read_requests_are_sent(self):
        """Nothing that could change data."""
        methods = {r["method"] for r in sent(self.r)}
        self.assertLessEqual(methods, READ_ONLY)

    def test_refused_submissions_are_logged_with_the_reason(self):
        """The log also shows what was not done, and why."""
        reasons = {r["skipped"] for r in self.r.requests() if r.get("skipped")}
        self.assertIn("safe mode: form submission not allowed", reasons)

    def test_do_not_touch_path_is_never_requested(self):
        """So the hole behind it cannot be found either."""
        hits = [r["url"] for r in sent(self.r) if urlsplit(r["url"]).path.startswith("/ping")]
        self.assertEqual(hits, [])
        self.assertFalse(self.r.find("cmdi"))

    def test_holes_reachable_by_reading_are_still_found(self):
        self.assertTrue(self.r.find("sqli", "/item", "id"))
        self.assertTrue(self.r.find("xss", "/search", "q"))
        self.assertFalse(self.r.find("xss-stored"))     # needs a form submission


class BudgetAndResume(unittest.TestCase):
    """Stop after 400 requests (mid-testing), then resume: the finished scan
    must equal an uninterrupted one."""

    @classmethod
    def setUpClass(cls):
        """A scan that runs out of requests, continued with --resume."""
        cls.app = App()
        cls.addClassCleanup(cls.app.close)
        wd = cls.dir = tempdir(cls)
        cls.first = scan(cls.app, wd, "--max-requests", "400", benchmark_needs=())
        cls.first_log = cls.first.requests()
        cls.first_state = json.loads((wd / "report" / "state.json").read_text("utf-8"))
        code, out = run_cli("--resume", wd / "report", "--authorized",
                            "--max-requests", "100000")
        cls.second = Result(wd, code, out)

    def test_request_budget_stops_the_scan_cleanly(self):
        """Exactly as many requests as allowed, and the state says where it stopped."""
        self.assertEqual(self.first.code, 0, self.first.output[-2000:])
        self.assertIn("request budget reached (400 requests)", self.first.output)
        self.assertLessEqual(len([r for r in self.first_log if not r.get("skipped")]), 400)
        self.assertEqual(self.first_state["phase"], "test")

    def test_findings_made_before_the_stop_are_saved(self):
        """The first part already has a report."""
        self.assertTrue(self.first.findings)
        self.assertTrue((self.dir / "report" / "report.md").exists())

    def test_resume_continues_without_repeating_discovery(self):
        """No page is crawled twice."""
        self.assertEqual(self.second.code, 0, self.second.output[-2000:])
        self.assertIn("from phase 'test'", self.second.output)
        crawl_before = sum(r.get("check") == "crawl" for r in self.first_log)
        crawl_after = sum(r.get("check") == "crawl" for r in self.second.requests())
        self.assertEqual(crawl_before, crawl_after)

    def test_nothing_is_lost_across_the_interruption(self):
        """Both parts together find the same as one complete scan."""
        missed, false = self.second.missed_and_false(self.app)
        self.assertEqual(missed, [], "planted holes not found after resuming")
        self.assertEqual(false, [], "safe cases reported after resuming")
        self.assertEqual(json.loads((self.dir / "report" / "state.json").read_text("utf-8"))
                         ["phase"], "done")

    def test_a_new_scan_will_not_reuse_a_folder_that_holds_a_scan(self):
        """The message suggests --resume."""
        code, out = run_cli(self.app.base + "/", "--authorized", "--report-dir",
                            self.dir / "report")
        self.assertEqual(code, 2)
        self.assertIn("--resume", out)


class TimeBudget(unittest.TestCase):
    """--max-time"""
    def test_time_budget_stops_the_scan(self):
        """After two seconds the scan ends in good order."""
        app = App()
        self.addCleanup(app.close)
        r = scan(app, tempdir(self), "--max-time", "2")
        self.assertEqual(r.code, 0, r.output[-2000:])
        self.assertIn("time budget reached (2s)", r.output)


class BlockDetection(unittest.TestCase):
    """The app answers every request after the 60th with a Cloudflare block page."""

    @classmethod
    def setUpClass(cls):
        """The app starts to refuse everything after 60 requests, like a firewall."""
        cls.app = App(block_after=60)
        cls.addClassCleanup(cls.app.close)
        cls.dir = tempdir(cls)
        cls.r = scan(cls.app, cls.dir, benchmark_needs=())

    def test_scan_stops_at_the_first_block_page(self):
        self.assertEqual(self.r.code, 3, self.r.output[-2000:])
        self.assertIn("HTTP 403 (Cloudflare)", self.r.output)
        self.assertLessEqual(len(sent(self.r)), 60 + 4)    # at most one request per worker late

    def test_block_is_recorded_in_metrics_and_findings(self):
        """The report names the firewall."""
        run = must(self.r.metrics)["run"]
        self.assertTrue(run["blocked"])
        self.assertEqual(run["waf_seen"], ["Cloudflare"])
        self.assertTrue(self.r.find("waf"))

    def test_work_done_before_the_block_is_kept_for_resume(self):
        """The findings so far are saved, and the scan can go on later."""
        self.assertGreater(len(self.r.findings), 1)
        state = json.loads((self.dir / "report" / "state.json").read_text("utf-8"))
        self.assertNotEqual(state["phase"], "done")


if __name__ == "__main__":
    unittest.main()
