"""Browser checks in a real Chromium: DOM XSS on a page that writes
location.hash into innerHTML, and reflected and stored XSS proven to execute,
in every kind of place on a page (testapp/hardapp.py).
Skipped when Playwright or its Chromium is not installed (as in the
dependency-light CI job)."""

# These integration tests involve an actual browser process. They are separate from the
# offline tests for saved reports.
import functools
import importlib.util
import json
import unittest

from tests.support import App, Result, Server, run_cli, scan, serve_in_background, tempdir

import hardapp  # testapp/hardapp.py; tests.support puts that folder on the path


@functools.lru_cache(maxsize=None)
def chromium_missing():
    """Why the tests cannot run here, or None. Tried once, the answer is kept."""
    if importlib.util.find_spec("playwright") is None:
        return "playwright not installed"
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch().close()
    except Exception as exc:          # browser not downloaded, no sandbox, ...
        return f"Chromium not usable ({type(exc).__name__})"
    return None


class EveryPlaceOnAPage(unittest.TestCase):
    """Each place needs its own payload: text, attributes, links, scripts,
    comments, event handlers. All of them must run in the browser."""

    def confirm(self, csp):
        """Scan only the XSS pages; returns {path: confirmed?}."""
        server = hardapp.serve(0, csp=csp)
        serve_in_background(server)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        work = tempdir(self)
        code, output = run_cli(
            f"http://127.0.0.1:{server.server_address[1]}/", "--authorized", "--delay", "0",
            "--workers", "4", "--quiet", "--max-pages", "100", "--exclude", "^/s/|/v/[^x]",
            "--browser-checks", "--checks", "xss,xss-confirm", "--report-dir", work / "report",
            "--out", work / "findings.json")
        found = Result(work, code, output).find("xss")
        return {f["url"].split("/", 3)[-1]: bool(f.get("confirmed")) for f in found}

    def setUp(self):
        """Skip when there is no browser."""
        why = chromium_missing()
        if why:
            self.skipTest(why)

    def test_payloads_run_in_every_place(self):
        """Every XSS hole of the site is confirmed by a script that really ran."""
        expected = {path.lstrip("/"): True for path, _, ftype in hardapp.HOLES if ftype == "xss"}
        self.assertEqual(self.confirm(csp=False), expected)


class ScriptedSite(unittest.TestCase):
    """--render: a site whose links and requests exist only after its scripts ran."""

    @staticmethod
    def site(command, path, headers, body):
        """The start page draws its links with a script. Each page sends one request. Page 3
        closes itself, as pop-up windows do."""
        html = {"Content-Type": "text/html"}
        if path == "/":
            return 200, html, "<div id=nav></div><script>for (let n = 1; n < 7; n++) " \
                "nav.innerHTML += '<a href=/page' + n + '>' + n + '</a>'</script>"
        if path == "/page3":
            return 200, html, "<script>window.close()</script>"
        if path.startswith("/page"):
            return 200, html, "<script>fetch('/api/save%s', {method: 'POST', headers: " \
                "{'Content-Type': 'application/json'}, body: JSON.stringify({note: 'x'})})" \
                "</script>" % path[-1]
        if path.startswith("/api/") and command == "POST":
            return 200, {"Content-Type": "application/json"}, "{}"
        return 404, html, "<p>not here</p>"

    def test_pages_are_opened_side_by_side_and_none_is_lost(self):
        """All links are found, and the requests of all pages except the closed one."""
        why = chromium_missing()
        if why:
            self.skipTest(why)
        server, work = Server(self, self.site), tempdir(self)
        code, output = run_cli(server.url + "/", "--authorized", "--delay", "0", "--workers", "4",
                               "--quiet", "--render", "--checks", "headers", "--report-dir",
                               work / "report", "--out", work / "findings.json")
        self.assertEqual(code, 0, output[-2000:])
        crawl = json.loads((work / "report" / "crawl.json").read_text(encoding="utf-8"))
        self.assertEqual({page.rpartition("/")[2] for page in crawl["pages"]},
                         {"", *(f"page{n}" for n in range(1, 7))})
        text = json.dumps(crawl["points"])
        self.assertEqual([n for n in range(1, 7) if f"/api/save{n}" in text], [1, 2, 4, 5, 6])


class BrowserChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """One scan with a browser for all tests of this class."""
        why = chromium_missing()
        if why:
            raise unittest.SkipTest(why)
        cls.app = App()
        cls.addClassCleanup(cls.app.close)
        cls.r = scan(cls.app, tempdir(cls), "--browser-checks",
                     "--checks", "xss,xss-stored,xss-dom,xss-confirm")

    def test_scan_completes(self):
        """Nothing stopped the scan."""
        self.assertEqual(self.r.code, 0, self.r.output[-2000:])

    def test_dom_xss_is_found_and_executed(self):
        hits = self.r.find("xss-dom", "/dom")
        self.assertTrue(hits, self.r.output[-3000:])
        self.assertEqual(hits[0]["confidence"], "high")        # the payload ran
        # the report must let a reader reproduce it: the payload is in the fragment
        self.assertIn("#", hits[0]["proof"]["exploit_url"])
        self.assertIn("onerror", hits[0]["proof"]["exploit_url"])

    def test_reflected_and_stored_xss_are_proven_in_the_browser(self):
        """The finding says "confirmed" because the payload ran."""
        for ftype, path, param in (("xss", "/search", "q"), ("xss", "/hello", "name"),
                                   ("xss-stored", "/comments", "text")):
            with self.subTest(ftype=ftype, path=path):
                hits = self.r.find(ftype, path, param)
                self.assertTrue(hits)
                self.assertTrue(hits[0].get("confirmed"), hits[0]["evidence"])

    def test_safe_twins_stay_silent(self):
        """The page that encodes the text, and one without a script."""
        self.assertFalse(self.r.find("xss", "/search_safe"))
        self.assertFalse(self.r.find("xss-dom", "/search"))


if __name__ == "__main__":
    unittest.main()
