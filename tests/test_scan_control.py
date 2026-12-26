"""Starting, stopping, crashing and continuing a scan, on a site of three pages."""

# A scan must never look clean when it was not complete. These tests end scans in every way
# we know of and look at the exit code, the reports and what --resume does afterwards.
import contextlib
import io
import json
import os
import threading
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from bbscan import cli, engine
from bbscan.http import BlockDetector, ScanStopped
from bbscan.report import load_findings
from tests.support import ROOT, Server, free_port, run_cli, tempdir


class SmallSite:
    """/ links to /a?q=1 and /b?q=1. /a shows q without encoding it."""

    def __init__(self, testcase):
        self.seen = []                  # (path, headers)
        self.url = Server(testcase, self.answer).url + "/"

    def answer(self, method, path, headers, body):
        """One of the three pages."""
        self.seen.append((path, headers))
        parts = urlsplit(path)
        q = parse_qs(parts.query).get("q", [""])[0]
        if parts.path == "/":
            return 200, {"Content-Type": "text/html"}, \
                '<p>Shop</p><a href="/a?q=1">a</a> <a href="/b?q=1">b</a>'
        if parts.path in ("/a", "/b"):
            shown = q if parts.path == "/a" else ""
            return 200, {"Content-Type": "text/html"}, f"<p>You searched for {shown}</p>"
        return 404, {"Content-Type": "text/html"}, "<p>Not here</p>"


class ScanCase(unittest.TestCase):
    """Helpers for scans of the small site."""
    def setUp(self):
        """An empty folder for the results."""
        self.folder = tempdir(self)
        self.report = self.folder / "report"

    def scan(self, *options, checks="baseline,xss"):
        """Run a small, quick scan. Returns (exit code, output)."""
        return run_cli(*options, "--authorized", "--delay", "0", "--quiet", "--checks", checks,
                       "--out", self.folder / "findings.json", "--formats", "md",
                       "--no-api-discovery")

    def state(self, name="state.json"):
        """One of the JSON files in the report folder."""
        return json.loads((self.report / name).read_text("utf-8"))


class WrongOptions(ScanCase):
    """Mistakes on the command line: exit code 2, nothing sent, nothing written."""
    def test_every_mistake_is_named_and_leaves_no_folder(self):
        """The message contains the wrong word itself."""
        site = SmallSite(self).url
        for options, message in (
                (["app.example"], "http"), (["ftp://x.test/"], "http"),
                ([site, "--checks", "xs"], "xs"), ([site, "--workers", "0"], "--workers"),
                ([site, "--delay", "-1"], "--delay"), ([site, "--import", "no.har"], "no.har"),
                ([site, "--templates", "no-such-folder"], "no-such-folder"),
                ([site, "--bearer", "env:BBSCAN_NOT_SET"], "BBSCAN_NOT_SET"),
                ([site, "--cookie-file", "no.txt"], "no.txt"),
                ([site, "--plugins", "no-such-plugins"], "no-such-plugins")):
            with self.subTest(options=options[-2:]):
                code, output = run_cli(*options, "--authorized", "--report-dir", self.report,
                                       "--delay", "0") if "--delay" not in options else \
                    run_cli(*options, "--authorized", "--report-dir", self.report)
                self.assertEqual(code, 2, output)
                self.assertIn(message, output)
                self.assertNotIn("Traceback", output)
                self.assertFalse(self.report.exists())

    def test_without_permission_nothing_is_sent(self):
        """Without --authorized the site is never contacted."""
        site = SmallSite(self)
        code, output = run_cli(site.url)
        self.assertEqual((code, site.seen), (2, []))
        self.assertIn("--authorized", output)

    def test_a_folder_with_a_scan_is_not_overwritten(self):
        """The first result stays as it was."""
        site = SmallSite(self).url
        self.assertEqual(self.scan(site, "--report-dir", self.report)[0], 0)
        before = (self.report / "scan.json").read_bytes()
        code, output = self.scan(site, "--report-dir", self.report)
        self.assertEqual(code, 2)
        self.assertIn("already holds a scan", output)
        self.assertEqual((self.report / "scan.json").read_bytes(), before)


class Settings(ScanCase):
    def test_a_secret_can_come_from_the_environment(self):
        site = SmallSite(self)
        with mock.patch.dict(os.environ, {"BBSCAN_TEST_KEY": "k-123"}):
            code, output = self.scan(site.url, "--header", "X-Key: env:BBSCAN_TEST_KEY",
                                     "--report-dir", self.report)
        self.assertEqual(code, 0, output)
        self.assertIn("k-123", {h.get("X-Key") for _, h in site.seen})
        for path in self.report.rglob("*"):         # and it is written nowhere
            if path.is_file():
                self.assertNotIn(b"k-123", path.read_bytes(), path.name)

    def test_speed_is_a_shortcut_that_exact_numbers_override(self):
        """--speed sets several numbers at once; a number given directly wins."""
        def parse(*argv):
            """The options as the program sees them."""
            return cli.parse_args(cli.build_parser(), ["https://x.test/", *argv])
        self.assertEqual((parse().delay, parse().workers), (0.5, 1))
        fast = parse("--speed", "fast")
        self.assertEqual((fast.delay, fast.workers), (0.0, 8))
        mixed = parse("--speed", "fast", "--workers", "2")
        self.assertEqual((mixed.delay, mixed.workers), (0.0, 2))

    def test_no_proxy_is_respected(self):
        """The proxy of the system is used, except for the hosts in NO_PROXY."""
        env = {"HTTP_PROXY": "http://proxy.test:3128", "NO_PROXY": "localhost,127.0.0.1"}
        for url, proxy in (("http://localhost/", None), ("http://a.test/", env["HTTP_PROXY"])):
            args = SimpleNamespace(proxy=None, ca_bundle=None)
            with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()):
                cli.resolve_env_proxy(args, url)
            self.assertEqual(args.proxy, proxy)

    def test_questions_instead_of_options(self):
        """python mini_scanner.py without anything, in a terminal."""
        def ask(*answers):
            out = io.StringIO()
            out.isatty = lambda: True                   # type: ignore[method-assign]
            with mock.patch("sys.stdin", SimpleNamespace(isatty=lambda: True)), \
                    mock.patch("builtins.input", side_effect=answers), \
                    contextlib.redirect_stdout(out):
                return cli.ask_options()
        self.assertEqual(ask("shop.test", "https://shop.test/", "yes", "2"),
                         ["https://shop.test/", "--authorized", "--speed", "normal"])
        self.assertEqual(ask("https://shop.test/", "no"), [])
        self.assertEqual(ask(""), [])

    def test_the_list_of_checks_includes_plugins(self):
        """--list-checks shows built-in checks and those of --plugins."""
        code, output = run_cli("--list-checks", "--plugins", ROOT / "plugins")
        self.assertEqual(code, 0)
        for name in ("sqli-boolean", "xss", "debug-headers"):
            self.assertIn(name, output)


class EarlyEnds(ScanCase):
    def test_a_site_that_does_not_answer_is_not_a_clean_result(self):
        """Exit code 4, and the report says why."""
        code, output = self.scan(f"http://127.0.0.1:{free_port()}/", "--report-dir", self.report)
        self.assertEqual(code, 4)
        self.assertIn("did not answer", output)
        self.assertIn("did not answer", self.state("scan.json")["stopped_early"])
        self.assertIn("Partial scan", (self.report / "report.md").read_text("utf-8"))

    def test_the_reason_of_a_block_survives_whoever_reports_it_first(self):
        """With several workers, another thread can say "stopped" before the one that met
        the block page."""
        scan = SimpleNamespace(stop_reason=None, blockdet=BlockDetector(
            stop_event=threading.Event(), printer=lambda *a: None))
        with self.assertRaises(ScanStopped):
            scan.blockdet.observe(403, {}, "Attention Required! | Cloudflare")
        with self.assertRaises(ScanStopped):            # a second block changes nothing
            scan.blockdet.observe(429)
        engine.Scan._note_stop(scan, ScanStopped("stopped"))        # type: ignore[arg-type]
        self.assertEqual(scan.stop_reason, "HTTP 403 (Cloudflare)")

    def test_a_crash_keeps_the_findings_and_can_be_continued(self):
        site = SmallSite(self)
        with mock.patch.object(engine.Scan, "phase_final", side_effect=RuntimeError("bad luck")):
            code, output = self.scan(site.url, "--report-dir", self.report)
        self.assertEqual(code, 4, output)
        self.assertIn("internal error in phase 'final' (RuntimeError)"
                      if self.state()["phase"] == "final" else "internal error", output)
        self.assertIn("bad luck", (self.report / "error.txt").read_text("utf-8"))
        found = [f for f in load_findings(str(self.folder / "findings.json"))
                 if f["type"] == "xss"]
        self.assertEqual(len(found), 1)
        # -- continue: nothing is tested twice, nothing is lost
        site.seen.clear()
        code, output = self.scan("--resume", self.report)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.state()["phase"], "done")
        self.assertFalse([p for p, _ in site.seen if "q=" in p and "q=1" not in p], site.seen)
        again = load_findings(str(self.folder / "findings.json"))
        self.assertEqual([f["id"] for f in again if f["type"] == "xss"], [found[0]["id"]])

    def test_a_point_that_failed_is_tested_again(self):
        """The computer ran out of sockets for one page: --resume tests this page again."""
        site = SmallSite(self)
        real = engine.test_point

        def fails_for_a(ctx, pt, point_checks):
            """Breaks for the page /a only."""
            if pt.action.endswith("/a"):
                raise OSError("no more sockets")
            return real(ctx, pt, point_checks)
        with mock.patch("bbscan.engine.test_point", fails_for_a), \
                mock.patch.object(engine.Scan, "phase_final", side_effect=ScanStopped("test")):
            self.scan(site.url, "--report-dir", self.report)
        self.assertFalse([f for f in load_findings(str(self.folder / "findings.json"))
                          if f["type"] == "xss"])
        self.scan("--resume", self.report)
        self.assertTrue([f for f in load_findings(str(self.folder / "findings.json"))
                         if f["type"] == "xss"])

    def test_a_resumed_scan_that_stops_early_does_not_go_back(self):
        """Its first phase is a new login; the saved phase must stay the later one."""
        site = SmallSite(self)
        with mock.patch.object(engine.Scan, "phase_final", side_effect=ScanStopped("test")):
            self.scan(site.url, "--report-dir", self.report)
        phase = self.state()["phase"]
        self.assertGreater(engine.PHASES.index(phase), engine.PHASES.index("discover"))
        with mock.patch.object(engine.Scan, "phase_auth", side_effect=ScanStopped("no login")):
            self.scan("--resume", self.report)
        with mock.patch("bbscan.auth.AuthProfile.login", side_effect=ScanStopped("no login")):
            self.scan("--resume", self.report)
        self.assertEqual(self.state()["phase"], phase)


if __name__ == "__main__":
    unittest.main()
